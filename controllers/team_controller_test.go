package controllers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func newTeamTestContext(method string, body string, org models.Org, params map[string]string) (shared.Context, *httptest.ResponseRecorder) {
	req := httptest.NewRequest(method, "/", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	ctx := echo.New().NewContext(req, rec)
	names := make([]string, 0, len(params))
	values := make([]string, 0, len(params))
	for name, value := range params {
		names = append(names, name)
		values = append(values, value)
	}
	ctx.SetParamNames(names...)
	ctx.SetParamValues(values...)
	shared.SetOrg(ctx, org)
	return ctx, rec
}

func assertHTTPStatus(t *testing.T, err error, status int) {
	t.Helper()
	var httpErr *echo.HTTPError
	require.True(t, errors.As(err, &httpErr), "expected echo.HTTPError, got %v", err)
	assert.Equal(t, status, httpErr.Code)
}

func TestTeamControllerCreate(t *testing.T) {
	org := models.Org{Model: models.Model{ID: uuid.New()}}

	t.Run("creates the team in the current organization", func(t *testing.T) {
		repo := mocks.NewTeamRepository(t)
		repo.On("Create", mock.Anything, mock.Anything, mock.MatchedBy(func(team *models.Team) bool {
			return team.OrganizationID == org.ID && team.Name == "developer"
		})).Return(nil)
		ctx, rec := newTeamTestContext(http.MethodPost, `{"name":"developer"}`, org, nil)

		require.NoError(t, NewTeamController(repo, nil).Create(ctx))
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("returns 409 when the name already exists", func(t *testing.T) {
		repo := mocks.NewTeamRepository(t)
		repo.On("Create", mock.Anything, mock.Anything, mock.Anything).Return(&pgconn.PgError{Code: "23505"})
		ctx, _ := newTeamTestContext(http.MethodPost, `{"name":"developer"}`, org, nil)

		assertHTTPStatus(t, NewTeamController(repo, nil).Create(ctx), http.StatusConflict)
	})

	t.Run("returns 400 without a name", func(t *testing.T) {
		repo := mocks.NewTeamRepository(t)
		ctx, _ := newTeamTestContext(http.MethodPost, `{"description":"no name"}`, org, nil)

		assertHTTPStatus(t, NewTeamController(repo, nil).Create(ctx), http.StatusBadRequest)
	})
}

func TestTeamControllerReadTeam(t *testing.T) {
	org := models.Org{Model: models.Model{ID: uuid.New()}}
	teamID := uuid.New()

	t.Run("returns 404 for a team of another organization", func(t *testing.T) {
		repo := mocks.NewTeamRepository(t)
		repo.On("Read", mock.Anything, mock.Anything, teamID).Return(models.Team{Model: models.Model{ID: teamID}, OrganizationID: uuid.New()}, nil)
		ctx, _ := newTeamTestContext(http.MethodGet, "", org, map[string]string{"teamID": teamID.String()})

		assertHTTPStatus(t, NewTeamController(repo, nil).Read(ctx), http.StatusNotFound)
	})

	t.Run("returns 404 when the team does not exist", func(t *testing.T) {
		repo := mocks.NewTeamRepository(t)
		repo.On("Read", mock.Anything, mock.Anything, teamID).Return(models.Team{}, gorm.ErrRecordNotFound)
		ctx, _ := newTeamTestContext(http.MethodGet, "", org, map[string]string{"teamID": teamID.String()})

		assertHTTPStatus(t, NewTeamController(repo, nil).Read(ctx), http.StatusNotFound)
	})

	t.Run("returns 400 for an invalid id", func(t *testing.T) {
		repo := mocks.NewTeamRepository(t)
		ctx, _ := newTeamTestContext(http.MethodGet, "", org, map[string]string{"teamID": "not-a-uuid"})

		assertHTTPStatus(t, NewTeamController(repo, nil).Read(ctx), http.StatusBadRequest)
	})
}

func TestTeamControllerAddMembersRejectsNonOrgMembers(t *testing.T) {
	org := models.Org{Model: models.Model{ID: uuid.New()}}
	teamID := uuid.New()
	repo := mocks.NewTeamRepository(t)
	repo.On("Read", mock.Anything, mock.Anything, teamID).Return(models.Team{Model: models.Model{ID: teamID}, OrganizationID: org.ID}, nil)
	rbac := mocks.NewAccessControl(t)
	rbac.On("GetAllMembersOfOrganization").Return([]string{"alice"}, nil)
	ctx, _ := newTeamTestContext(http.MethodPost, `{"ids":["alice","mallory"]}`, org, map[string]string{"teamID": teamID.String()})
	shared.SetRBAC(ctx, rbac)

	assertHTTPStatus(t, NewTeamController(repo, nil).AddMembers(ctx), http.StatusBadRequest)
	rbac.AssertNotCalled(t, "AddUserToTeam", mock.Anything, mock.Anything, mock.Anything)
}

func TestTeamControllerDeleteRevokesCasbinRoles(t *testing.T) {
	org := models.Org{Model: models.Model{ID: uuid.New()}}
	teamID := uuid.New()
	repo := mocks.NewTeamRepository(t)
	repo.On("Read", mock.Anything, mock.Anything, teamID).Return(models.Team{Model: models.Model{ID: teamID}, OrganizationID: org.ID}, nil)
	repo.On("Delete", mock.Anything, mock.Anything, teamID).Return(nil)
	rbac := mocks.NewAccessControl(t)
	rbac.On("RevokeAllRolesOfTeam", mock.Anything, teamID.String()).Return(nil)
	ctx, rec := newTeamTestContext(http.MethodDelete, "", org, map[string]string{"teamID": teamID.String()})
	shared.SetRBAC(ctx, rbac)

	require.NoError(t, NewTeamController(repo, nil).Delete(ctx))
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestTeamControllerSetRoleInProjectRejectsForeignTeam(t *testing.T) {
	org := models.Org{Model: models.Model{ID: uuid.New()}}
	teamID := uuid.New()
	repo := mocks.NewTeamRepository(t)
	repo.On("Read", mock.Anything, mock.Anything, teamID).Return(models.Team{Model: models.Model{ID: teamID}, OrganizationID: uuid.New()}, nil)
	ctx, _ := newTeamTestContext(http.MethodPut, `{"role":"member"}`, org, map[string]string{"teamID": teamID.String()})
	shared.SetProject(ctx, models.Project{Model: models.Model{ID: uuid.New()}})

	assertHTTPStatus(t, NewTeamController(repo, nil).SetRoleInProject(ctx), http.StatusNotFound)
}

func TestTeamControllerSetRoleInProjectRejectsInvalidRole(t *testing.T) {
	org := models.Org{Model: models.Model{ID: uuid.New()}}
	teamID := uuid.New()
	repo := mocks.NewTeamRepository(t)
	repo.On("Read", mock.Anything, mock.Anything, teamID).Return(models.Team{Model: models.Model{ID: teamID}, OrganizationID: org.ID}, nil)
	ctx, _ := newTeamTestContext(http.MethodPut, `{"role":"owner"}`, org, map[string]string{"teamID": teamID.String()})

	assertHTTPStatus(t, NewTeamController(repo, nil).SetRoleInProject(ctx), http.StatusBadRequest)
}

func TestTeamControllerSetRoleInProjectReplacesExistingRole(t *testing.T) {
	org := models.Org{Model: models.Model{ID: uuid.New()}}
	project := models.Project{Model: models.Model{ID: uuid.New()}}
	teamID := uuid.New()
	repo := mocks.NewTeamRepository(t)
	repo.On("Read", mock.Anything, mock.Anything, teamID).Return(models.Team{Model: models.Model{ID: teamID}, OrganizationID: org.ID}, nil)
	rbac := mocks.NewAccessControl(t)
	rbac.On("RevokeTeamRoleInProject", mock.Anything, teamID.String(), shared.RoleMember, project.ID.String()).Return(nil)
	rbac.On("RevokeTeamRoleInProject", mock.Anything, teamID.String(), shared.RoleAdmin, project.ID.String()).Return(nil)
	rbac.On("GrantTeamRoleInProject", mock.Anything, teamID.String(), shared.RoleAdmin, project.ID.String()).Return(nil)
	ctx, rec := newTeamTestContext(http.MethodPut, `{"role":"admin"}`, org, map[string]string{"teamID": teamID.String()})
	shared.SetRBAC(ctx, rbac)
	shared.SetProject(ctx, project)

	require.NoError(t, NewTeamController(repo, nil).SetRoleInProject(ctx))
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestProjectRemoveMemberRejectsTeamManagedUser(t *testing.T) {
	org := models.Org{Model: models.Model{ID: uuid.New()}}
	project := models.Project{Model: models.Model{ID: uuid.New()}}
	rbac := mocks.NewAccessControl(t)
	rbac.On("IsManagedViaTeamInProject", "alice", project.ID.String()).Return(true, nil)
	ctx, _ := newTeamTestContext(http.MethodDelete, "", org, map[string]string{"userID": "alice"})
	shared.SetRBAC(ctx, rbac)
	shared.SetProject(ctx, project)

	assertHTTPStatus(t, (&ProjectController{}).RemoveMember(ctx), http.StatusBadRequest)
	rbac.AssertNotCalled(t, "RevokeRoleInProject", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

func TestAssetRemoveMemberRejectsTeamManagedUser(t *testing.T) {
	org := models.Org{Model: models.Model{ID: uuid.New()}}
	asset := models.Asset{Model: models.Model{ID: uuid.New()}}
	rbac := mocks.NewAccessControl(t)
	rbac.On("IsManagedViaTeamInAsset", "alice", asset.ID.String()).Return(true, nil)
	ctx, _ := newTeamTestContext(http.MethodDelete, "", org, map[string]string{"userID": "alice"})
	shared.SetRBAC(ctx, rbac)
	shared.SetAsset(ctx, asset)

	assertHTTPStatus(t, (&AssetController{}).RemoveMember(ctx), http.StatusBadRequest)
	rbac.AssertNotCalled(t, "RevokeRoleInAsset", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}
