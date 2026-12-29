package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/fx"
)

func TestHandleLookup(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		// Create test data using FX helper
		_, _, asset1, _ := f.CreateOrgProjectAssetAndVersion()

		app := echo.New()

		t.Run("should return 404 if there is no matching entity", func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/lookup", nil)
			query := req.URL.Query()
			query.Add("provider", "gitlab")
			query.Add("id", "123")
			req.URL.RawQuery = query.Encode()
			ctx := app.NewContext(req, rec)

			// Use FX-injected controller
			err := f.App.AssetController.HandleLookup(ctx)
			assert.Error(t, err)
			httpErr, ok := err.(*echo.HTTPError)
			assert.True(t, ok)
			assert.Equal(t, 404, httpErr.Code)
		})

		t.Run("should find the asset and return the correct values", func(t *testing.T) {
			// update the asset to have a external entity provider and external entity id
			asset1.ExternalEntityProviderID = new("gitlab")
			asset1.ExternalEntityID = new("123")

			// save the updated asset using FX-injected repository
			assert.Nil(t, f.App.AssetRepository.Save(context.Background(), nil, &asset1))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/lookup", nil)
			query := req.URL.Query()
			query.Add("provider", "gitlab")
			query.Add("id", "123")
			req.URL.RawQuery = query.Encode()
			ctx := app.NewContext(req, rec)

			// Use FX-injected controller
			err := f.App.AssetController.HandleLookup(ctx)
			assert.Nil(t, err)

			var response dtos.LookupResponse
			json.Unmarshal(rec.Body.Bytes(), &response) // nolint:errcheck
			// expect the values to be correct
			assert.Equal(t, "test-org", response.Org)
			assert.Equal(t, "test-project", response.Project)
			assert.Equal(t, "test-asset", response.Asset)
			assert.Equal(t, "/api/v1/organizations/test-org/projects/test-project/assets/test-asset", response.Link)
		})
	})
}

func TestAssetUpdate(t *testing.T) {
	t.Parallel()
	t.Run("should be possible to enable the ticket range", func(t *testing.T) {
		// Mock third-party integration
		thirdPartyIntegration := mocks.NewIntegrationAggregate(t)
		thirdPartyIntegration.On("CreateLabels", mock.Anything, mock.Anything).Return(nil)

		WithTestAppOptions(t, "../initdb.sql", TestAppOptions{
			SuppressLogs: true,
			ExtraOptions: []fx.Option{fx.Decorate(func() shared.IntegrationAggregate {
				return thirdPartyIntegration
			})},
		}, func(f *TestFixture) {
			// Create test data using FX helper
			org, project, asset1, _ := f.CreateOrgProjectAssetAndVersion()

			updateRequest := dtos.AssetPatchRequest{
				Name:                     new("test-asset"),
				Description:              new("test description"),
				TicketRangeCelExpression: new(`vuln.cve != null && vuln.cve.cvss >= 7`),
			}

			updateRequestBytes, err := json.Marshal(updateRequest)
			assert.Nil(t, err)

			app := echo.New()
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("PATCH", "/api/v1/organizations/"+org.Slug+"/projects/"+project.Slug+"/assets/"+asset1.Slug, bytes.NewBuffer(updateRequestBytes))
			ctx := app.NewContext(req, rec)

			rbac := mocks.NewAccessControl(t)
			rbac.On("GetAllMembersOfAsset", asset1.ID.String()).Return(nil, nil)
			rbac.On("GetInvitationsOfAsset", asset1.ID.String()).Return(map[string]shared.Role{}, nil)

			shared.SetOrg(ctx, org)
			shared.SetProject(ctx, project)
			shared.SetAsset(ctx, asset1)
			shared.SetRBAC(ctx, rbac)

			// Use FX-injected controller
			err = f.App.AssetController.Update(ctx)
			assert.Nil(t, err)

			// Use FX-injected repository to verify
			updatedAsset, err := f.App.AssetRepository.Read(context.Background(), nil, asset1.ID)
			assert.Nil(t, err)

			assert.Equal(t, `vuln.cve != null && vuln.cve.cvss >= 7`, *updatedAsset.TicketRangeCelExpression)
		})
	})
}

func TestAssetUpdateRejectsForeignIntegrationRepositoryID(t *testing.T) {
	t.Parallel()
	thirdPartyIntegration := mocks.NewIntegrationAggregate(t)
	thirdPartyIntegration.On("CreateLabels", mock.Anything, mock.Anything).Return(nil).Maybe()

	WithTestAppOptions(t, "../initdb.sql", TestAppOptions{
		SuppressLogs: true,
		ExtraOptions: []fx.Option{fx.Decorate(func() shared.IntegrationAggregate {
			return thirdPartyIntegration
		})},
	}, func(f *TestFixture) {
		org, project, asset, _ := f.CreateOrgProjectAssetAndVersion()
		victimOrg := f.CreateOrg("victim-org")

		victimGitlab := models.GitLabIntegration{Name: "victim gitlab", AccessToken: "glpat-victim", GitLabURL: "https://gitlab.example.com", OrgID: victimOrg.ID}
		assert.NoError(t, f.DB.Create(&victimGitlab).Error)
		victimJira := models.JiraIntegration{Name: "victim jira", AccessToken: "jira-victim", URL: "https://jira.example.com", OrgID: victimOrg.ID}
		assert.NoError(t, f.DB.Create(&victimJira).Error)
		victimRedmine := models.RedmineIntegration{Name: "victim redmine", AccessToken: "redmine-victim", URL: "https://redmine.example.com", OrgID: victimOrg.ID}
		assert.NoError(t, f.DB.Create(&victimRedmine).Error)
		ownGitlab := models.GitLabIntegration{Name: "own gitlab", AccessToken: "glpat-own", GitLabURL: "https://gitlab.example.com", OrgID: org.ID}
		assert.NoError(t, f.DB.Create(&ownGitlab).Error)

		patch := func(repositoryID string) error {
			body, err := json.Marshal(dtos.AssetPatchRequest{RepositoryID: &repositoryID})
			assert.NoError(t, err)

			req := httptest.NewRequest("PATCH", "/api/v1/organizations/"+org.Slug+"/projects/"+project.Slug+"/assets/"+asset.Slug, bytes.NewBuffer(body))
			ctx := echo.New().NewContext(req, httptest.NewRecorder())

			rbac := mocks.NewAccessControl(t)
			rbac.On("GetAllMembersOfAsset", asset.ID.String()).Return(nil, nil).Maybe()
			rbac.On("GetInvitationsOfAsset", asset.ID.String()).Return(map[string]shared.Role{}, nil).Maybe()

			shared.SetOrg(ctx, org)
			shared.SetProject(ctx, project)
			shared.SetAsset(ctx, asset)
			shared.SetRBAC(ctx, rbac)

			return f.App.AssetController.Update(ctx)
		}

		for _, repositoryID := range []string{
			"gitlab:" + victimGitlab.ID.String() + ":4242",
			"jira:" + victimJira.ID.String() + ":4242",
			"redmine:" + victimRedmine.ID.String() + ":4242",
		} {
			t.Run("should reject "+repositoryID, func(t *testing.T) {
				patchErr := patch(repositoryID)

				updated, err := f.App.AssetRepository.Read(context.Background(), nil, asset.ID)
				assert.NoError(t, err)
				assert.NotEqual(t, &repositoryID, updated.RepositoryID)

				var httpErr *echo.HTTPError
				require.ErrorAs(t, patchErr, &httpErr)
				assert.Equal(t, 403, httpErr.Code)
			})
		}

		t.Run("should accept an integration of the own organization", func(t *testing.T) {
			repositoryID := "gitlab:" + ownGitlab.ID.String() + ":4242"
			assert.NoError(t, patch(repositoryID))

			updated, err := f.App.AssetRepository.Read(context.Background(), nil, asset.ID)
			assert.NoError(t, err)
			assert.Equal(t, repositoryID, *updated.RepositoryID)
		})
	})
}
