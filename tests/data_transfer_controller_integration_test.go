package tests

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDataTransferImportEndpoints(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		org, project, asset, _ := f.CreateOrgProjectAssetAndVersion()

		export := func(handler func(shared.Context) error, set func(shared.Context)) []byte {
			rec := httptest.NewRecorder()
			ctx := echo.New().NewContext(httptest.NewRequest(http.MethodGet, "/export/", nil), rec)
			set(ctx)
			require.NoError(t, handler(ctx))
			return rec.Body.Bytes()
		}
		orgArchive := export(f.App.OrgController.ExportOrg, func(ctx shared.Context) { shared.SetOrg(ctx, org) })
		projectArchive := export(f.App.ProjectController.ExportProject, func(ctx shared.Context) { shared.SetProject(ctx, project) })
		assetArchive := export(f.App.AssetController.ExportAsset, func(ctx shared.Context) { shared.SetAsset(ctx, asset) })

		importRequest := func(archive []byte, target string, session shared.AuthSession) (shared.Context, *httptest.ResponseRecorder) {
			req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(archive))
			req.Header.Set(echo.HeaderContentType, "application/x-tar")
			rec := httptest.NewRecorder()
			ctx := echo.New().NewContext(req, rec)
			shared.SetSession(ctx, session)
			return ctx, rec
		}

		// the targets of project and asset archives, freshly created on an empty database
		resetWithTarget := func(t *testing.T) (models.Org, models.Project) {
			f.T = t
			f.ResetDatabase()
			targetOrg := f.CreateOrg("target-org")
			return targetOrg, f.CreateProject(targetOrg.ID, "target-project")
		}

		t.Run("org archive becomes a new org owned by the uploader", func(t *testing.T) {
			f.T = t
			f.ResetDatabase()
			userID := uuid.New().String()
			ctx, rec := importRequest(orgArchive, "/organizations/import/", NewUserSession(t, userID))

			require.NoError(t, f.App.OrgController.ImportOrg(ctx))
			assert.Equal(t, http.StatusCreated, rec.Code)
			assert.Contains(t, rec.Body.String(), org.ID.String())

			role, err := f.App.RBACProvider.GetDomainRBAC(org.ID.String()).GetDomainRole(userID)
			require.NoError(t, err)
			assert.Equal(t, shared.RoleOwner, role)
		})

		t.Run("project archive becomes a root project of the org", func(t *testing.T) {
			targetOrg, _ := resetWithTarget(t)
			ctx, rec := importRequest(projectArchive, "/organizations/target-org/import/", NewUserSession(t, uuid.New().String()))
			shared.SetOrg(ctx, targetOrg)

			require.NoError(t, f.App.OrgController.ImportProject(ctx))
			assert.Equal(t, http.StatusCreated, rec.Code)

			var imported models.Project
			require.NoError(t, f.DB.First(&imported, "id = ?", project.ID).Error)
			assert.Equal(t, targetOrg.ID, imported.OrganizationID)
			assert.Nil(t, imported.ParentID)
		})

		t.Run("project archive becomes a sub project", func(t *testing.T) {
			targetOrg, targetProject := resetWithTarget(t)
			ctx, rec := importRequest(projectArchive, "/organizations/target-org/projects/target-project/import/?type=project", NewUserSession(t, uuid.New().String()))
			shared.SetOrg(ctx, targetOrg)
			shared.SetProject(ctx, targetProject)

			require.NoError(t, f.App.ProjectController.Import(ctx))
			assert.Equal(t, http.StatusCreated, rec.Code)

			var imported models.Project
			require.NoError(t, f.DB.First(&imported, "id = ?", project.ID).Error)
			assert.Equal(t, &targetProject.ID, imported.ParentID)
		})

		t.Run("asset archive becomes an asset of the project", func(t *testing.T) {
			targetOrg, targetProject := resetWithTarget(t)
			ctx, rec := importRequest(assetArchive, "/organizations/target-org/projects/target-project/import/?type=asset", NewUserSession(t, uuid.New().String()))
			shared.SetOrg(ctx, targetOrg)
			shared.SetProject(ctx, targetProject)

			require.NoError(t, f.App.ProjectController.Import(ctx))
			assert.Equal(t, http.StatusCreated, rec.Code)

			var imported models.Asset
			require.NoError(t, f.DB.First(&imported, "id = ?", asset.ID).Error)
			assert.Equal(t, targetProject.ID, imported.ProjectID)
		})

		t.Run("project import needs the archive type", func(t *testing.T) {
			targetOrg, targetProject := resetWithTarget(t)
			ctx, _ := importRequest(assetArchive, "/organizations/target-org/projects/target-project/import/", NewUserSession(t, uuid.New().String()))
			shared.SetOrg(ctx, targetOrg)
			shared.SetProject(ctx, targetProject)

			var httpErr *echo.HTTPError
			require.ErrorAs(t, f.App.ProjectController.Import(ctx), &httpErr)
			assert.Equal(t, http.StatusBadRequest, httpErr.Code)
		})

		t.Run("a failed import is a bad request and imports nothing", func(t *testing.T) {
			targetOrg, targetProject := resetWithTarget(t)
			// an asset archive sent as project archive
			ctx, _ := importRequest(assetArchive, "/organizations/target-org/projects/target-project/import/?type=project", NewUserSession(t, uuid.New().String()))
			shared.SetOrg(ctx, targetOrg)
			shared.SetProject(ctx, targetProject)

			var httpErr *echo.HTTPError
			require.ErrorAs(t, f.App.ProjectController.Import(ctx), &httpErr)
			assert.Equal(t, http.StatusBadRequest, httpErr.Code)
			var assetCount int64
			require.NoError(t, f.DB.Model(&models.Asset{}).Count(&assetCount).Error)
			assert.Zero(t, assetCount)
		})

		t.Run("only users can become the owner of an import", func(t *testing.T) {
			f.T = t
			f.ResetDatabase()
			orgToken := shared.NewSession(org.ID.String(), shared.SessionActorOrg, nil, false)
			ctx, _ := importRequest(orgArchive, "/organizations/import/", orgToken)

			var httpErr *echo.HTTPError
			require.ErrorAs(t, f.App.OrgController.ImportOrg(ctx), &httpErr)
			assert.Equal(t, http.StatusForbidden, httpErr.Code)
		})
	})
}
