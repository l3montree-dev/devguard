// Copyright 2025 l3montree GmbH.
// SPDX-License-Identifier: AGPL-3.0-or-later

package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sync/errgroup"
)

const testProviderID = "k8s-devguard-image-inventory"

func setupExternalSubprojectContext(t *testing.T, f *TestFixture, ctx shared.Context, org models.Org, project models.Project) {
	t.Helper()
	shared.SetOrg(ctx, org)
	shared.SetProject(ctx, project)
	shared.SetProviderID(ctx, testProviderID)
	shared.SetRBAC(ctx, f.App.RBACProvider.GetDomainRBAC(org.ID.String()))
	session := NewUserSession(t, "test-user-id")
	shared.SetSession(ctx, session)
}

func countRows(t *testing.T, f *TestFixture, model any, query string, args ...any) int64 {
	t.Helper()
	var count int64
	assert.NoError(t, f.DB.Model(model).Where(query, args...).Count(&count).Error)
	return count
}

func TestHandleExternalSubprojectRequestUpdate(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		org, parentProject, _, _ := f.CreateOrgProjectAssetAndVersion()

		sbomBytes, err := os.ReadFile("testdata/empty-sbom.json")
		assert.NoError(t, err)

		app := echo.New()

		t.Run("should create project, asset, asset version and artifact on verb=update", func(t *testing.T) {
			body := dtos.ExternalSubprojectRequest{
				Verb:                    "update",
				ProjectExternalEntityID: "group-1",
				ProjectName:             "Group 1",
				AssetExternalEntityID:   "repo-1",
				AssetName:               "repo-1",
				AssetVersionName:        "main",
				Artifact:                "nginx:latest",
				Sbom:                    json.RawMessage(sbomBytes),
			}
			b, _ := json.Marshal(body)
			req := httptest.NewRequest("POST", "/external/"+testProviderID, bytes.NewBuffer(b))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			ctx := app.NewContext(req, rec)
			setupExternalSubprojectContext(t, f, ctx, org, parentProject)

			err := f.App.ProjectController.HandleExternalSubprojectRequest(ctx)
			assert.NoError(t, err)
			assert.Equal(t, 200, rec.Code)

			// project was created
			var createdProject models.Project
			assert.NoError(t, f.DB.Where("external_entity_id = ? AND external_entity_provider_id = ?", "group-1", testProviderID).First(&createdProject).Error)
			assert.Equal(t, "Group 1", createdProject.Name)

			// asset was created under that project
			var createdAsset models.Asset
			assert.NoError(t, f.DB.Where("external_entity_id = ? AND project_id = ?", "repo-1", createdProject.ID).First(&createdAsset).Error)

			// asset version was created
			var createdVersion models.AssetVersion
			assert.NoError(t, f.DB.Where("asset_id = ? AND name = ?", createdAsset.ID, "main").First(&createdVersion).Error)
			assert.True(t, createdVersion.DefaultBranch)

			// artifact was created
			var createdArtifact models.Artifact
			assert.NoError(t, f.DB.Where("asset_version_id = ? AND artifact_name = ?", createdVersion.ID, "nginx:latest").First(&createdArtifact).Error)
		})

		t.Run("should create sub-project when SubProjectExternalEntityID is set", func(t *testing.T) {
			body := dtos.ExternalSubprojectRequest{
				Verb:                       "update",
				ProjectExternalEntityID:    "group-2",
				ProjectName:                "Group 2",
				SubProjectExternalEntityID: "subgroup-2",
				SubProjectName:             "Subgroup 2",
				AssetExternalEntityID:      "repo-2",
				AssetName:                  "repo-2",
				AssetVersionName:           "main",
				Artifact:                   "app:latest",
				Sbom:                       json.RawMessage(sbomBytes),
			}
			b, _ := json.Marshal(body)
			req := httptest.NewRequest("POST", "/external/"+testProviderID, bytes.NewBuffer(b))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			ctx := app.NewContext(req, rec)
			setupExternalSubprojectContext(t, f, ctx, org, parentProject)

			err := f.App.ProjectController.HandleExternalSubprojectRequest(ctx)
			assert.NoError(t, err)
			assert.Equal(t, 200, rec.Code)

			var project models.Project
			assert.NoError(t, f.DB.Where("external_entity_id = ? AND external_entity_provider_id = ?", "group-2", testProviderID).First(&project).Error)

			var subProject models.Project
			assert.NoError(t, f.DB.Where("external_entity_id = ? AND parent_id = ?", "subgroup-2", project.ID).First(&subProject).Error)
			assert.Equal(t, "Subgroup 2", subProject.Name)

			var asset models.Asset
			assert.NoError(t, f.DB.Where("external_entity_id = ? AND project_id = ?", "repo-2", subProject.ID).First(&asset).Error)
		})

		t.Run("should return 400 when sbom is missing on verb=update", func(t *testing.T) {
			body := dtos.ExternalSubprojectRequest{
				Verb:                    "update",
				ProjectExternalEntityID: "group-3",
				ProjectName:             "Group 3",
				AssetExternalEntityID:   "repo-3",
				AssetName:               "repo-3",
				AssetVersionName:        "main",
				Artifact:                "app:latest",
			}
			b, _ := json.Marshal(body)
			req := httptest.NewRequest("POST", "/external/"+testProviderID, bytes.NewBuffer(b))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			ctx := app.NewContext(req, rec)
			setupExternalSubprojectContext(t, f, ctx, org, parentProject)

			err := f.App.ProjectController.HandleExternalSubprojectRequest(ctx)
			assert.Error(t, err)
			httpErr, ok := err.(*echo.HTTPError)
			assert.True(t, ok)
			assert.Equal(t, 400, httpErr.Code)
		})
	})
}

func TestHandleExternalSubprojectRequestCrossTenantTakeover(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		victimOrg := f.CreateOrg("victim-org")
		victimParent := f.CreateProject(victimOrg.ID, "victim-parent")
		attackerOrg := f.CreateOrg("attacker-org")
		attackerParent := f.CreateProject(attackerOrg.ID, "attacker-parent")

		sbomBytes, err := os.ReadFile("testdata/empty-sbom.json")
		assert.NoError(t, err)

		app := echo.New()

		send := func(org models.Org, parent models.Project, projectExtID, assetName string) error {
			body := dtos.ExternalSubprojectRequest{
				Verb:                    "update",
				ProjectExternalEntityID: projectExtID,
				ProjectName:             projectExtID,
				AssetExternalEntityID:   "takeover-repo",
				AssetName:               assetName,
				AssetVersionName:        "main",
				Artifact:                "takeover:latest",
				Sbom:                    json.RawMessage(sbomBytes),
			}
			b, _ := json.Marshal(body)
			req := httptest.NewRequest("POST", "/external/"+testProviderID, bytes.NewBuffer(b))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			ctx := app.NewContext(req, httptest.NewRecorder())
			setupExternalSubprojectContext(t, f, ctx, org, parent)
			return f.App.ProjectController.HandleExternalSubprojectRequest(ctx)
		}

		assert.NoError(t, send(victimOrg, victimParent, "takeover-group", "takeover-repo"))

		var victimProject models.Project
		assert.NoError(t, f.DB.Where("external_entity_id = ? AND organization_id = ?", "takeover-group", victimOrg.ID).First(&victimProject).Error)
		var victimAsset models.Asset
		assert.NoError(t, f.DB.Where("external_entity_id = ? AND project_id = ?", "takeover-repo", victimProject.ID).First(&victimAsset).Error)

		t.Run("should not move the victim project into the attacker organization", func(t *testing.T) {
			assert.Error(t, send(attackerOrg, attackerParent, "takeover-group", "takeover-repo"))

			var project models.Project
			assert.NoError(t, f.DB.First(&project, "id = ?", victimProject.ID).Error)
			assert.Equal(t, victimOrg.ID, project.OrganizationID)
			assert.Equal(t, victimParent.ID, *project.ParentID)
		})

		t.Run("should not move or modify the victim asset from an attacker project", func(t *testing.T) {
			assert.Error(t, send(attackerOrg, attackerParent, "attacker-group", "hijacked"))

			var asset models.Asset
			assert.NoError(t, f.DB.First(&asset, "id = ?", victimAsset.ID).Error)
			assert.Equal(t, victimProject.ID, asset.ProjectID)
			assert.Equal(t, "takeover-repo", asset.Name)
			assert.Zero(t, countRows(t, f, &models.AssetVersion{}, "asset_id = ?", victimAsset.ID)-1)
		})
	})
}

func TestHandleExternalSubprojectRequestDelete(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		org, parentProject, _, _ := f.CreateOrgProjectAssetAndVersion()

		sbomBytes, err := os.ReadFile("testdata/empty-sbom.json")
		assert.NoError(t, err)

		app := echo.New()

		createEntry := func(projectExtID, assetExtID, versionName, artifactName string) {
			body := dtos.ExternalSubprojectRequest{
				Verb:                    "update",
				ProjectExternalEntityID: projectExtID,
				ProjectName:             projectExtID,
				AssetExternalEntityID:   assetExtID,
				AssetName:               assetExtID,
				AssetVersionName:        versionName,
				Artifact:                artifactName,
				Sbom:                    json.RawMessage(sbomBytes),
			}
			b, _ := json.Marshal(body)
			req := httptest.NewRequest("POST", "/external/"+testProviderID, bytes.NewBuffer(b))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			ctx := app.NewContext(req, rec)
			setupExternalSubprojectContext(t, f, ctx, org, parentProject)
			assert.NoError(t, f.App.ProjectController.HandleExternalSubprojectRequest(ctx))
		}

		t.Run("should delete artifact and cascade to asset/version/project when last", func(t *testing.T) {
			createEntry("del-group-1", "del-repo-1", "main", "del-app:latest")

			body := dtos.ExternalSubprojectRequest{
				Verb:                    "delete",
				ProjectExternalEntityID: "del-group-1",
				AssetExternalEntityID:   "del-repo-1",
				AssetVersionName:        "main",
				Artifact:                "del-app:latest",
			}
			b, _ := json.Marshal(body)
			req := httptest.NewRequest("POST", "/external/"+testProviderID, bytes.NewBuffer(b))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			ctx := app.NewContext(req, rec)
			setupExternalSubprojectContext(t, f, ctx, org, parentProject)

			err = f.App.ProjectController.HandleExternalSubprojectRequest(ctx)
			assert.NoError(t, err)
			assert.Equal(t, 200, rec.Code)

			// artifact should be gone
			var artifact models.Artifact
			err = f.DB.Where("artifact_name = ?", "del-app:latest").First(&artifact).Error
			assert.Error(t, err)

			assert.Zero(t, countRows(t, f, &models.Asset{}, "external_entity_id = ?", "del-repo-1"))
			assert.Zero(t, countRows(t, f, &models.Project{}, "external_entity_id = ?", "del-group-1"))
		})

		t.Run("should keep asset version when other artifacts still reference it", func(t *testing.T) {
			createEntry("del-group-2", "del-repo-2", "main", "artifact-a:latest")
			createEntry("del-group-2", "del-repo-2", "main", "artifact-b:latest")

			body := dtos.ExternalSubprojectRequest{
				Verb:                    "delete",
				ProjectExternalEntityID: "del-group-2",
				AssetExternalEntityID:   "del-repo-2",
				AssetVersionName:        "main",
				Artifact:                "artifact-a:latest",
			}
			b, _ := json.Marshal(body)
			req := httptest.NewRequest("POST", "/external/"+testProviderID, bytes.NewBuffer(b))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			ctx := app.NewContext(req, rec)
			setupExternalSubprojectContext(t, f, ctx, org, parentProject)

			err = f.App.ProjectController.HandleExternalSubprojectRequest(ctx)
			assert.NoError(t, err)

			// asset version should still exist because artifact-b still references it
			var version models.AssetVersion
			err = f.DB.Joins("JOIN assets ON assets.id = asset_versions.asset_id").
				Where("assets.external_entity_id = ? AND asset_versions.name = ?", "del-repo-2", "main").
				First(&version).Error
			assert.NoError(t, err)
		})

		remove := func(projectExtID, assetExtID, artifactName string) error {
			return f.App.ProjectRepository.CleanupExternalProjectAssetVersion(context.Background(), nil, org.ID, testProviderID, projectExtID, assetExtID, "main", artifactName)
		}

		t.Run("should keep the project and its sub-projects when its last own asset is deleted", func(t *testing.T) {
			createEntry("del-group-3", "del-repo-3", "main", "ci:latest")

			var namespace models.Project
			assert.NoError(t, f.DB.Where("external_entity_id = ?", "del-group-3").First(&namespace).Error)
			subProjectID, providerID := "del-deployment-3", testProviderID
			subProject := models.Project{Name: subProjectID, Slug: subProjectID, OrganizationID: org.ID, ParentID: &namespace.ID, Type: models.ProjectTypeDynamic, ExternalEntityID: &subProjectID, ExternalEntityProviderID: &providerID}
			assert.NoError(t, f.DB.Create(&subProject).Error)

			assert.NoError(t, remove("del-group-3", "del-repo-3", "ci:latest"))

			assert.Zero(t, countRows(t, f, &models.Asset{}, "external_entity_id = ?", "del-repo-3"))
			assert.EqualValues(t, 1, countRows(t, f, &models.Project{}, "external_entity_id = ?", "del-group-3"))
			assert.EqualValues(t, 1, countRows(t, f, &models.Project{}, "external_entity_id = ?", subProjectID))
		})

		t.Run("should clean up an asset version which has no artifacts anymore", func(t *testing.T) {
			createEntry("del-group-4", "del-repo-4", "main", "stale:latest")
			assert.NoError(t, f.DB.Where("artifact_name = ?", "stale:latest").Delete(&models.Artifact{}).Error)

			assert.NoError(t, remove("del-group-4", "del-repo-4", "stale:latest"))

			assert.Zero(t, countRows(t, f, &models.Project{}, "external_entity_id = ?", "del-group-4"))
		})

		t.Run("should leave nothing behind when artifacts are deleted in parallel", func(t *testing.T) {
			var group errgroup.Group
			for i := range 8 {
				createEntry("del-group-5", "del-repo-5", "main", fmt.Sprintf("parallel-%d:latest", i))
			}
			for i := range 8 {
				group.Go(func() error {
					return remove("del-group-5", "del-repo-5", fmt.Sprintf("parallel-%d:latest", i))
				})
			}
			assert.NoError(t, group.Wait())

			assert.Zero(t, countRows(t, f, &models.Project{}, "external_entity_id = ?", "del-group-5"))
		})
	})
}

func TestListExternalSubprojects(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		org, parentProject, _, _ := f.CreateOrgProjectAssetAndVersion()

		sbomBytes, err := os.ReadFile("testdata/empty-sbom.json")
		assert.NoError(t, err)

		app := echo.New()

		createEntry := func(projectExtID, projectName, assetExtID, assetName, versionName, artifactName string) {
			body := dtos.ExternalSubprojectRequest{
				Verb:                    "update",
				ProjectExternalEntityID: projectExtID,
				ProjectName:             projectName,
				AssetExternalEntityID:   assetExtID,
				AssetName:               assetName,
				AssetVersionName:        versionName,
				Artifact:                artifactName,
				Sbom:                    json.RawMessage(sbomBytes),
			}
			b, _ := json.Marshal(body)
			req := httptest.NewRequest("POST", "/external/"+testProviderID, bytes.NewBuffer(b))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			ctx := app.NewContext(req, rec)
			setupExternalSubprojectContext(t, f, ctx, org, parentProject)
			assert.NoError(t, f.App.ProjectController.HandleExternalSubprojectRequest(ctx))
		}

		createEntry("list-group-1", "List Group 1", "list-repo-1", "list-repo-1", "main", "app:v1")
		createEntry("list-group-1", "List Group 1", "list-repo-1", "list-repo-1", "main", "sidecar:v1")
		createEntry("list-group-2", "List Group 2", "list-repo-2", "list-repo-2", "v1.0", "app:v1")

		t.Run("should return all projects with their assets and artifacts", func(t *testing.T) {
			req := httptest.NewRequest("GET", "/external/"+testProviderID, nil)
			rec := httptest.NewRecorder()
			ctx := app.NewContext(req, rec)
			setupExternalSubprojectContext(t, f, ctx, org, parentProject)

			err := f.App.ProjectController.ListExternalSubprojects(ctx)
			assert.NoError(t, err)
			assert.Equal(t, 200, rec.Code)

			var result []dtos.ProjectExternalEntityTree
			assert.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))

			assert.Len(t, result, 2)

			// find list-group-1
			var group1 *dtos.ProjectExternalEntityTree
			for i := range result {
				if result[i].ProjectExternalEntityID == "list-group-1" {
					group1 = &result[i]
				}
			}
			assert.NotNil(t, group1)
			assert.Len(t, group1.Assets, 1)
			assert.Len(t, group1.Assets[0].AssetVersions, 1)
			assert.ElementsMatch(t, []string{"app:v1", "sidecar:v1"}, group1.Assets[0].AssetVersions[0].Artifacts)
		})

		t.Run("should return empty list when no external projects exist for provider", func(t *testing.T) {
			req := httptest.NewRequest("GET", "/external/unknown-provider", nil)
			rec := httptest.NewRecorder()
			ctx := app.NewContext(req, rec)
			shared.SetOrg(ctx, org)
			shared.SetProject(ctx, parentProject)
			shared.SetProviderID(ctx, "unknown-provider")
			session := NewUserSession(t, "test-user-id")
			shared.SetSession(ctx, session)

			err := f.App.ProjectController.ListExternalSubprojects(ctx)
			assert.NoError(t, err)
			assert.Equal(t, 200, rec.Code)

			var result []dtos.ProjectExternalEntityTree
			assert.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
			assert.Empty(t, result)
		})
	})
}
