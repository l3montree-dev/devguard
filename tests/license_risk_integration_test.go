// Copyright (C) 2024 Tim Bastin, l3montree GmbH
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
package tests

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events/listeners"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"go.uber.org/fx"
)

func TestLicenseRiskArtifactAssociation(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		// Create test org/project/asset/version using FX helper
		_, _, _, assetVersion := f.CreateOrgProjectAssetAndVersion()

		t.Run("License risk is created and associated with multiple artifacts", func(t *testing.T) {
			// Create a component with an invalid license
			componentWithInvalidLicense := models.Component{
				ID:      "pkg:npm/test-package@1.0.0",
				License: new("PROPRIETARY"),
			}

			// Persist the component
			assert.NoError(t, f.DB.Create(&componentWithInvalidLicense).Error)

			// Create two artifact records
			artifact1 := models.Artifact{
				ArtifactName:   "artifact-1",
				AssetVersionID: assetVersion.ID,
				AssetID:        assetVersion.AssetID,
			}
			artifact2 := models.Artifact{
				ArtifactName:   "artifact-2",
				AssetVersionID: assetVersion.ID,
				AssetID:        assetVersion.AssetID,
			}
			assert.NoError(t, f.DB.Create(&artifact1).Error)
			assert.NoError(t, f.DB.Create(&artifact2).Error)

			// First run: detect risk for artifact-1 using FX-injected service
			err := f.App.LicenseRiskService.FindLicenseRisksInComponents(context.Background(), nil, "system", nil, assetVersion, []models.Component{componentWithInvalidLicense}, []string{componentWithInvalidLicense.ID}, artifact1)
			assert.NoError(t, err)

			// Verify license risk exists and is associated with artifact-1
			var risksAfterFirst []models.LicenseRisk
			err = f.DB.Preload("Artifacts").Where("asset_version_id = ?", assetVersion.ID).Find(&risksAfterFirst).Error
			assert.NoError(t, err)
			assert.Len(t, risksAfterFirst, 1)
			assert.Equal(t, "artifact-1", risksAfterFirst[0].Artifacts[0].ArtifactName)

			// Second run: process same component for artifact-2
			err = f.App.LicenseRiskService.FindLicenseRisksInComponents(context.Background(), nil, "system", nil, assetVersion, []models.Component{componentWithInvalidLicense}, []string{componentWithInvalidLicense.ID}, artifact2)
			assert.NoError(t, err)

			// Verify the license risk is now associated with both artifacts
			var risksFinal []models.LicenseRisk
			err = f.DB.Preload("Artifacts").Where("asset_version_id = ?", assetVersion.ID).Find(&risksFinal).Error
			assert.NoError(t, err)
			assert.Len(t, risksFinal, 1)

			// Collect artifact names
			names := make([]string, 0, len(risksFinal[0].Artifacts))
			for _, a := range risksFinal[0].Artifacts {
				names = append(names, a.ArtifactName)
			}
			assert.ElementsMatch(t, []string{"artifact-1", "artifact-2"}, names)

			// Sanity: ensure vuln events were created
			var events []models.VulnEvent
			err = f.DB.Where("license_risk_id IS NOT NULL").Find(&events).Error
			assert.NoError(t, err)
			assert.Equal(t, 1, len(events))
		})
	})
}

func TestLicenseRiskFromOtherBranchIsAssociatedWithArtifact(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		_, _, asset, mainVersion := f.CreateOrgProjectAssetAndVersion()

		featureVersion := models.AssetVersion{
			Name:          "feature-branch",
			AssetID:       asset.ID,
			DefaultBranch: false,
			Slug:          "feature-branch",
			Type:          "branch",
		}
		assert.NoError(t, f.DB.Create(&featureVersion).Error)

		comp := models.Component{
			ID:      "pkg:npm/branch-license-package@1.0.0",
			License: new("PROPRIETARY"),
		}
		assert.NoError(t, f.DB.Create(&comp).Error)

		mainArtifact := models.Artifact{ArtifactName: "artifact", AssetVersionID: mainVersion.ID, AssetID: asset.ID}
		featureArtifact := models.Artifact{ArtifactName: "artifact", AssetVersionID: featureVersion.ID, AssetID: asset.ID}
		assert.NoError(t, f.DB.Create(&mainArtifact).Error)
		assert.NoError(t, f.DB.Create(&featureArtifact).Error)

		// detected on main first - the feature branch takes the risk over from main
		assert.NoError(t, f.App.LicenseRiskService.FindLicenseRisksInComponents(context.Background(), nil, "system", nil, mainVersion, []models.Component{comp}, []string{comp.ID}, mainArtifact))
		assert.NoError(t, f.App.LicenseRiskService.FindLicenseRisksInComponents(context.Background(), nil, "system", nil, featureVersion, []models.Component{comp}, []string{comp.ID}, featureArtifact))

		var featureRisks []models.LicenseRisk
		assert.NoError(t, f.DB.Preload("Artifacts").Where("asset_version_id = ?", featureVersion.ID).Find(&featureRisks).Error)
		assert.Len(t, featureRisks, 1)
		assert.Len(t, featureRisks[0].Artifacts, 1)

		// an orphaned risk would be deleted here
		assert.NoError(t, f.DB.Exec(repositories.CleanupOrphanedRecordsSQL).Error)

		var count int64
		assert.NoError(t, f.DB.Model(&models.LicenseRisk{}).Where("asset_version_id = ?", featureVersion.ID).Count(&count).Error)
		assert.Equal(t, int64(1), count)
	})
}

func TestLicenseRiskClosedOnceTheLicenseIsValid(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		_, _, asset, assetVersion := f.CreateOrgProjectAssetAndVersion()

		// Component starts with an invalid license
		comp := models.Component{
			ID:      "pkg:npm/bad-license-package@1.0.0",
			License: new("PROPRIETARY"),
		}
		assert.NoError(t, f.DB.Create(&comp).Error)

		artifact := models.Artifact{
			ArtifactName:   "test-artifact",
			AssetVersionID: assetVersion.ID,
			AssetID:        assetVersion.AssetID,
		}
		assert.NoError(t, f.DB.Create(&artifact).Error)

		// Store the component in an SBOM so the pipeline step can find it
		assert.NoError(t, seedDirectDependencies(f.DB, assetVersion, artifact.ArtifactName, comp.ID))

		runner := f.CreateDaemonRunner()
		runner.SetDebugOptions(listeners.DebugOptions{LimitToStages: []string{listeners.StageFindLicenseRisks}})

		// Open the license risk
		assert.NoError(t, runner.RunDaemonPipelineForAsset(context.Background(), asset.ID))

		risks, err := f.App.LicenseRiskRepository.GetByAssetID(context.Background(), nil, asset.ID)
		assert.NoError(t, err)
		assert.Len(t, risks, 1)
		assert.Equal(t, dtos.VulnStateOpen, risks[0].State)

		// The license of the component is valid now
		assert.NoError(t, f.DB.Model(&comp).Update("license", "MIT").Error)

		assert.NoError(t, runner.RunDaemonPipelineForAsset(context.Background(), asset.ID))

		risks, err = f.App.LicenseRiskRepository.GetByAssetID(context.Background(), nil, asset.ID)
		assert.NoError(t, err)
		assert.Len(t, risks, 1)
		assert.Equal(t, dtos.VulnStateFixed, risks[0].State, "license risk should be closed once the license is valid")
		assert.Equal(t, "MIT", *risks[0].FinalLicenseDecision)
	})
}

// license = NULL means the component is not enriched yet - the risk is still unknown and must not be closed as if the component was removed
func TestLicenseRiskStaysOpenWhileComponentIsNotEnriched(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		_, _, asset, assetVersion := f.CreateOrgProjectAssetAndVersion()

		comp := models.Component{ID: "pkg:npm/not-enriched-package@1.0.0", License: new("PROPRIETARY")}
		assert.NoError(t, f.DB.Create(&comp).Error)
		artifact := models.Artifact{ArtifactName: "test-artifact", AssetVersionID: assetVersion.ID, AssetID: assetVersion.AssetID}
		assert.NoError(t, f.DB.Create(&artifact).Error)
		assert.NoError(t, seedDirectDependencies(f.DB, assetVersion, artifact.ArtifactName, comp.ID))

		runner := f.CreateDaemonRunner()
		runner.SetDebugOptions(listeners.DebugOptions{LimitToStages: []string{listeners.StageFindLicenseRisks}})
		assert.NoError(t, runner.RunDaemonPipelineForAsset(context.Background(), asset.ID))

		assertOpen := func(t *testing.T) {
			risks, err := f.App.LicenseRiskRepository.GetByAssetID(context.Background(), nil, asset.ID)
			assert.NoError(t, err)
			if assert.Len(t, risks, 1) {
				assert.Equal(t, dtos.VulnStateOpen, risks[0].State)
			}
		}
		assertOpen(t)

		t.Run("license not enriched yet", func(t *testing.T) {
			assert.NoError(t, f.DB.Model(&comp).Update("license", nil).Error)
			assert.NoError(t, runner.RunDaemonPipelineForAsset(context.Background(), asset.ID))
			assertOpen(t)
		})

		t.Run("component row not synced yet", func(t *testing.T) {
			assert.NoError(t, f.DB.Delete(&comp).Error)
			assert.NoError(t, runner.RunDaemonPipelineForAsset(context.Background(), asset.ID))
			assertOpen(t)
		})
	})
}

// every scan used to fix the already fixed license risks again and added the same event over and over
func TestLicenseRiskIsFixedOnlyOnce(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		_, _, _, assetVersion := f.CreateOrgProjectAssetAndVersion()

		countEvents := func(t *testing.T, eventType dtos.VulnEventType) int64 {
			var count int64
			assert.NoError(t, f.DB.Model(&models.VulnEvent{}).
				Where("license_risk_id IS NOT NULL AND type = ?", eventType).
				Count(&count).Error)
			return count
		}

		t.Run("component removed", func(t *testing.T) {
			comp := models.Component{ID: "pkg:npm/removed-package@1.0.0", License: new("PROPRIETARY")}
			assert.NoError(t, f.DB.Create(&comp).Error)
			artifact := models.Artifact{ArtifactName: "removed-artifact", AssetVersionID: assetVersion.ID, AssetID: assetVersion.AssetID}
			assert.NoError(t, f.DB.Create(&artifact).Error)

			assert.NoError(t, f.App.LicenseRiskService.FindLicenseRisksInComponents(context.Background(), nil, "system", nil, assetVersion, []models.Component{comp}, []string{comp.ID}, artifact))

			for range 3 {
				assert.NoError(t, f.App.LicenseRiskService.FindLicenseRisksInComponents(context.Background(), nil, "system", nil, assetVersion, []models.Component{}, []string{}, artifact))
			}

			assert.Equal(t, int64(1), countEvents(t, dtos.EventTypeFixed))
		})

		t.Run("license valid now", func(t *testing.T) {
			comp := models.Component{ID: "pkg:npm/relicensed-package@1.0.0", License: new("PROPRIETARY")}
			assert.NoError(t, f.DB.Create(&comp).Error)
			artifact := models.Artifact{ArtifactName: "relicensed-artifact", AssetVersionID: assetVersion.ID, AssetID: assetVersion.AssetID}
			assert.NoError(t, f.DB.Create(&artifact).Error)

			assert.NoError(t, f.App.LicenseRiskService.FindLicenseRisksInComponents(context.Background(), nil, "system", nil, assetVersion, []models.Component{comp}, []string{comp.ID}, artifact))

			comp.License = new("MIT")
			for range 3 {
				assert.NoError(t, f.App.LicenseRiskService.FindLicenseRisksInComponents(context.Background(), nil, "system", nil, assetVersion, []models.Component{comp}, []string{comp.ID}, artifact))
			}

			assert.Equal(t, int64(1), countEvents(t, dtos.EventTypeLicenseDecision))
		})
	})
}

func getSBOMWithWithLicenseRisk() io.Reader {
	file, err := os.Open("testdata/sbom-with-license-risk.json")
	if err != nil {
		panic(err)
	}
	defer file.Close()

	content, err := io.ReadAll(file)
	if err != nil {
		panic(err)
	}
	return bytes.NewReader(content)
}

func TestLicenseRiskLifecycleManagement(t *testing.T) {
	t.Parallel()
	artifactName := "main"

	mockOpenSourceInsightService := mocks.NewOpenSourceInsightService(t)
	mockOpenSourceInsightService.On("GetVersion", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(dtos.OpenSourceInsightsVersionResponse{
		Licenses: []string{},
	}, nil)

	WithTestAppOptions(t, "../initdb.sql", TestAppOptions{
		SuppressLogs: true,
		ExtraOptions: []fx.Option{
			fx.Decorate(func() shared.OpenSourceInsightService {
				return mockOpenSourceInsightService
			}),
		},
	}, func(f *TestFixture) {
		controller := f.App.ScanController

		app := echo.New()

		org, project, asset, assetVersion := f.CreateOrgProjectAssetAndVersion()
		setupContext := func(ctx shared.Context) {
			authSession := NewUserSession(t, "abc")
			shared.SetAsset(ctx, asset)
			shared.SetProject(ctx, project)
			shared.SetOrg(ctx, org)
			shared.SetSession(ctx, authSession)
		}

		artifact := models.Artifact{
			ArtifactName:   artifactName,
			AssetID:        asset.ID,
			AssetVersionID: assetVersion.ID,
		}
		assert.NoError(t, f.DB.Create(&artifact).Error)

		// the upload only syncs and enriches the components, the license risks follow with the next pipeline run
		runner := f.CreateDaemonRunner()
		runner.SetDebugOptions(listeners.DebugOptions{LimitToStages: []string{listeners.StageFindLicenseRisks}})

		t.Run("should copy all events when license risk is found on different branches", func(t *testing.T) {
			recorder := httptest.NewRecorder()
			sbomFile := getSBOMWithWithLicenseRisk()
			req := httptest.NewRequest("POST", "/vulndb/scan/normalized-sboms", sbomFile)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Artifact-Name", artifactName)
			req.Header.Set("X-Asset-Default-Branch", "main")
			req.Header.Set("X-Asset-Ref", assetVersion.Name)
			ctx := app.NewContext(req, recorder)
			setupContext(ctx)

			err := controller.ScanDependencyVulnFromProject(ctx)
			assert.Nil(t, err)
			assert.Equal(t, 200, recorder.Code)
			assert.NoError(t, runner.RunDaemonPipelineForAsset(context.Background(), asset.ID))

			// Use FX-injected repository (now with GetByAssetID in interface)
			risks, err := f.App.LicenseRiskRepository.GetByAssetID(context.Background(), nil, asset.ID)
			assert.Nil(t, err)
			assert.Len(t, risks, 1)

			// accept the risk
			risk := risks[0]
			assert.Equal(t, dtos.VulnStateOpen, risk.State)

			risk.State = dtos.VulnStateAccepted
			assert.NoError(t, f.DB.Save(&risk).Error)

			// create a new asset version to simulate a scan from a different branch
			newAssetVersion := models.AssetVersion{
				AssetID: asset.ID,
				Name:    "feature-branch",
			}
			assert.NoError(t, f.DB.Create(&newAssetVersion).Error)

			recorder = httptest.NewRecorder()
			sbomFile = getSBOMWithWithLicenseRisk()
			req = httptest.NewRequest("POST", "/vulndb/scan/normalized-sboms", sbomFile)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Artifact-Name", artifactName)
			req.Header.Set("X-Asset-Default-Branch", "main")
			req.Header.Set("X-Asset-Ref", newAssetVersion.Name)
			ctx = app.NewContext(req, recorder)
			setupContext(ctx)

			err = controller.ScanDependencyVulnFromProject(ctx)
			assert.Nil(t, err)
			assert.Equal(t, 200, recorder.Code)
			assert.NoError(t, runner.RunDaemonPipelineForAsset(context.Background(), asset.ID))

			// Use FX-injected repository (now with GetByAssetID in interface)
			risks, err = f.App.LicenseRiskRepository.GetByAssetID(context.Background(), nil, asset.ID)
			assert.Nil(t, err)
			assert.Len(t, risks, 2)

			risks, err = f.App.LicenseRiskRepository.GetLicenseRisksByOtherAssetVersions(context.Background(), nil, newAssetVersion.ID, asset.ID)
			assert.Nil(t, err)
			assert.Len(t, risks, 1)
			newRisk := risks[0]
			assert.Equal(t, dtos.VulnStateAccepted, newRisk.State)
		})
	})
}

func TestLicenseRiskConcurrentArtifacts(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		_, _, _, assetVersion := f.CreateOrgProjectAssetAndVersion()

		component := models.Component{ID: "pkg:npm/test-package@1.0.0", License: new("PROPRIETARY")}
		assert.NoError(t, f.DB.Create(&component).Error)

		const artifacts = 4
		created := make([]models.Artifact, 0, artifacts)
		for i := range artifacts {
			a := models.Artifact{ArtifactName: fmt.Sprintf("artifact-%d", i), AssetVersionID: assetVersion.ID, AssetID: assetVersion.AssetID}
			assert.NoError(t, f.DB.Create(&a).Error)
			created = append(created, a)
		}

		var wg sync.WaitGroup
		errs := make([]error, artifacts)
		for i, artifact := range created {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = f.App.LicenseRiskService.FindLicenseRisksInComponents(context.Background(), nil, "system", nil, assetVersion, []models.Component{component}, []string{component.ID}, artifact)
			}()
		}
		wg.Wait()

		for i, err := range errs {
			assert.NoError(t, err, "artifact %d", i)
		}

		var risks []models.LicenseRisk
		assert.NoError(t, f.DB.Preload("Artifacts").Where("asset_version_id = ?", assetVersion.ID).Find(&risks).Error)
		assert.Len(t, risks, 1)
		if len(risks) == 1 {
			assert.Len(t, risks[0].Artifacts, artifacts)
		}
	})
}
