package tests

import (
	"context"
	"testing"
	"time"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSyncComponents(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		_, _, asset, assetVersion := f.CreateOrgProjectAssetAndVersion()

		sbomComponentID := "pkg:npm/in-sbom@1.0.0"
		staleComponentID := "pkg:npm/stale@1.0.0"
		require.NoError(t, seedDirectDependencies(f.DB, assetVersion, "test-artifact", sbomComponentID))
		require.NoError(t, f.DB.Create(&models.Component{ID: staleComponentID}).Error)

		licenseRisk := models.LicenseRisk{
			Vulnerability:    models.Vulnerability{AssetVersionID: assetVersion.ID, AssetID: asset.ID, State: dtos.VulnStateOpen},
			AssetVersionName: assetVersion.Name,
			ComponentPurl:    staleComponentID,
		}
		require.NoError(t, f.DB.Create(&licenseRisk).Error)

		require.NoError(t, f.CreateDaemonRunner().SyncComponents(context.Background()))

		var componentIDs []string
		require.NoError(t, f.DB.Model(&models.Component{}).Pluck("id", &componentIDs).Error)
		assert.Equal(t, []string{sbomComponentID}, componentIDs, "only the components of the sbom merkle nodes should remain, without the merkle root")
		assert.NotContains(t, componentIDs, normalize.MerkleRootID)

		var licenseRiskCount int64
		require.NoError(t, f.DB.Model(&models.LicenseRisk{}).Where("id = ?", licenseRisk.ID).Count(&licenseRiskCount).Error)
		assert.Equal(t, int64(1), licenseRiskCount, "deleting a component must not delete its license risks")

		due, err := f.App.ComponentRepository.FindDueForEnrichment(context.Background(), nil, "", 100)
		require.NoError(t, err)
		assert.Equal(t, []string{sbomComponentID}, utils.Map(due, func(c models.Component) string { return c.ID }), "synced components are due for enrichment")
	})
}

// enrichment_next_try = NULL marks a component as enriched - gorm must not replace a nil with the column default
func TestComponentEnrichmentMarker(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		ctx := context.Background()
		readNextTry := func(id string) *time.Time {
			var component models.Component
			require.NoError(t, f.DB.First(&component, "id = ?", id).Error)
			return component.EnrichmentNextTry
		}

		existing := models.Component{ID: "pkg:npm/existing@1.0.0", EnrichmentNextTry: new(time.Now())}
		require.NoError(t, f.DB.Create(&existing).Error)
		existing.License = new("MIT")
		existing.EnrichmentNextTry = nil
		newlyEnriched := models.Component{ID: "pkg:npm/newly-enriched@1.0.0", License: new("MIT")}
		require.NoError(t, f.App.ComponentRepository.SaveBatch(ctx, nil, []models.Component{existing, newlyEnriched}))

		assert.Nil(t, readNextTry(existing.ID), "saving an enriched component clears the marker")
		assert.Nil(t, readNextTry(newlyEnriched.ID), "an enriched component inserted by a save must not get the default")

		due, err := f.App.ComponentRepository.FindDueForEnrichment(ctx, nil, "", 100)
		require.NoError(t, err)
		dueIDs := utils.Map(due, func(c models.Component) string { return c.ID })
		assert.NotContains(t, dueIDs, existing.ID)
		assert.NotContains(t, dueIDs, newlyEnriched.ID)
	})
}
