// Copyright (C) 2026 l3montree GmbH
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
	"context"
	"testing"
	"time"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests prove the statistics queries ported to the content-addressed
// (Merkle) SBOM storage produce correct results, since the recursive CTEs
// they rely on cannot be checked in a unit test.

func TestStatisticsQueriesAgainstMerkleSBOMs(t *testing.T) {
	db, _, terminate := InitDatabaseContainer("../initdb.sql")
	defer terminate()

	org, project, asset, assetVersion := CreateOrgProjectAndAssetAssetVersion(db)

	sbomRepo := repositories.NewSBOMRepository(db)
	statsRepo := repositories.NewStatisticsRepository(db)
	ctx := context.Background()

	// -- seed data ---------------------------------------------------------

	// two artifacts of the same asset both report the same direct component
	// "pkg:npm/shared@1.0.0" - it must be counted once per asset, not once
	// per artifact/SBOM.
	sharedTree := tree(map[string][]string{
		"root-ref": {"pkg:npm/shared@1.0.0"},
	})
	require.NoError(t, sbomRepo.SaveTree(ctx, nil, sbomFor(t, db, assetVersion, "artifact-one", "sbom:lock.json"), sharedTree))

	sharedTree2 := tree(map[string][]string{
		"root-ref": {"pkg:npm/shared@1.0.0"},
	})
	require.NoError(t, sbomRepo.SaveTree(ctx, nil, sbomFor(t, db, assetVersion, "artifact-two", "sbom:lock.json"), sharedTree2))

	// a transitive-only component, several levels deep, plus a golang
	// ecosystem component to prove ecosystem extraction works across
	// ecosystems.
	transitiveTree := tree(map[string][]string{
		"root-ref":                 {"pkg:npm/direct@1.0.0"},
		"pkg:npm/direct@1.0.0":     {"pkg:npm/transitive@1.0.0"},
		"pkg:npm/transitive@1.0.0": {"pkg:golang/deep-transitive@1.0.0"},
	})
	require.NoError(t, sbomRepo.SaveTree(ctx, nil, sbomFor(t, db, assetVersion, "artifact-three", "sbom:lock.json"), transitiveTree))
	// a second artifact of the same ref with the malicious component, the instance wide list shows it once per ref
	require.NoError(t, sbomRepo.SaveTree(ctx, nil, sbomFor(t, db, assetVersion, "artifact-four", "sbom:lock.json"), transitiveTree))

	// a malicious package, matched against a component in the tree above
	maliciousPkg := models.MaliciousPackage{
		ID:        "MAL-0001",
		Summary:   "evil package",
		Published: time.Now(),
		Modified:  time.Now(),
	}
	require.NoError(t, db.Create(&maliciousPkg).Error)
	maliciousComponent := models.MaliciousAffectedComponent{
		MaliciousPackageID: maliciousPkg.ID,
		PurlWithoutVersion: "pkg:npm/transitive",
		Ecosystem:          "npm",
		Version:            new("1.0.0"),
	}
	require.NoError(t, db.Create(&maliciousComponent).Error)

	// a components row so the average-age query has something to average
	published := time.Now().Add(-48 * time.Hour)
	require.NoError(t, db.Create(&models.Component{
		ID:        "pkg:npm/shared@1.0.0",
		Published: &published,
	}).Error)

	t.Run("FindMaliciousPackagesAcrossInstance lists a malicious component once per ref instance-wide", func(t *testing.T) {
		paged, err := statsRepo.FindMaliciousPackagesAcrossInstance(ctx, nil, shared.PageInfo{Page: 1, PageSize: 10})
		require.NoError(t, err)

		packages := paged.Data
		require.Len(t, packages, 1)
		assert.Equal(t, int64(1), paged.Total)
		assert.Equal(t, "MAL-0001", packages[0].MaliciousPackageID)
		assert.Equal(t, "pkg:npm/transitive@1.0.0", packages[0].Component)
		assert.Equal(t, org.Slug, packages[0].OrgSlug)
		assert.Equal(t, project.Slug, packages[0].ProjectSlug)
		assert.Equal(t, asset.Slug, packages[0].AssetSlug)
		assert.Equal(t, asset.Name, packages[0].AssetName)
		assert.Equal(t, assetVersion.Name, packages[0].AssetVersionName)
	})

	t.Run("GetTopComponentsAcrossInstance counts a component once per asset instance-wide", func(t *testing.T) {
		components, err := statsRepo.GetTopComponentsAcrossInstance(ctx, nil, 100)
		require.NoError(t, err)

		var found *dtoComponentOccurrence
		for _, c := range components {
			if c.PackageURL == "pkg:npm/shared@1.0.0" {
				found = &dtoComponentOccurrence{total: c.TotalAmount, relative: c.RelativeAmount}
			}
		}
		require.NotNil(t, found)
		assert.Equal(t, 1, found.total)
		assert.Positive(t, found.relative)
	})

}

type dtoComponentOccurrence struct {
	total    int
	relative float64
}
