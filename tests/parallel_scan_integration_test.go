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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/vulndb"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Pipelines often scan several artifacts of a branch at once. The scans store the same sbom subtrees
// and update the same vulnerabilities, each in one long transaction:
//   - they have to lock the rows in the same order, otherwise postgres aborts them as a deadlock
//     (https://github.com/l3montree-dev/devguard/issues/3034)
//   - they must not need a second connection from the pool while holding the one of the transaction,
//     otherwise more scans than connections wait for each other forever. The pool of the tests has 5.
func TestParallelScansOfTheSameBranch(t *testing.T) {
	t.Parallel()
	const components, artifacts, rounds = 60, 12, 3

	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		// a scan which can not get a connection fails instead of blocking the whole test run
		scanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		org, project, asset, _ := f.CreateOrgProjectAssetAndVersion()

		cve := models.CVE{CVE: "CVE-2025-46569"}
		require.NoError(t, f.DB.Create(&cve).Error)
		for i := range components {
			affected := models.AffectedComponent{
				PurlWithoutVersion: fmt.Sprintf("pkg:npm/pkg-%d", i),
				SemverFixed:        new(normalize.Semver("2.0.0")),
			}
			require.NoError(t, f.DB.Create(&affected).Error)
			require.NoError(t, f.DB.Model(&cve).Association("AffectedComponents").Append(&affected))
		}

		scan := func(sbom []byte, artifactName string) error {
			req := httptest.NewRequest("POST", "/scan", bytes.NewReader(sbom)).WithContext(scanCtx)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Artifact-Name", artifactName)
			req.Header.Set("X-Asset-Default-Branch", "main")
			req.Header.Set("X-Asset-Ref", "main")
			req.Header.Set("X-Origin", "test-origin")
			ctx := echo.New().NewContext(req, httptest.NewRecorder())
			shared.SetAsset(ctx, asset)
			shared.SetProject(ctx, project)
			shared.SetOrg(ctx, org)
			shared.SetSession(ctx, NewUserSession(t, "abc"))
			return f.App.ScanController.ScanDependencyVulnFromProject(ctx)
		}

		// the first round detects the vulnerabilities, the following ones update them
		for round := range rounds {
			var wg sync.WaitGroup
			errs := make([]error, artifacts)
			for i := range artifacts {
				wg.Go(func() {
					errs[i] = scan(sbomWithVulnerableComponents(t, components), fmt.Sprintf("artifact-%d", i))
				})
			}
			wg.Wait()
			for i, err := range errs {
				assert.NoError(t, err, "round %d, artifact %d", round, i)
			}
		}

		var count int64
		require.NoError(t, f.DB.Model(&models.DependencyVuln{}).Where("asset_id = ?", asset.ID).Count(&count).Error)
		assert.Equal(t, int64(components), count, "the artifacts share their vulnerabilities")
		require.NoError(t, f.DB.Table("artifact_dependency_vulns").Count(&count).Error)
		assert.Equal(t, int64(components*artifacts), count, "every artifact is linked to every vulnerability")
	})
}

func sbomWithVulnerableComponents(t *testing.T, amount int) []byte {
	components := make([]map[string]any, amount)
	refs := make([]string, amount)
	for i := range amount {
		purl := fmt.Sprintf("pkg:npm/pkg-%d@1.0.0", i)
		refs[i] = purl
		components[i] = map[string]any{"bom-ref": purl, "type": "library", "name": fmt.Sprintf("pkg-%d", i), "version": "1.0.0", "purl": purl}
	}
	sbom, err := json.Marshal(map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"version":      1,
		"metadata":     map[string]any{"component": map[string]any{"bom-ref": "root", "type": "application", "name": "root"}},
		"components":   components,
		"dependencies": []map[string]any{{"ref": "root", "dependsOn": refs}},
	})
	require.NoError(t, err)
	return sbom
}

// Both transactions update the same vulns, the unchanged ones before the changed ones. Which vulns
// are changed and their order differs, like it does between a scan and the asset pipeline.
func TestParallelRiskRecalculationsDoNotDeadlock(t *testing.T) {
	t.Parallel()
	db, _, terminate := InitDatabaseContainer("../initdb.sql")
	defer terminate()
	_, _, asset, assetVersion := CreateOrgProjectAndAssetAssetVersion(db)

	cve := models.CVE{CVE: "CVE-2025-46569"}
	require.NoError(t, db.Create(&cve).Error)
	vulns := make([]models.DependencyVuln, 100)
	for i := range vulns {
		purl := fmt.Sprintf("pkg:npm/pkg-%d@1.0.0", i)
		vulns[i] = models.DependencyVuln{
			Vulnerability:     models.Vulnerability{AssetVersionID: assetVersion.ID, AssetID: asset.ID, State: dtos.VulnStateOpen},
			CVEID:             cve.CVE,
			ComponentPurl:     purl,
			VulnerabilityPath: []string{purl},
		}
	}
	repository := repositories.NewDependencyVulnRepository(db)
	service := services.NewDependencyVulnService(repository, repositories.NewVulnEventRepository(db), nil, nil)
	require.NoError(t, repository.SaveBatch(t.Context(), nil, vulns))

	unchangedRisk := vulndb.RawRisk(&cve, asset.Environmental, 1).Risk
	for range 15 {
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			own := slices.Clone(vulns)
			rand.Shuffle(len(own), func(a, b int) { own[a], own[b] = own[b], own[a] })
			for j := range own {
				own[j].CVE = &cve
				own[j].RiskAssessment = nil
				if j%2 == 0 {
					own[j].RiskAssessment = &unchangedRisk
				}
			}
			wg.Go(func() {
				_, errs[i] = service.RecalculateRawRiskAssessment(t.Context(), nil, "system", own, "", asset)
			})
		}
		wg.Wait()
		require.NoError(t, errors.Join(errs...))
	}
}

// Different artifacts often share most of their subtrees.
func TestStoringTheSameSBOMInParallelDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	db, _, terminate := InitDatabaseContainer("../initdb.sql")
	defer terminate()
	_, _, _, assetVersion := CreateOrgProjectAndAssetAssetVersion(db)

	for round := range 15 {
		dependencies := make([]string, 200)
		for i := range dependencies {
			dependencies[i] = fmt.Sprintf("pkg:npm/pkg-%d-%d@1.0.0", round, i)
		}
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			wg.Go(func() {
				errs[i] = seedDirectDependencies(db, assetVersion, fmt.Sprintf("artifact-%d", i), dependencies...)
			})
		}
		wg.Wait()
		require.NoError(t, errors.Join(errs...))
	}
}
