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

package services_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestDatasetRuleRecommendationsLoadsArtifactsOncePerBatch(t *testing.T) {
	const assetCount = 50
	const cveID = "CVE-2026-1"
	const lib = "pkg:npm/lib@1.0.0"

	rules, skipped, err := transformer.DatasetStatementsToRules(uuid.New(), []schemas.VEXStatement{{
		Vulnerability: new(cveID),
		PathPattern:   schemas.PathPattern{schemas.PathElement(normalize.Purlify("app", "main")), "*", lib},
		Status:        schemas.StatusNotAffected,
		Justification: new(schemas.JustificationVulnerableCodeNotInExecutePath),
	}})
	require.NoError(t, err)
	require.Zero(t, skipped)

	vulns := make([]models.DependencyVuln, assetCount)
	for i := range vulns {
		vulns[i] = models.DependencyVuln{
			Vulnerability:     models.Vulnerability{ID: uuid.New(), AssetID: uuid.New()},
			CVEID:             cveID,
			AssetVersionName:  "main",
			ComponentPurl:     lib,
			VulnerabilityPath: []string{"pkg:npm/a@1.0.0", lib},
		}
	}

	repository := mocks.NewVEXRuleRepository(t)
	repository.EXPECT().FindDatasetRuleOwners(mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
	repository.EXPECT().FindDatasetRuleCandidates(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(rules, nil)
	repository.EXPECT().FindRecommendedByAssetIDs(mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)

	loads := 0
	loader := func(_ context.Context, vulnIDs []uuid.UUID) (map[uuid.UUID][]models.Artifact, error) {
		loads++
		artifacts := make(map[uuid.UUID][]models.Artifact, len(vulnIDs))
		for _, id := range vulnIDs {
			artifacts[id] = []models.Artifact{{ArtifactName: "app"}}
		}
		return artifacts, nil
	}

	recommendations, err := services.DatasetRuleRecommendations(context.Background(), repository, nil, vulns, loader)
	require.NoError(t, err)
	assert.Len(t, recommendations, assetCount)
	assert.Equal(t, 1, loads, "the artifacts of all assets of a batch have to be loaded at once")
}

// Converting all rules of a batch again for every asset made the recommendation daemon exceed its timeout.
func TestDatasetRuleRecommendationsDoesNotRepeatTheRulesPerAsset(t *testing.T) {
	const cveCount = 100
	const rulesPerCVE = 20

	var statements []schemas.VEXStatement
	vulns := make([]models.DependencyVuln, cveCount)
	for i := range vulns {
		cveID := fmt.Sprintf("CVE-2026-%d", i+1)
		lib := fmt.Sprintf("pkg:npm/lib-%d@1.0.0", i)
		for j := range rulesPerCVE {
			statements = append(statements, schemas.VEXStatement{
				Vulnerability: new(cveID),
				PathPattern:   schemas.PathPattern{"*", schemas.PathElement(fmt.Sprintf("pkg:npm/parent-%d@1.0.0", j)), schemas.PathElement(lib)},
				Status:        schemas.StatusNotAffected,
				Justification: new(schemas.JustificationVulnerableCodeNotInExecutePath),
			})
		}
		vulns[i] = models.DependencyVuln{
			Vulnerability:     models.Vulnerability{ID: uuid.New()},
			CVEID:             cveID,
			ComponentPurl:     lib,
			VulnerabilityPath: []string{"pkg:npm/parent-0@1.0.0", lib},
		}
	}
	rules, skipped, err := transformer.DatasetStatementsToRules(uuid.New(), statements)
	require.NoError(t, err)
	require.Zero(t, skipped)

	repository := mocks.NewVEXRuleRepository(t)
	repository.EXPECT().FindDatasetRuleOwners(mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
	repository.EXPECT().FindDatasetRuleCandidates(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(rules, nil)
	repository.EXPECT().FindRecommendedByAssetIDs(mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)

	allocations := func(assetCount int) float64 {
		assetIDs := make([]uuid.UUID, assetCount)
		for i := range assetIDs {
			assetIDs[i] = uuid.New()
		}
		for i := range vulns {
			vulns[i].AssetID = assetIDs[i%assetCount]
		}
		return testing.AllocsPerRun(1, func() {
			recommendations, err := services.DatasetRuleRecommendations(context.Background(), repository, nil, vulns, nil)
			require.NoError(t, err)
			require.Len(t, recommendations, cveCount)
		})
	}

	singleAsset, manyAssets := allocations(1), allocations(cveCount)
	assert.Less(t, manyAssets, 3*singleAsset, "%d assets need %.0f times the allocations of a single one", cveCount, manyAssets/singleAsset)
}
