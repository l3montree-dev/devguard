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

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVexRuleRepositoryFindOpenVexRulesByAssetIDs(t *testing.T) {
	db, _, terminate := InitDatabaseContainer("../initdb.sql")
	defer terminate()

	_, _, asset, _ := CreateOrgProjectAndAssetAssetVersion(db)
	repo := repositories.NewVEXRuleRepository(db)
	ctx := context.Background()

	newRule := func(eventType dtos.VulnEventType) models.VEXRule {
		rule := models.VEXRule{
			AssetID:       asset.ID,
			CreatedByID:   "test-user",
			VexSource:     "test-source",
			Title:         "Test Rule",
			Justification: "test justification",
			EventType:     eventType,
		}
		rule.CELExpression = new(`vuln.cveId == "CVE-2025-0000" && ` + string(eventType))
		rule.EnsureID()
		rule.SetVulnerabilityFromCELExpression()
		require.NoError(t, db.Create(&rule).Error)
		return rule
	}

	accepted := newRule(dtos.EventTypeAccepted)
	falsePositive := newRule(dtos.EventTypeFalsePositive)
	reopened := newRule(dtos.EventTypeReopened)

	rules, err := repo.FindOpenVexRulesByAssetIDs(ctx, nil, []uuid.UUID{asset.ID})
	require.NoError(t, err)

	gotIDs := make([]string, 0, len(rules))
	for _, r := range rules {
		gotIDs = append(gotIDs, r.ID)
	}

	assert.Contains(t, gotIDs, accepted.ID)
	assert.Contains(t, gotIDs, falsePositive.ID)
	assert.NotContains(t, gotIDs, reopened.ID)
}

func TestVexRuleRepositoryPackages(t *testing.T) {
	db, _, terminate := InitDatabaseContainer("../initdb.sql")
	defer terminate()

	_, _, asset, _ := CreateOrgProjectAndAssetAssetVersion(db)
	repo := repositories.NewVEXRuleRepository(db)
	ctx := context.Background()

	newRule := func(vulnerability string, pathPattern ...schemas.PathElement) models.VEXRule {
		rule := models.VEXRule{
			AssetID:       asset.ID,
			CreatedByID:   "test-user",
			VexSource:     "test-source",
			Title:         vulnerability,
			Justification: "test justification",
			EventType:     dtos.EventTypeFalsePositive,
			Vulnerability: new(vulnerability),
		}
		if len(pathPattern) == 0 {
			rule.CELExpression = new(`vuln.cveId == "` + vulnerability + `"`)
		} else {
			rule.PathPattern = new(schemas.PathPattern(pathPattern))
		}
		rule.EnsureID()
		require.NoError(t, db.Create(&rule).Error)
		return rule
	}

	newRule("CVE-2025-0001", "pkg:golang/k8s.io/apiserver@v1.30.0", "*", "pkg:golang/stdlib@v1.23.0")
	newRule("CVE-2025-0002", "pkg:golang/k8s.io/apiserver@v1.30.0", "*", "pkg:golang/golang.org/x/net@v0.30.0")
	newRule("CVE-2025-0001", "*", "pkg:npm/lodash@4.17.21")
	newRule("CVE-2025-0003")

	t.Run("pages the packages the rules state about, rules without one first", func(t *testing.T) {
		paged, err := repo.FindPackagesByAssetIDPaged(ctx, nil, asset.ID, shared.PageInfo{Page: 1, PageSize: 2}, "", nil)
		require.NoError(t, err)

		assert.Equal(t, int64(3), paged.Total)
		assert.Equal(t, []dtos.Group{
			{Key: "", Total: 1},
			{Key: "pkg:golang/k8s.io/apiserver@v1.30.0", Total: 2},
		}, paged.Data)
	})

	t.Run("takes the first purl of a path pattern starting with a wildcard", func(t *testing.T) {
		paged, err := repo.FindPackagesByAssetIDPaged(ctx, nil, asset.ID, shared.PageInfo{Page: 2, PageSize: 2}, "", nil)
		require.NoError(t, err)

		require.Len(t, paged.Data, 1)
		assert.Equal(t, "pkg:npm/lodash@4.17.21", paged.Data[0].Key)
	})

	t.Run("pages the vulnerabilities of a package", func(t *testing.T) {
		paged, err := repo.FindByAssetIDAndPackagePaged(ctx, nil, asset.ID, "pkg:golang/k8s.io/apiserver@v1.30.0", shared.PageInfo{Page: 2, PageSize: 1}, "", nil)
		require.NoError(t, err)

		assert.Equal(t, int64(2), paged.Total)
		require.Len(t, paged.Data, 1)
		assert.Equal(t, "CVE-2025-0002", paged.Data[0].Key)
		require.Len(t, paged.Data[0].Items, 1)
		assert.Equal(t, "CVE-2025-0002", *paged.Data[0].Items[0].Vulnerability)
	})

	t.Run("finds a package by searching for it", func(t *testing.T) {
		paged, err := repo.FindPackagesByAssetIDPaged(ctx, nil, asset.ID, shared.PageInfo{Page: 1, PageSize: 10}, "k8s.io/apiserver", nil)
		require.NoError(t, err)

		assert.Equal(t, int64(1), paged.Total)
		assert.Equal(t, 2, paged.Data[0].Total)
	})
}
