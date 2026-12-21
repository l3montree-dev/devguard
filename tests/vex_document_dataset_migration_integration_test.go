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
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/cmd/devguard-cli/hashmigrations"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHashMigrationV17MovesTheRulesOfVEXDocumentsIntoDatasets(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		ctx := context.Background()
		_, _, asset, assetVersion := f.CreateOrgProjectAssetAndVersion()
		vuln := createRecommendationTestVuln(t, f, asset, assetVersion, "CVE-2026-6001", dtos.VulnStateFalsePositive)
		otherVuln := createRecommendationTestVuln(t, f, asset, assetVersion, "CVE-2026-6003", dtos.VulnStateFalsePositive)

		legacyRule := func(cveID string, eventType dtos.VulnEventType, title, justification string, pattern schemas.PathPattern) models.VEXRule {
			rule := models.VEXRule{AssetID: asset.ID, CreatedByID: "uploader", VexSource: "legacy.json", EventType: eventType, Title: title, Justification: justification}
			rule.MechanicalJustification = dtos.VulnerableCodeNotInExecutePath
			rule.Vulnerability = new(cveID)
			rule.PathPattern = &pattern
			rule.EnsureID()
			require.NoError(t, f.DB.Create(&rule).Error)
			return rule
		}
		eventOf := func(vuln models.DependencyVuln, rule models.VEXRule) models.VulnEvent {
			event := models.VulnEvent{ID: uuid.New(), DependencyVulnID: &vuln.ID, VexRuleID: &rule.ID, Type: dtos.EventTypeFalsePositive, UserID: "system"}
			require.NoError(t, f.DB.Create(&event).Error)
			return event
		}
		ruleOf := func(vexSource, cveID string) models.VEXRule {
			var rule models.VEXRule
			require.NoError(t, f.DB.First(&rule, "asset_id = ? AND vex_source = ? AND vulnerability = ?", asset.ID, vexSource, cveID).Error)
			return rule
		}
		vexRuleIDOf := func(event models.VulnEvent) string {
			require.NoError(t, f.DB.First(&event, "id = ?", event.ID).Error)
			return *event.VexRuleID
		}

		stale := legacyRule("CVE-2026-6001", dtos.EventTypeFalsePositive, "a title of an older devguard", "the parser is never called", schemas.PathPattern{"*", recommendationTestPurl})
		conflicting := legacyRule("CVE-2026-6001", dtos.EventTypeFalsePositive, "another title", "another text", schemas.PathPattern{"*", recommendationTestPurl})
		current := legacyRule("CVE-2026-6003", dtos.EventTypeFalsePositive, celrules.VexRuleTitle("CVE-2026-6003", schemas.StatusNotAffected, celrules.PathPattern{recommendationTestPurl}), "the parser is never called", schemas.PathPattern{recommendationTestPurl})
		accepted := legacyRule("CVE-2026-6002", dtos.EventTypeAccepted, "accepted", "", schemas.PathPattern{recommendationTestPurl})
		staleEvent, conflictingEvent, currentEvent := eventOf(vuln, stale), eventOf(vuln, conflicting), eventOf(otherVuln, current)

		require.NoError(t, f.DB.Exec(`INSERT INTO config (key, val) VALUES ('hash_migration_version', '16') ON CONFLICT (key) DO UPDATE SET val = '16'`).Error)
		require.NoError(t, hashmigrations.RunHashMigrationsIfNeeded(f.Pool, nil, nil, nil, nil))
		copied := ruleOf("legacy.json", "CVE-2026-6001")

		t.Run("a rule a document can state becomes the copy of a rule of its dataset", func(t *testing.T) {
			assert.True(t, copied.WasRecommended)
			assert.Equal(t, dtos.EventTypeFalsePositive, copied.EventType)
			assert.Contains(t, []string{stale.Justification, conflicting.Justification}, copied.Justification)
			assert.NotEqual(t, stale.ID, copied.ID)
			assert.Equal(t, copied.ID, vexRuleIDOf(staleEvent))

			datasets, err := f.App.VexRuleRepository.ListDatasets(ctx, nil, asset.ID)
			require.NoError(t, err)
			i := slices.IndexFunc(datasets, func(dataset dtos.VEXDataset) bool { return dataset.Name == "legacy.json" })
			require.NotEqual(t, -1, i)
			assert.Equal(t, dtos.VEXDatasetKindUpload, datasets[i].Kind)
			assert.Equal(t, int64(2), datasets[i].RuleCount)
			assert.Equal(t, int64(2), datasets[i].AppliedCount)
		})

		t.Run("rules stating the same vulnerability and pattern share one copy", func(t *testing.T) {
			var count int64
			require.NoError(t, f.DB.Model(&models.VEXRule{}).Where("asset_id = ? AND vulnerability = ?", asset.ID, "CVE-2026-6001").Count(&count).Error)
			assert.Equal(t, int64(1), count)
			assert.Equal(t, copied.ID, vexRuleIDOf(conflictingEvent))
		})

		t.Run("a rule with the id of its copy keeps it", func(t *testing.T) {
			kept := ruleOf("legacy.json", "CVE-2026-6003")
			assert.Equal(t, current.ID, kept.ID)
			assert.True(t, kept.WasRecommended)
			assert.Equal(t, current.ID, vexRuleIDOf(currentEvent))
		})

		t.Run("any other rule becomes a manual rule", func(t *testing.T) {
			manual := ruleOf(models.AssetVEXRuleSourceManual, "CVE-2026-6002")
			assert.False(t, manual.WasRecommended)
			assert.Equal(t, accepted.EventType, manual.EventType)
		})

		t.Run("a sync keeps the copies and the states of their vulns", func(t *testing.T) {
			require.NoError(t, services.SyncRecommendedVEXRules(ctx, nil, f.App.VexRuleRepository, f.App.VexRuleRecommendationRepository, f.App.DependencyVulnRepository, asset))
			var count int64
			require.NoError(t, f.DB.Model(&models.VEXRule{}).Where("id IN (?, ?)", copied.ID, current.ID).Count(&count).Error)
			assert.Equal(t, int64(2), count)
			for _, id := range []any{vuln.ID, otherVuln.ID} {
				var synced models.DependencyVuln
				require.NoError(t, f.DB.First(&synced, "id = ?", id).Error)
				assert.Equal(t, dtos.VulnStateFalsePositive, synced.State)
			}
		})
	})
}
