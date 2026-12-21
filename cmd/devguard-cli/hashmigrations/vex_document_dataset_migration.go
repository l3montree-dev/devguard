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

package hashmigrations

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/database"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// the inverse of EventTypeOfExploitabilityExchangeStatus for the statuses of a document, keep in sync
var documentStatusOfEventType = map[dtos.VulnEventType]schemas.Status{
	dtos.EventTypeFalsePositive: schemas.StatusNotAffected,
	dtos.EventTypeComment:       schemas.StatusAffected,
}

// Before the VEX documents became datasets, their rules were plain rules of the asset with the document as source. A
// rule a document can state becomes a rule of the dataset named like its source and is replaced by its copy, like an
// upload of the document creates it. Any other rule becomes a manual rule. Either keeps the event type, so no vuln
// changes its state.
func documentRuleOf(rule models.VEXRule) (*models.DatasetVEXRule, models.VEXRule) {
	// the CEL rules a document can state were converted to path patterns by v14
	if status, ok := documentStatusOfEventType[rule.EventType]; ok && rule.IsPathPattern() {
		// the inverse of the text datasetVEXRule picks, keep in sync
		statement := schemas.VEXStatement{Status: status, Vulnerability: rule.Vulnerability, PathPattern: *rule.PathPattern}
		switch {
		case rule.Justification == "":
		case status == schemas.StatusAffected:
			statement.ActionStatement = &rule.Justification
		default:
			statement.ImpactStatement = &rule.Justification
		}
		if rule.MechanicalJustification != "" && status == schemas.StatusNotAffected {
			statement.Justification = new(schemas.Justification(rule.MechanicalJustification))
		}
		if datasetRules := transformer.DocumentStatementsToDatasetRules(rule.AssetID, rule.VexSource, []schemas.VEXStatement{statement}); len(datasetRules) == 1 {
			datasetRule := datasetRules[0]
			datasetRule.UpdatedAt = rule.CreatedAt
			// the status has an event type, so the dataset rule always has a copy
			copied, _ := transformer.RecommendationToVEXRule(models.VEXRuleRecommendation{AssetID: rule.AssetID, DatasetVEXRule: &datasetRule}, rule.CreatedByID)
			copied.CreatedAt = rule.CreatedAt
			return &datasetRule, copied
		}
	}
	rule.VexSource = models.AssetVEXRuleSourceManual
	rule.EnsureID()
	return nil, rule
}

// runVEXDocumentDatasetMigration replaces the rules of every VEX document stored before the documents became datasets,
// see documentRuleOf. The references in vuln_events are moved along like in runVEXRuleIDMigration.
func runVEXDocumentDatasetMigration(pool *pgxpool.Pool) error {
	start := time.Now()
	defer func() {
		slog.Info("vex document dataset migration completed", "duration", time.Since(start))
	}()
	db := database.NewGormDB(pool)

	return db.Transaction(func(tx *gorm.DB) error {
		var datasetRules []models.DatasetVEXRule
		var replacements []models.VEXRule
		var mappings []vexRuleIDMapping
		// a document states one rule per vulnerability and pattern, a copy of another text would not be listed by it and
		// a sync would delete it
		copyOfDatasetRule := make(map[string]models.VEXRule)

		var vexRules []models.VEXRule
		if err := tx.Where("was_recommended = false AND vex_source <> ?", models.AssetVEXRuleSourceManual).
			FindInBatches(&vexRules, 2_000, func(_ *gorm.DB, _ int) error {
				for _, rule := range vexRules {
					datasetRule, replacement := documentRuleOf(rule)
					if datasetRule != nil {
						if first, ok := copyOfDatasetRule[datasetRule.ID]; ok {
							replacement = first
						} else {
							copyOfDatasetRule[datasetRule.ID] = replacement
							datasetRules = append(datasetRules, *datasetRule)
						}
					}
					replacements = append(replacements, replacement)
					mappings = append(mappings, vexRuleIDMapping{OldID: rule.ID, NewID: replacement.ID})
				}
				return nil
			}).Error; err != nil {
			return fmt.Errorf("failed to load the rules of the VEX documents: %w", err)
		}
		slog.Info("moving the rules of VEX documents into datasets", "rules", len(replacements), "datasetRules", len(datasetRules))
		if len(replacements) == 0 {
			return nil
		}

		if len(datasetRules) > 0 {
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(datasetRules, 2_000).Error; err != nil {
				return fmt.Errorf("failed to store the VEX document datasets: %w", err)
			}
		}
		// rules of the same content get the same id, the first one is kept
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(replacements, 2_000).Error; err != nil {
			return fmt.Errorf("failed to store the replacing VEX rules: %w", err)
		}
		// a rule whose id did not change was skipped above
		copiedIDs := utils.Map(utils.Filter(replacements, func(rule models.VEXRule) bool { return rule.WasRecommended }), func(rule models.VEXRule) string { return rule.ID })
		if err := tx.Exec(`UPDATE asset_vex_rules SET was_recommended = true WHERE id = ANY(?)`, pq.Array(copiedIDs)).Error; err != nil {
			return fmt.Errorf("failed to mark the copies of the VEX document datasets: %w", err)
		}

		changed := utils.Filter(mappings, func(mapping vexRuleIDMapping) bool { return mapping.OldID != mapping.NewID })
		if len(changed) == 0 {
			return nil
		}
		if err := tx.Exec(`CREATE TEMP TABLE _vex_document_rule_ids (old_id TEXT PRIMARY KEY, new_id TEXT NOT NULL) ON COMMIT DROP`).Error; err != nil {
			return fmt.Errorf("failed to create vex document rule id mapping table: %w", err)
		}
		if err := tx.Table("_vex_document_rule_ids").CreateInBatches(changed, 2_000).Error; err != nil {
			return fmt.Errorf("failed to store vex document rule id mappings: %w", err)
		}
		if err := tx.Exec(`
			UPDATE vuln_events e SET vex_rule_id = m.new_id
			FROM _vex_document_rule_ids m
			WHERE e.vex_rule_id = m.old_id
		`).Error; err != nil {
			return fmt.Errorf("failed to move vuln_events to the replacing vex rules: %w", err)
		}
		if err := tx.Exec(`
			DELETE FROM asset_vex_rules r
			USING _vex_document_rule_ids m
			WHERE r.id = m.old_id
		`).Error; err != nil {
			return fmt.Errorf("failed to delete the replaced vex rules: %w", err)
		}
		return nil
	})
}
