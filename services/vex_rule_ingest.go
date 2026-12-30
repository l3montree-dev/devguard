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

package services

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
)

// The statements by the name of their dataset. Every dataset is replaced completely, including one without statements:
// a document no longer listing a statement deletes its rule. Only the documents that were read successfully may be
// passed, a failed fetch would delete the rules. Returns the number of stored rules.
func (s *scanService) StoreVEXDocuments(ctx context.Context, tx shared.DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID, documents map[string][]schemas.VEXStatement) (int, error) {
	stored := 0
	for name, statements := range documents {
		dataset := models.VEXDataset{Name: name, OrganizationID: &organizationID, ProjectID: projectID, AssetID: assetID}
		if err := s.vexRuleRepository.UpsertDataset(ctx, tx, &dataset); err != nil {
			return 0, fmt.Errorf("failed to store the dataset of the VEX document: %w", err)
		}
		rules := transformer.DocumentStatementsToDatasetRules(dataset.ID, statements)
		if err := s.vexRuleRepository.ReplaceDatasetRules(ctx, tx, dataset.ID, rules); err != nil {
			return 0, fmt.Errorf("failed to store the rules of the VEX document: %w", err)
		}
		stored += len(rules)
	}
	return stored, nil
}

func (s *scanService) IngestVEXDocuments(ctx context.Context, tx shared.DB, organizationID uuid.UUID, asset models.Asset, documents map[string][]schemas.VEXStatement) (int, error) {
	if len(documents) == 0 {
		return 0, nil
	}
	stored, err := s.StoreVEXDocuments(ctx, tx, organizationID, &asset.ProjectID, &asset.ID, documents)
	if err != nil {
		return 0, err
	}
	if err := s.vexRuleRepository.MarkAsRecommended(ctx, tx, asset.ID, utils.Keys(documents)); err != nil {
		return 0, fmt.Errorf("failed to mark the rules of the VEX documents: %w", err)
	}
	return stored, SyncRecommendedVEXRules(ctx, tx, s.vexRuleRepository, s.vexRuleRecommendationRepository, s.dependencyVulnRepository, asset)
}

// The recommendation daemons only run periodically, without this a vuln covered by an already uploaded VEX document
// would stay open until their next run.
func (s *scanService) copyAutoApplicableRecommendationsOf(ctx context.Context, tx shared.DB, asset models.Asset, opened []models.DependencyVuln) error {
	if len(opened) == 0 {
		return nil
	}
	recommendations, err := DatasetRuleRecommendations(ctx, s.vexRuleRepository, tx, opened, ArtifactLoaderOf(s.dependencyVulnRepository, tx))
	if err != nil || len(recommendations) == 0 {
		return err
	}
	if err := s.vexRuleRecommendationRepository.SaveBatch(ctx, tx, recommendations); err != nil {
		return fmt.Errorf("failed to store the recommendations: %w", err)
	}
	_, err = CopyAutoApplicableRecommendations(ctx, tx, s.vexRuleRepository, s.vexRuleRecommendationRepository, asset)
	return err
}

func RecommendDatasetRulesToAsset(ctx context.Context, tx shared.DB, vexRuleRepository shared.VEXRuleRepository, vexRuleRecommendationRepository shared.VEXRuleRecommendationRepository, dependencyVulnRepository shared.DependencyVulnRepository, assetID uuid.UUID) error {
	var vulns []models.DependencyVuln
	for batch, err := range dependencyVulnRepository.GetAllOpenVulnsByAssetID(ctx, tx, assetID, 1000) {
		if err != nil {
			return fmt.Errorf("failed to fetch the open vulns of the asset: %w", err)
		}
		vulns = append(vulns, batch...)
	}
	recommendations, err := DatasetRuleRecommendations(ctx, vexRuleRepository, tx, vulns, ArtifactLoaderOf(dependencyVulnRepository, tx))
	if err != nil {
		return err
	}
	if err := vexRuleRecommendationRepository.ReplaceByAssetID(ctx, tx, assetID, recommendations); err != nil {
		return fmt.Errorf("failed to store the recommendations: %w", err)
	}
	return nil
}

// Recommends the dataset rules to the open vulns of the asset, deletes the copies their dataset no longer lists and
// copies the recommendations reaching the threshold of the asset.
func SyncRecommendedVEXRules(ctx context.Context, tx shared.DB, vexRuleRepository shared.VEXRuleRepository, vexRuleRecommendationRepository shared.VEXRuleRecommendationRepository, dependencyVulnRepository shared.DependencyVulnRepository, asset models.Asset) error {
	if err := RecommendDatasetRulesToAsset(ctx, tx, vexRuleRepository, vexRuleRecommendationRepository, dependencyVulnRepository, asset.ID); err != nil {
		return err
	}
	if err := DeleteUnlistedRecommendedVEXRules(ctx, tx, vexRuleRepository, dependencyVulnRepository, []uuid.UUID{asset.ID}); err != nil {
		return err
	}
	applied, err := CopyAutoApplicableRecommendations(ctx, tx, vexRuleRepository, vexRuleRecommendationRepository, asset)
	if err != nil {
		return err
	}
	return ApplyVEXRulesToAsset(ctx, tx, dependencyVulnRepository, asset.ID, applied)
}

// Returns the copied rules. An existing copy stays as it is.
func CopyAutoApplicableRecommendations(ctx context.Context, tx shared.DB, vexRuleRepository shared.VEXRuleRepository, vexRuleRecommendationRepository shared.VEXRuleRecommendationRepository, asset models.Asset) ([]models.VEXRule, error) {
	if asset.RecommendationConfidenceThreshold == nil {
		return nil, nil
	}
	recommendations, err := vexRuleRecommendationRepository.FindAutoApplicable(ctx, tx, asset.ID, *asset.RecommendationConfidenceThreshold)
	if err != nil {
		return nil, err
	}
	return CopyRecommendations(ctx, tx, vexRuleRepository, vexRuleRecommendationRepository, asset.ID, recommendations, "system")
}

// Returns the copied rules. An existing copy stays as it is, recommendations of the same dataset rule are copied once.
// The recommendations of a copied dataset rule are deleted for every vuln of the asset, the copy replaces them.
func CopyRecommendations(ctx context.Context, tx shared.DB, vexRuleRepository shared.VEXRuleRepository, vexRuleRecommendationRepository shared.VEXRuleRecommendationRepository, assetID uuid.UUID, recommendations []models.VEXRuleRecommendation, createdByID string) ([]models.VEXRule, error) {
	if len(recommendations) == 0 {
		return nil, nil
	}
	existing, err := vexRuleRepository.FindByAssetID(ctx, tx, assetID)
	if err != nil {
		return nil, err
	}
	existingIDs := make(map[string]struct{}, len(existing))
	for _, rule := range existing {
		existingIDs[rule.ID] = struct{}{}
	}

	var copied []models.VEXRule
	datasetVEXRuleIDs := make(map[string]struct{})
	for _, recommendation := range recommendations {
		recommendation.AssetID = assetID
		rule, ok := transformer.RecommendationToVEXRule(recommendation, createdByID)
		if !ok {
			continue
		}
		if recommendation.DatasetVEXRuleID != nil {
			datasetVEXRuleIDs[*recommendation.DatasetVEXRuleID] = struct{}{}
		}
		if _, ok := existingIDs[rule.ID]; ok {
			continue
		}
		existingIDs[rule.ID] = struct{}{}
		copied = append(copied, rule)
	}
	if len(copied) > 0 {
		if err := vexRuleRepository.CreateIfNotExists(ctx, tx, copied); err != nil {
			return nil, fmt.Errorf("failed to copy the recommendations into the rules of the asset: %w", err)
		}
	}
	if err := vexRuleRecommendationRepository.DeleteByAssetIDAndDatasetVEXRuleIDs(ctx, tx, assetID, utils.Keys(datasetVEXRuleIDs)); err != nil {
		return nil, fmt.Errorf("failed to delete the copied recommendations: %w", err)
	}
	return copied, nil
}

type datasetRuleKey struct {
	dataset       string
	vulnerability string
}

func datasetRuleKeyOf(dataset string, vulnerability *string) datasetRuleKey {
	return datasetRuleKey{dataset: dataset, vulnerability: utils.SafeDereference(vulnerability)}
}

// A copy is listed as long as one of the dataset rules converts to the same rule, a changed statement replaces its
// copy. A copy keeps the dataset and vulnerability of its dataset rule, only those rules are converted.
func DeleteUnlistedRecommendedVEXRules(ctx context.Context, tx shared.DB, vexRuleRepository shared.VEXRuleRepository, dependencyVulnRepository shared.DependencyVulnRepository, assetIDs []uuid.UUID) error {
	copies, err := vexRuleRepository.FindRecommendedByAssetIDs(ctx, tx, assetIDs)
	if err != nil {
		return fmt.Errorf("failed to fetch the recommended rules: %w", err)
	}
	if len(copies) == 0 {
		return nil
	}
	datasets := make(map[string]struct{}, len(copies))
	vulnerabilities := make(map[string]struct{}, len(copies))
	for _, rule := range copies {
		datasets[rule.VexSource] = struct{}{}
		if rule.Vulnerability != nil {
			vulnerabilities[*rule.Vulnerability] = struct{}{}
		}
	}
	owners, ownerIDs, err := datasetRuleOwners(ctx, tx, vexRuleRepository, assetIDs)
	if err != nil {
		return err
	}
	datasetRules, err := vexRuleRepository.FindDatasetRulesOfOwners(ctx, tx, ownerIDs, utils.Keys(datasets), utils.Keys(vulnerabilities))
	if err != nil {
		return fmt.Errorf("failed to fetch the dataset rules: %w", err)
	}
	datasetRulesByKey := make(map[datasetRuleKey][]models.DatasetVEXRule, len(datasetRules))
	for _, datasetRule := range datasetRules {
		key := datasetRuleKeyOf(datasetRule.Dataset.Name, datasetRule.Vulnerability)
		datasetRulesByKey[key] = append(datasetRulesByKey[key], datasetRule)
	}

	isListed := func(copy models.VEXRule) bool {
		for _, datasetRule := range datasetRulesByKey[datasetRuleKeyOf(copy.VexSource, copy.Vulnerability)] {
			if !datasetRule.Dataset.AppliesTo(owners[copy.AssetID]) {
				continue
			}
			rule, ok := transformer.RecommendationToVEXRule(models.VEXRuleRecommendation{AssetID: copy.AssetID, DatasetVEXRule: &datasetRule}, "")
			if ok && rule.ID == copy.ID {
				return true
			}
		}
		return false
	}
	unlisted := utils.Filter(copies, func(rule models.VEXRule) bool { return !isListed(rule) })
	if len(unlisted) == 0 {
		return nil
	}
	if err := RevertVEXRules(ctx, tx, dependencyVulnRepository, utils.Map(unlisted, func(rule models.VEXRule) string { return rule.ID })); err != nil {
		return err
	}
	if err := vexRuleRepository.DeleteBatch(ctx, tx, unlisted); err != nil {
		return fmt.Errorf("failed to delete the unlisted recommended rules: %w", err)
	}
	return nil
}

// Every rule is evaluated against one vuln per signature in the state its event type applies to.
func ApplyVEXRulesToAsset(ctx context.Context, tx shared.DB, dependencyVulnRepository shared.DependencyVulnRepository, assetID uuid.UUID, rules []models.VEXRule) error {
	rulesByState := make(map[dtos.VulnState][]models.VEXRule)
	for _, rule := range rules {
		state := VulnStateForVEXRuleEventType(rule.EventType)
		rulesByState[state] = append(rulesByState[state], rule)
	}
	for state, rulesForState := range rulesByState {
		representativeVulns, err := dependencyVulnRepository.GetVulnsDistinctBySignatureWithEvents(ctx, tx, assetID, nil, state)
		if err != nil {
			return fmt.Errorf("failed to fetch the vulns of the asset: %w", err)
		}
		groupEvents, err := ComputeGroupVEXRuleEvents(ctx, rulesForState, representativeVulns, ArtifactLoaderOf(dependencyVulnRepository, tx))
		if err != nil {
			return fmt.Errorf("failed to apply the VEX rules: %w", err)
		}
		if len(groupEvents) == 0 {
			continue
		}
		if _, err := dependencyVulnRepository.ApplyGroupEventsAndSave(ctx, tx, groupEvents); err != nil {
			return fmt.Errorf("failed to save the VEX rule events: %w", err)
		}
	}
	return nil
}

// every vuln the rules changed goes back to the state before the rules
func RevertVEXRules(ctx context.Context, tx shared.DB, dependencyVulnRepository shared.DependencyVulnRepository, ruleIDs []string) error {
	vulns, err := dependencyVulnRepository.GetByVexRuleIDs(ctx, tx, ruleIDs)
	if err != nil {
		return fmt.Errorf("failed to fetch the dependency vulns of the VEX rules: %w", err)
	}
	deleted := make(map[string]struct{}, len(ruleIDs))
	for _, id := range ruleIDs {
		deleted[id] = struct{}{}
	}
	isDeleted := func(ev models.VulnEvent) bool {
		if ev.VexRuleID == nil {
			return false
		}
		_, ok := deleted[*ev.VexRuleID]
		return ok
	}

	reverted := make([]models.DependencyVuln, 0, len(vulns))
	events := make([]models.VulnEvent, 0, len(vulns))
	for _, vuln := range vulns {
		if vuln.State == dtos.VulnStateFixed {
			continue
		}

		// the revert names the deleted rule that changed the vuln last
		deletedRuleID := ruleIDs[0]
		for j := len(vuln.Events) - 1; j >= 0; j-- {
			if isDeleted(vuln.Events[j]) {
				deletedRuleID = *vuln.Events[j].VexRuleID
				break
			}
		}

		ev := models.VulnEvent{
			ID:               uuid.New(),
			UserID:           "system",
			DependencyVulnID: &vuln.ID,
			VexRuleID:        &deletedRuleID,
			// the only event is the detection
			Type:          dtos.EventTypeReopened,
			Justification: new("VEX rule deleted, no previous state found, defaulting to reopened"),
		}
		for j := len(vuln.Events) - 1; j >= 0; j-- {
			previous := vuln.Events[j]
			if previous.Type != dtos.EventTypeReopened && previous.Type != dtos.EventTypeAccepted && previous.Type != dtos.EventTypeFalsePositive {
				continue
			}
			if isDeleted(previous) {
				continue
			}
			ev.Type = previous.Type
			ev.Justification = new("VEX rule deleted, reverting to last state")
			break
		}
		reverted = append(reverted, vuln)
		events = append(events, ev)
	}

	if err := dependencyVulnRepository.ApplyAndSaveBatch(ctx, tx, reverted, events); err != nil {
		return fmt.Errorf("failed to revert the dependency vulns of the VEX rules: %w", err)
	}
	return nil
}
