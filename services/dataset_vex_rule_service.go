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
	"maps"
	"slices"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
)

// Nearly all rules of a vulnerability end with the same package, only their first element tells them apart. It has to be
// part of the path or an artifact of the vuln.
func datasetRuleLookupKeys(vulns []models.DependencyVuln) (vulnerabilities []string, firstElements []string) {
	seen := make(map[[2]string]struct{})
	for _, vuln := range vulns {
		for _, element := range slices.Concat([]string{vuln.ComponentPurl}, vuln.VulnerabilityPath, vuln.ArtifactPurls()) {
			key := [2]string{vuln.CVEID, element}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			vulnerabilities = append(vulnerabilities, vuln.CVEID)
			firstElements = append(firstElements, element)
		}
	}
	return vulnerabilities, firstElements
}

type copiedStatement struct {
	assetID   uuid.UUID
	datasetID uuid.UUID
	vexSource string
	matcher   string
}

func copiedStatementOf(rule models.VEXRule) copiedStatement {
	statement := copiedStatement{assetID: rule.AssetID, vexSource: rule.VexSource, matcher: rule.Matcher()}
	if rule.DatasetID != nil {
		statement.datasetID = *rule.DatasetID
	}
	return statement
}

func datasetRuleOwners(ctx context.Context, tx shared.DB, vexRuleRepository shared.VEXRuleRepository, assetIDs []uuid.UUID) (ownersByAsset map[uuid.UUID][]uuid.UUID, ownerIDs []uuid.UUID, err error) {
	ownersByAsset, err = vexRuleRepository.FindDatasetRuleOwners(ctx, tx, assetIDs)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch the owners of the dataset rules: %w", err)
	}
	ownerIDs = utils.UniqBy(slices.Concat(slices.Collect(maps.Values(ownersByAsset))...), func(id uuid.UUID) uuid.UUID { return id })
	return ownersByAsset, ownerIDs, nil
}

// The first copy of a statement wins, a dataset changing its status later does not affect the asset. A copy whose vuln
// stays open (an affected statement only comments) would be recommended again on every run as well.
func DatasetRuleRecommendations(ctx context.Context, vexRuleRepository shared.VEXRuleRepository, tx shared.DB, vulns []models.DependencyVuln, loadArtifacts ArtifactLoader) ([]models.VEXRuleRecommendation, error) {
	if len(vulns) == 0 {
		return nil, nil
	}
	if loadArtifacts != nil {
		artifacts, err := loadArtifacts(ctx, utils.Map(vulns, func(vuln models.DependencyVuln) uuid.UUID { return vuln.ID }))
		if err != nil {
			return nil, fmt.Errorf("failed to load the artifacts of the vulns: %w", err)
		}
		// a copy, the caller may save its vulns and must not save the artifacts with them
		vulns = slices.Clone(vulns)
		for i := range vulns {
			vulns[i].Artifacts = artifacts[vulns[i].ID]
		}
	}

	assets := make(map[uuid.UUID]struct{})
	for _, vuln := range vulns {
		assets[vuln.AssetID] = struct{}{}
	}
	assetIDs := utils.Keys(assets)
	owners, ownerIDs, err := datasetRuleOwners(ctx, tx, vexRuleRepository, assetIDs)
	if err != nil {
		return nil, err
	}
	vulnerabilities, firstElements := datasetRuleLookupKeys(vulns)
	datasetRules, err := vexRuleRepository.FindDatasetRuleCandidates(ctx, tx, ownerIDs, vulnerabilities, firstElements)
	if err != nil {
		return nil, fmt.Errorf("could not load the dataset rule candidates: %w", err)
	}
	if len(datasetRules) == 0 {
		return nil, nil
	}
	assetRules, err := vexRuleRepository.FindByAssetIDs(ctx, tx, assetIDs)
	if err != nil {
		return nil, fmt.Errorf("could not load the rules of the assets: %w", err)
	}
	assetRuleIDs := make(map[string]struct{}, len(assetRules))
	copiedStatements := make(map[copiedStatement]struct{}, len(assetRules))
	for _, rule := range assetRules {
		assetRuleIDs[rule.ID] = struct{}{}
		copiedStatements[copiedStatementOf(rule)] = struct{}{}
	}

	rules := make([]models.VEXRule, 0, len(datasetRules))
	datasetRuleByID := make(map[string]models.DatasetVEXRule, len(datasetRules))
	for _, datasetRule := range datasetRules {
		if rule, ok := transformer.DatasetVEXRuleToVEXRule(datasetRule); ok {
			rules = append(rules, rule)
			datasetRuleByID[rule.ID] = datasetRule
		}
	}
	matches, err := MatchVEXRules(ctx, vulns, rules, nil)
	if err != nil {
		return nil, err
	}

	var recommendations []models.VEXRuleRecommendation
	for _, vuln := range vulns {
		for _, rule := range matches[vuln.ID] {
			datasetRule := datasetRuleByID[rule.ID]
			if !datasetRule.Dataset.AppliesTo(owners[vuln.AssetID]) {
				continue
			}
			copy, _ := transformer.RecommendationToVEXRule(models.VEXRuleRecommendation{AssetID: vuln.AssetID, DatasetVEXRule: &datasetRule}, "")
			if _, copied := assetRuleIDs[copy.ID]; copied {
				continue
			}
			statement := copiedStatementOf(copy)
			if _, copied := copiedStatements[statement]; copied {
				continue
			}
			// a dataset which was deleted and uploaded again has a new id, its copies have none
			statement.datasetID = uuid.Nil
			if _, copied := copiedStatements[statement]; copied {
				continue
			}
			recommendations = append(recommendations, models.VEXRuleRecommendation{
				ID:                      utils.HashString(fmt.Sprintf("%s/%s", vuln.ID, rule.ID)),
				AssetID:                 vuln.AssetID,
				DependencyVulnID:        vuln.ID,
				DependencyVulnSignature: vuln.Signature,
				DatasetVEXRuleID:        &datasetRule.ID,
				Confidence:              datasetRule.Confidence,
			})
		}
	}
	return recommendations, nil
}
