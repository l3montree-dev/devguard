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
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
)

func datasetRuleCandidateKeys(vulns []models.DependencyVuln) ([]string, []string) {
	vulnerabilities := make(map[string]struct{}, len(vulns))
	purls := make(map[string]struct{})
	addPurl := func(purl string) {
		if _, purlWithoutVersion, _, ok := schemas.PathElement(purl).Split(); ok {
			purls[purlWithoutVersion] = struct{}{}
		}
	}
	for _, vuln := range vulns {
		vulnerabilities[vuln.CVEID] = struct{}{}
		addPurl(vuln.ComponentPurl)
		for _, element := range vuln.VulnerabilityPath {
			addPurl(element)
		}
	}
	return utils.Keys(vulnerabilities), utils.Keys(purls)
}

// Only the dataset rules sharing a vulnerability and a purl with the vulns are matched, which keeps the product of
// rules and vulns small.
func DatasetRuleRecommendations(ctx context.Context, vexRuleRepository shared.VEXRuleRepository, tx shared.DB, vulns []models.DependencyVuln, loadArtifacts ArtifactLoader) ([]models.VEXRuleRecommendation, error) {
	if len(vulns) == 0 {
		return nil, nil
	}
	vulnerabilities, purls := datasetRuleCandidateKeys(vulns)
	assetIDs := make(map[uuid.UUID]struct{})
	for _, vuln := range vulns {
		assetIDs[vuln.AssetID] = struct{}{}
	}
	datasetRules, err := vexRuleRepository.FindDatasetRuleCandidates(ctx, tx, utils.Keys(assetIDs), vulnerabilities, purls)
	if err != nil {
		return nil, fmt.Errorf("could not load the dataset rule candidates: %w", err)
	}

	rules := make([]models.VEXRule, 0, len(datasetRules))
	recommendationOf := make(map[string]models.VEXRuleRecommendation, len(datasetRules))
	assetOf := make(map[string]*uuid.UUID, len(datasetRules))
	for _, datasetRule := range datasetRules {
		if rule, ok := transformer.DatasetVEXRuleToVEXRule(datasetRule); ok {
			rules = append(rules, rule)
			recommendationOf[rule.ID] = models.VEXRuleRecommendation{DatasetVEXRuleID: new(datasetRule.ID), Confidence: datasetRule.Confidence}
			assetOf[rule.ID] = datasetRule.AssetID
		}
	}

	matches, err := MatchVEXRules(ctx, vulns, rules, loadArtifacts)
	if err != nil {
		return nil, err
	}
	var recommendations []models.VEXRuleRecommendation
	for _, vuln := range vulns {
		for _, rule := range matches[vuln.ID] {
			if assetID := assetOf[rule.ID]; assetID != nil && *assetID != vuln.AssetID {
				continue
			}
			recommendation := recommendationOf[rule.ID]
			recommendation.ID = utils.HashString(fmt.Sprintf("%s/%s", vuln.ID, rule.ID))
			recommendation.AssetID = vuln.AssetID
			recommendation.DependencyVulnID = vuln.ID
			recommendation.DependencyVulnSignature = vuln.Signature
			recommendations = append(recommendations, recommendation)
		}
	}
	return recommendations, nil
}
