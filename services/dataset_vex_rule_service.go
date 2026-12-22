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
// A dataset rule already copied into the asset rules is no candidate of that asset, otherwise a copy whose vuln stays
// open (an affected statement only comments) would be recommended again on every run.
func DatasetRuleRecommendations(ctx context.Context, vexRuleRepository shared.VEXRuleRepository, tx shared.DB, vulns []models.DependencyVuln, loadArtifacts ArtifactLoader) ([]models.VEXRuleRecommendation, error) {
	if len(vulns) == 0 {
		return nil, nil
	}
	vulnerabilities, purls := datasetRuleCandidateKeys(vulns)
	vulnsByAsset := make(map[uuid.UUID][]models.DependencyVuln)
	for _, vuln := range vulns {
		vulnsByAsset[vuln.AssetID] = append(vulnsByAsset[vuln.AssetID], vuln)
	}
	assetIDs := utils.Keys(vulnsByAsset)
	datasetRules, err := vexRuleRepository.FindDatasetRuleCandidates(ctx, tx, assetIDs, vulnerabilities, purls)
	if err != nil {
		return nil, fmt.Errorf("could not load the dataset rule candidates: %w", err)
	}
	if len(datasetRules) == 0 {
		return nil, nil
	}
	copies, err := vexRuleRepository.FindRecommendedByAssetIDs(ctx, tx, assetIDs)
	if err != nil {
		return nil, fmt.Errorf("could not load the recommended rules: %w", err)
	}
	copyIDs := make(map[string]struct{}, len(copies))
	for _, copy := range copies {
		copyIDs[copy.ID] = struct{}{}
	}

	var recommendations []models.VEXRuleRecommendation
	for assetID, assetVulns := range vulnsByAsset {
		var rules []models.VEXRule
		recommendationOf := make(map[string]models.VEXRuleRecommendation)
		for _, datasetRule := range datasetRules {
			if datasetRule.AssetID != nil && *datasetRule.AssetID != assetID {
				continue
			}
			copy, ok := transformer.RecommendationToVEXRule(models.VEXRuleRecommendation{AssetID: assetID, DatasetVEXRule: &datasetRule}, "")
			if !ok {
				continue
			}
			if _, copied := copyIDs[copy.ID]; copied {
				continue
			}
			rule, _ := transformer.DatasetVEXRuleToVEXRule(datasetRule)
			rules = append(rules, rule)
			recommendationOf[rule.ID] = models.VEXRuleRecommendation{DatasetVEXRuleID: new(datasetRule.ID), Confidence: datasetRule.Confidence}
		}
		if len(rules) == 0 {
			continue
		}

		matches, err := MatchVEXRules(ctx, assetVulns, rules, loadArtifacts)
		if err != nil {
			return nil, err
		}
		for _, vuln := range assetVulns {
			for _, rule := range matches[vuln.ID] {
				recommendation := recommendationOf[rule.ID]
				recommendation.ID = utils.HashString(fmt.Sprintf("%s/%s", vuln.ID, rule.ID))
				recommendation.AssetID = vuln.AssetID
				recommendation.DependencyVulnID = vuln.ID
				recommendation.DependencyVulnSignature = vuln.Signature
				recommendations = append(recommendations, recommendation)
			}
		}
	}
	return recommendations, nil
}
