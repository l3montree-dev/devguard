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

package transformer

import (
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/artifact"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/utils"
)

// the CEL expression of a path pattern rule is its CEL form, so a client only knowing CEL rules can show it
func VEXRuleToDTOWithCount(rule models.VEXRule, appliesToCount int) dtos.VEXRule {
	dto := dtos.VEXRule{
		ID:                               rule.ID,
		AssetID:                          rule.AssetID,
		VexSource:                        rule.VexSource,
		Title:                            rule.Title,
		Justification:                    rule.Justification,
		MechanicalJustification:          rule.MechanicalJustification,
		EventType:                        rule.EventType,
		CELExpression:                    utils.SafeDereference(rule.CELExpression),
		CreatedByID:                      rule.CreatedByID,
		CreatedAt:                        rule.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
		RecommendedRule:                  rule.WasRecommended,
		Type:                             "cel",
		CVEID:                            utils.SafeDereference(rule.Vulnerability),
		AppliesToAmountOfDependencyVulns: appliesToCount,
	}
	if rule.IsPathPattern() {
		pattern := celrules.PathPatternOf(*rule.PathPattern)
		dto.Type = "pathPattern"
		dto.PathPattern = pattern
		dto.CELExpression = celrules.ToCELExpression(dto.CVEID, pattern)
	}
	return dto
}

// a path pattern rule stores no CEL expression, a client only knowing CEL rules needs it derived
func celExpressionOf(rule models.VEXRule) string {
	if rule.IsPathPattern() {
		return celrules.ToCELExpression(utils.SafeDereference(rule.Vulnerability), celrules.PathPatternOf(*rule.PathPattern))
	}
	return utils.SafeDereference(rule.CELExpression)
}

// the frontend tells crowdsourced recommendations apart from the ones of upstream datasets
func VEXRuleRecommendationToDTO(rec models.VEXRuleRecommendation) dtos.VexRuleRecommendation {
	var rule models.VEXRule
	if rec.DatasetVEXRule != nil {
		rule, _ = DatasetVEXRuleToVEXRule(*rec.DatasetVEXRule)
	}
	celExpression := celExpressionOf(rule)
	recommendationType := dtos.VexRuleRecommendationTypeUpstream
	if rule.VexSource == artifact.GlobalCrowdsourcedVexingDataset || rule.VexSource == models.CrowdsourcedVexingDataset {
		recommendationType = dtos.VexRuleRecommendationTypeCrowdsourced
	}
	return dtos.VexRuleRecommendation{
		ID:                      rec.ID,
		Title:                   rule.Title,
		CELExpression:           celExpression,
		Justification:           rule.Justification,
		MechanicalJustification: rule.MechanicalJustification,
		EventType:               rule.EventType,
		Type:                    recommendationType,
		Source:                  rule.VexSource,
		Confidence:              utils.OrDefault(rec.Confidence, 1),
		DependencyVulnSignature: rec.DependencyVulnSignature,
	}
}

func VEXRuleToOriginRecommendationDTO(rule models.VEXRule, originProjectSlug, originAssetSlug string) dtos.VexRuleRecommendation {
	return dtos.VexRuleRecommendation{
		Title:                   rule.Title,
		CELExpression:           celExpressionOf(rule),
		Justification:           rule.Justification,
		MechanicalJustification: rule.MechanicalJustification,
		EventType:               rule.EventType,
		Type:                    dtos.VexRuleRecommendationTypeSession,
		Confidence:              1,
		ProjectSlug:             &originProjectSlug,
		AssetSlug:               &originAssetSlug,
	}
}

// the rules have to be ordered by vulnerability
func GroupByVulnerability[T interface{ VulnerabilityName() string }, D any](rules []T, toDTO func(T) D) []dtos.VEXRulesByVulnerability[D] {
	groups := make([]dtos.VEXRulesByVulnerability[D], 0)
	for _, rule := range rules {
		if vulnerability := rule.VulnerabilityName(); len(groups) == 0 || groups[len(groups)-1].Vulnerability != vulnerability {
			groups = append(groups, dtos.VEXRulesByVulnerability[D]{Vulnerability: vulnerability})
		}
		groups[len(groups)-1].Rules = append(groups[len(groups)-1].Rules, toDTO(rule))
	}
	return groups
}

// the rules of a VEX document have no asset yet, the id contains it
func RulesForAsset(rules []models.VEXRule, createdByID string, assetID uuid.UUID) []models.VEXRule {
	vexRules := make([]models.VEXRule, 0, len(rules))
	for _, rule := range rules {
		rule.AssetID = assetID
		rule.CreatedByID = createdByID
		rule.EnsureID()
		vexRules = append(vexRules, rule)
	}
	return vexRules
}
