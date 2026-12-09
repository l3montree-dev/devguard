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
	"log/slog"
	"slices"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/crowdsourcevexing"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/statemachine"
	"github.com/l3montree-dev/devguard/utils"
)

func createVulnEventFromVEXRule(vuln models.DependencyVuln, rule *models.VEXRule) (models.VulnEvent, error) {
	var ev models.VulnEvent
	var err error

	switch rule.EventType {
	case dtos.EventTypeReopened:
		ev, err = models.NewReopenedEvent(
			vuln.CalculateHash(),
			dtos.VulnTypeDependencyVuln,
			rule.CreatedByID,
			rule.Justification,
			true,
			nil,
		), nil

	case dtos.EventTypeFalsePositive:
		ev, err = models.NewFalsePositiveEvent(
			vuln.CalculateHash(),
			dtos.VulnTypeDependencyVuln,
			rule.CreatedByID,
			rule.Justification,
			rule.MechanicalJustification,
			true,
			nil,
		), nil

	case dtos.EventTypeAccepted:
		ev, err = models.NewAcceptedEvent(
			vuln.CalculateHash(),
			dtos.VulnTypeDependencyVuln,
			rule.CreatedByID,
			rule.Justification,
			true,
			nil,
		), nil

	case dtos.EventTypeComment:
		ev, err = models.NewCommentEvent(
			vuln.CalculateHash(),
			dtos.VulnTypeDependencyVuln,
			rule.CreatedByID,
			rule.Justification,
			true,
			nil,
		), nil

	default:
		ev, err = models.VulnEvent{}, fmt.Errorf("unsupported event type from VEX rule: %s", rule.EventType)
	}
	ev.VexRuleID = &rule.ID
	if err != nil {
		return models.VulnEvent{}, fmt.Errorf("failed to create event from VEX rule: %w", err)
	}

	return ev, nil
}

func shouldApplyVexEvent(vuln models.DependencyVuln, event models.VulnEvent) bool {
	// we never accept a false positive.
	// we never reopen a false positive
	switch vuln.State {
	case dtos.VulnStateFalsePositive:
		if event.Type != dtos.EventTypeFalsePositive { // this does not make much sense - but we might have a better false positive description
			return false
		}
	case dtos.VulnStateAccepted:
		if event.Type != dtos.EventTypeFalsePositive && event.Type != dtos.EventTypeReopened {
			return false
		}
	case dtos.VulnStateOpen:
	default:
		return false
	}

	// an event that does not change the state is only applied if it differs from the last one
	probe := vuln
	statemachine.Apply(&probe, event)
	if probe.GetState() != vuln.GetState() {
		return true
	}

	events := vuln.GetEvents()
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Type == dtos.EventTypeRawRiskAssessmentUpdated || events[i].Type.IsArtifactLinkEvent() {
			continue
		}
		last := events[i]
		if last.Type != event.Type {
			return true
		}
		if last.Justification == nil || event.Justification == nil {
			return last.Justification != nil || event.Justification != nil
		}
		return *last.Justification != *event.Justification
	}
	return true
}

func ApplyVEXRulesToVulns(ctx context.Context, rules []models.VEXRule, vulns []models.DependencyVuln, loadArtifacts ArtifactLoader) (updatedVulns []models.DependencyVuln, events []models.VulnEvent, err error) {
	rulesByVuln, err := MatchVEXRules(ctx, vulns, utils.Filter(rules, func(r models.VEXRule) bool { return r.Enabled }), loadArtifacts)
	if err != nil {
		slog.Error("failed to match VEX rules to existing vulnerabilities", "error", err)
		return nil, nil, err
	}

	type vexCandidate struct {
		vuln models.DependencyVuln
		ev   models.VulnEvent
	}
	candidates := make(map[uuid.UUID]vexCandidate)

	for _, vuln := range vulns {
		for _, rule := range rulesByVuln[vuln.ID] {
			ev, err := createVulnEventFromVEXRule(vuln, &rule)
			if err != nil {
				slog.Error("failed to create event from VEX rule", "error", err)
				return nil, nil, err
			}

			if !shouldApplyVexEvent(vuln, ev) {
				continue
			}

			// only a single event per vuln is applied, multiple matching rules would otherwise be applied in random map order
			if current, ok := candidates[vuln.ID]; !ok || eventHasHigherPriority(ev, current.ev) {
				candidates[vuln.ID] = vexCandidate{vuln: vuln, ev: ev}
			}
		}
	}

	if len(candidates) == 0 {
		return nil, nil, nil
	}

	updatedVulns = make([]models.DependencyVuln, 0, len(candidates))
	events = make([]models.VulnEvent, 0, len(candidates))

	for _, c := range candidates {
		statemachine.Apply(&c.vuln, c.ev)
		events = append(events, c.ev)
		updatedVulns = append(updatedVulns, c.vuln)
	}

	slog.Info("applied VEX rules to existing vulnerabilities",
		"rulesApplied", len(rules),
		"vulnsUpdated", len(updatedVulns),
		"eventsCreated", len(events))
	return updatedVulns, events, nil
}

var vexEventPriority = map[dtos.VulnEventType]int{
	dtos.EventTypeFalsePositive: 3,
	dtos.EventTypeReopened:      2,
	dtos.EventTypeAccepted:      1,
}

// falsePositive > reopened > accepted, ties between rules of the same type are broken by rule id
func eventHasHigherPriority(a, b models.VulnEvent) bool {
	pa, pb := vexEventPriority[a.Type], vexEventPriority[b.Type]
	return pa > pb || (pa == pb && *a.VexRuleID < *b.VexRuleID)
}

func VulnStateForVEXRuleEventType(eventType dtos.VulnEventType) dtos.VulnState {
	if eventType == dtos.EventTypeReopened {
		return dtos.VulnStateAccepted
	}
	return dtos.VulnStateOpen
}

func ComputeGroupVEXRuleEvents(ctx context.Context, rules []models.VEXRule, representativeVulns []models.DependencyVuln, loadArtifacts ArtifactLoader) ([]models.VulnEvent, error) {
	_, events, err := ApplyVEXRulesToVulns(ctx, rules, representativeVulns, loadArtifacts)
	if err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, nil
	}

	vulnByID := make(map[uuid.UUID]models.DependencyVuln, len(representativeVulns))
	for _, v := range representativeVulns {
		vulnByID[v.ID] = v
	}

	groupEvents := make([]models.VulnEvent, 0, len(events))
	for _, ev := range events {
		if ev.DependencyVulnID == nil {
			continue
		}
		vuln, ok := vulnByID[*ev.DependencyVulnID]
		if !ok {
			continue
		}
		ev.DependencyVulnID = nil
		ev.AssetSignature = &vuln.AssetSignature
		groupEvents = append(groupEvents, ev)
	}
	return groupEvents, nil
}

func SetVEXRulesEnabledFromParanoidMode(rules []models.VEXRule, paranoidMode bool) {
	enabled := !paranoidMode
	for i := range rules {
		rules[i].Enabled = enabled
	}
}

type assetAndSource struct {
	AssetID   uuid.UUID
	VexSource string
}

func GroupRulesByAssetAndSource(rules []models.VEXRule) map[assetAndSource][]models.VEXRule {
	grouped := make(map[assetAndSource][]models.VEXRule)
	for _, r := range rules {
		key := assetAndSource{AssetID: r.AssetID, VexSource: r.VexSource}
		grouped[key] = append(grouped[key], r)
	}
	return grouped
}

func DiffVEXRules(newRules []models.VEXRule, existingRules []models.VEXRule) (rulesToAdd []models.VEXRule, rulesToRemove []models.VEXRule) {
	existingByGroup := GroupRulesByAssetAndSource(existingRules)

	for key, group := range GroupRulesByAssetAndSource(newRules) {
		add, remove := DiffVEXRulesForSource(group, existingByGroup[key])
		rulesToAdd = append(rulesToAdd, add...)
		rulesToRemove = append(rulesToRemove, remove...)
	}

	return rulesToAdd, rulesToRemove
}

func DiffVEXRulesForSource(newRules []models.VEXRule, existingRules []models.VEXRule) (rulesToAdd []models.VEXRule, rulesToRemove []models.VEXRule) {
	if len(newRules) == 0 {
		return nil, nil
	}
	result := utils.CompareSlices(newRules, existingRules, func(a models.VEXRule) string {
		return a.ID
	})
	return result.OnlyInA, result.OnlyInB
}

type ArtifactLoader func(ctx context.Context, vulnIDs []uuid.UUID) (map[uuid.UUID][]models.Artifact, error)

func ArtifactLoaderOf(dependencyVulnRepository shared.DependencyVulnRepository, tx shared.DB) ArtifactLoader {
	return func(ctx context.Context, vulnIDs []uuid.UUID) (map[uuid.UUID][]models.Artifact, error) {
		return dependencyVulnRepository.GetArtifactsByVulnIDs(ctx, tx, vulnIDs)
	}
}

// Returns every matching rule per vuln. A path pattern rule is only matched against the vulns of its vulnerability. The
// artifacts are loaded only for the vulns a CEL rule is evaluated against and the ones a path pattern needs them for,
// without loader the artifacts the vulns have are used. Callers scope the rules to the session beforehand.
func MatchVEXRules(ctx context.Context, vulns []models.DependencyVuln, rules []models.VEXRule, loadArtifacts ArtifactLoader) (map[uuid.UUID][]models.VEXRule, error) {
	pathPatternRules := make(map[string][]models.VEXRule)
	var celRules []models.VEXRule
	celScopes := make(map[string]struct{})
	hasUnscopedCELRule := false
	for _, rule := range rules {
		switch {
		case rule.IsPathPattern():
			pathPatternRules[utils.SafeDereference(rule.Vulnerability)] = append(pathPatternRules[utils.SafeDereference(rule.Vulnerability)], rule)
		case rule.Vulnerability != nil:
			celRules = append(celRules, rule)
			celScopes[*rule.Vulnerability] = struct{}{}
		default:
			celRules = append(celRules, rule)
			hasUnscopedCELRule = true
		}
	}

	type undecided struct {
		vuln int
		rule models.VEXRule
	}
	var undecidedMatches []undecided
	needsArtifacts := make(map[uuid.UUID]struct{})
	result := make(map[uuid.UUID][]models.VEXRule)
	for i, vuln := range vulns {
		for _, rule := range pathPatternRules[vuln.CVEID] {
			matches, artifactsDecide := celrules.PathPatternOf(*rule.PathPattern).MatchesWithoutArtifacts(vuln.VulnerabilityPath)
			if artifactsDecide {
				undecidedMatches = append(undecidedMatches, undecided{vuln: i, rule: rule})
				needsArtifacts[vuln.ID] = struct{}{}
			} else if matches {
				result[vuln.ID] = append(result[vuln.ID], rule)
			}
		}
		if _, scoped := celScopes[vuln.CVEID]; hasUnscopedCELRule || scoped {
			needsArtifacts[vuln.ID] = struct{}{}
		}
	}

	if loadArtifacts != nil && len(needsArtifacts) > 0 {
		artifacts, err := loadArtifacts(ctx, utils.Keys(needsArtifacts))
		if err != nil {
			return nil, fmt.Errorf("failed to load the artifacts of the vulns: %w", err)
		}
		// a copy, the caller may save its vulns and must not save the artifacts with them
		vulns = slices.Clone(vulns)
		for i := range vulns {
			if _, ok := needsArtifacts[vulns[i].ID]; ok {
				vulns[i].Artifacts = artifacts[vulns[i].ID]
			}
		}
	}

	for _, match := range undecidedMatches {
		vuln := vulns[match.vuln]
		if celrules.PathPatternOf(*match.rule.PathPattern).Matches(vuln.VulnerabilityPath, vuln.ArtifactPurls()) {
			result[vuln.ID] = append(result[vuln.ID], match.rule)
		}
	}

	if len(celRules) == 0 {
		return result, nil
	}
	celRuleByID := make(map[string]models.VEXRule, len(celRules))
	for _, rule := range celRules {
		celRuleByID[rule.ID] = rule
	}
	compiledRules, err := celrules.CompileVEXRules(ctx, celRules)
	if err != nil {
		return nil, fmt.Errorf("failed to compile VEX rules: %w", err)
	}
	celVulns := utils.Filter(vulns, func(vuln models.DependencyVuln) bool {
		_, ok := needsArtifacts[vuln.ID]
		return ok
	})
	vulnMaps, err := celrules.PrepareVulnsForEval(ctx, celVulns)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare vulns for evaluation: %w", err)
	}
	matches, err := celrules.EvalCompiledVEXRules(ctx, compiledRules, vulnMaps)
	if err != nil {
		return nil, fmt.Errorf("failed to evaluate CEL expressions for VEX rules: %w", err)
	}
	for vulnID, matchingRuleIDs := range matches {
		parsedVulnID, err := uuid.Parse(vulnID)
		if err != nil {
			return nil, fmt.Errorf("failed to parse vulnID %s: %w", vulnID, err)
		}
		for _, ruleID := range matchingRuleIDs {
			result[parsedVulnID] = append(result[parsedVulnID], celRuleByID[ruleID])
		}
	}
	return result, nil
}

type CrowdsourcedVexingContext struct {
	VexRules              []models.VEXRule
	CrowdSourceVexingOrgs []crowdsourcevexing.Organization
	CrowdSourceVexingProj []crowdsourcevexing.Project
	Assets                []models.Asset
}

type OrgRBACData struct {
	OrgID     uuid.UUID
	OwnerID   string
	MemberIDs []string
}

func BuildCrowdsourcedVexingContext(
	vexRules []models.VEXRule,
	projects []models.Project,
	orgs []models.Org,
	projectTrustScores map[uuid.UUID]float64,
	orgTrustScores map[uuid.UUID]float64,
	orgRBACData []OrgRBACData,
) CrowdsourcedVexingContext {
	rbacByOrg := make(map[uuid.UUID]OrgRBACData, len(orgRBACData))
	for _, d := range orgRBACData {
		rbacByOrg[d.OrgID] = d
	}

	crowdSourceVexingOrgs := make([]crowdsourcevexing.Organization, len(orgs))
	for i, org := range orgs {
		rbacData := rbacByOrg[org.ID]
		crowdSourceVexingOrgs[i] = mapOrg(org, orgTrustScores[org.ID], rbacData.OwnerID, rbacData.MemberIDs)
	}

	return CrowdsourcedVexingContext{
		VexRules:              vexRules,
		CrowdSourceVexingOrgs: crowdSourceVexingOrgs,
		CrowdSourceVexingProj: utils.Map(projects, func(p models.Project) crowdsourcevexing.Project {
			return mapProject(p, projectTrustScores[p.ID])
		}),
		Assets: utils.Map(vexRules, func(r models.VEXRule) models.Asset { return r.Asset }),
	}
}

func mapOrg(org models.Org, orgTrustscore float64, ownerID string, organizationMemberIDs []string) crowdsourcevexing.Organization {
	return crowdsourcevexing.Organization{
		ID:         org.ID,
		Trustscore: orgTrustscore,
		CreatedAt:  org.CreatedAt,
		CreatedBy:  ownerID,
		UserIDs:    organizationMemberIDs,
	}
}

func mapProject(project models.Project, projectTrustscore float64) crowdsourcevexing.Project {
	return crowdsourcevexing.Project{
		ID:             project.ID,
		OrganizationID: project.OrganizationID,
		Trustscore:     projectTrustscore,
	}
}
