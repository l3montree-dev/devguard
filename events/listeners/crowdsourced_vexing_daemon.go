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

package listeners

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/crowdsourcevexing"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/pkg/errors"
)

func (runner *DaemonRunner) RunCrowdsourcedVexingDaemon(ctx context.Context) error {
	start := time.Now()
	if err := runner.computeCrowdsourcedVexingDataset(ctx); err != nil {
		return errors.Wrap(err, "failed to compute the crowdsourced vexing dataset")
	}
	slog.Info("computed the crowdsourced vexing dataset", "duration", time.Since(start))
	return nil
}

type crowdsourcedVexingWinner struct {
	rule       models.VEXRule
	confidence float64
}

// The asset rules of all assets vote per vuln. A rule winning on several vulns keeps its highest confidence.
func (runner *DaemonRunner) computeCrowdsourcedVexingDataset(ctx context.Context) error {
	winners, err := runner.voteOnAssetRules(ctx)
	if err != nil {
		return err
	}

	var statements []schemas.VEXStatement
	for _, winner := range winners {
		for _, statement := range transformer.PrepareVEXRulesForExploitabilityExchange([]models.VEXRule{winner.rule}).Statements {
			statement.Confidence = new(winner.confidence)
			statements = append(statements, statement)
		}
	}

	changes, _, err := transformExchangeStatements(models.CrowdsourcedVexingDataset, statements)
	if err != nil {
		return err
	}
	changes.full = true
	return runner.db.WithContext(ctx).Transaction(func(tx shared.DB) error {
		return replaceDatasetVEXRules(tx, models.CrowdsourcedVexingDataset, changes)
	})
}

// Only rules scoped to a vulnerability vote and only the vulns of those vulnerabilities are loaded. A recommended
// rule does not vote, it would echo its dataset.
func (runner *DaemonRunner) voteOnAssetRules(ctx context.Context) (map[string]crowdsourcedVexingWinner, error) {
	winners := make(map[string]crowdsourcedVexingWinner)
	var rules []models.VEXRule
	if err := runner.vexRuleRepository.GetDB(ctx, nil).Preload("Asset").Where("event_type != ? AND vulnerability IS NOT NULL AND was_recommended = ?", dtos.EventTypeReopened, false).Find(&rules).Error; err != nil {
		return nil, errors.Wrap(err, "failed to fetch the asset rules")
	}
	if len(rules) == 0 {
		return winners, nil
	}
	vulnerabilities := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		vulnerabilities[*rule.Vulnerability] = struct{}{}
	}

	crowdsourcedCtx, err := runner.buildCrowdsourcedVexingContext(ctx, nil, rules)
	if err != nil {
		return nil, errors.Wrap(err, "failed to build crowdsourced vexing context")
	}

	for vulns, err := range runner.dependencyVulnRepository.GetOpenVulns(ctx, nil, utils.Keys(vulnerabilities), 10_000) {
		if err != nil {
			return nil, errors.Wrap(err, "failed to fetch the open vulns")
		}
		matches, err := services.MatchVEXRules(ctx, vulns, rules, services.ArtifactLoaderOf(runner.dependencyVulnRepository, nil))
		if err != nil {
			return nil, errors.Wrap(err, "failed to match the asset rules")
		}
		for _, matchingRules := range matches {
			winner, confidence, _, err := crowdsourcevexing.CrowdsourcedVexing(
				matchingRules,
				crowdsourcedCtx.CrowdSourceVexingOrgs,
				crowdsourcedCtx.CrowdSourceVexingProj,
				crowdsourcedCtx.Assets,
			)
			if errors.Is(err, crowdsourcevexing.ErrNoRecommendation) {
				continue
			}
			if err != nil {
				return nil, errors.Wrap(err, "failed to vote on the asset rules")
			}
			key := winner.Matcher()
			if current, ok := winners[key]; !ok || confidence > current.confidence {
				winners[key] = crowdsourcedVexingWinner{rule: winner, confidence: confidence}
			}
		}
	}
	return winners, nil
}

func (runner *DaemonRunner) buildCrowdsourcedVexingContext(ctx context.Context, tx shared.DB, vexRules []models.VEXRule) (services.CrowdsourcedVexingContext, error) {
	projectIDs := utils.Map(vexRules, func(r models.VEXRule) uuid.UUID { return r.Asset.ProjectID })

	projects, err := runner.projectRepository.GetByProjectIDs(ctx, tx, projectIDs)
	if err != nil {
		return services.CrowdsourcedVexingContext{}, err
	}

	orgIDs := utils.Map(projects, func(p models.Project) uuid.UUID { return p.OrganizationID })

	orgs, err := runner.orgRepository.GetOrgByIDs(ctx, tx, orgIDs)
	if err != nil {
		return services.CrowdsourcedVexingContext{}, err
	}

	projectTrustedEntities, err := runner.trustedEntityRepository.GetTrustedEntitiesByProjectIDs(ctx, tx, projectIDs)
	if err != nil {
		return services.CrowdsourcedVexingContext{}, err
	}
	projectTrustScores := trustScoreMap(projectTrustedEntities, func(te models.TrustedEntity) uuid.UUID { return *te.ProjectID })

	orgTrustedEntities, err := runner.trustedEntityRepository.GetTrustedEntitiesByOrganizationIDs(ctx, tx, orgIDs)
	if err != nil {
		return services.CrowdsourcedVexingContext{}, err
	}
	orgTrustScores := trustScoreMap(orgTrustedEntities, func(te models.TrustedEntity) uuid.UUID { return *te.OrganizationID })

	orgRBACData := make([]services.OrgRBACData, len(orgs))
	eg := utils.ErrGroup[struct{}](8)
	for i, org := range orgs {
		eg.Go(func() (struct{}, error) {
			domainRBAC := runner.rbacProvider.GetDomainRBAC(org.ID.String())
			memberIDs, err := domainRBAC.GetAllMembersOfOrganization()
			if err != nil {
				return struct{}{}, err
			}
			ownerID, err := domainRBAC.GetOwnerOfOrganization()
			if err != nil {
				return struct{}{}, err
			}
			orgRBACData[i] = services.OrgRBACData{OrgID: org.ID, OwnerID: ownerID, MemberIDs: memberIDs}
			return struct{}{}, nil
		})
	}
	if _, err := eg.WaitAndCollect(); err != nil {
		return services.CrowdsourcedVexingContext{}, err
	}

	return services.BuildCrowdsourcedVexingContext(vexRules, projects, orgs, projectTrustScores, orgTrustScores, orgRBACData), nil
}

func trustScoreMap(entities []models.TrustedEntity, key func(models.TrustedEntity) uuid.UUID) map[uuid.UUID]float64 {
	scores := make(map[uuid.UUID]float64, len(entities))
	for _, te := range entities {
		scores[key(te)] = te.TrustScore
	}
	return scores
}
