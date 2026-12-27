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
	"iter"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/crowdsourcevexing"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/lib/pq"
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
			// the votes sum up, the exchange schema rejects a confidence above 1 and the statement would be skipped
			statement.Confidence = new(min(winner.confidence, 1))
			statements = append(statements, statement)
		}
	}

	rules, _, err := transformer.DatasetStatementsToRules(models.CrowdsourcedVexingDataset, statements)
	if err != nil {
		return err
	}
	return runner.db.WithContext(ctx).Transaction(func(tx shared.DB) error {
		return replaceDatasetVEXRules(tx, models.CrowdsourcedVexingDataset, rules)
	})
}

// Only path pattern rules stating a package vote: a CEL rule, e.g. vuln.risk < 4, is the policy of a single asset and the
// datasets only store path patterns with a purl. A copy of an instance dataset does not vote, it would echo its dataset.
func (runner *DaemonRunner) voteOnAssetRules(ctx context.Context) (map[string]crowdsourcedVexingWinner, error) {
	winners := make(map[string]crowdsourcedVexingWinner)
	var rules []models.VEXRule
	if err := runner.vexRuleRepository.GetDB(ctx, nil).Preload("Asset").Where("event_type != ? AND path_pattern IS NOT NULL AND vulnerability IS NOT NULL", dtos.EventTypeReopened).Where(models.AssetOwnVEXRuleCondition).Find(&rules).Error; err != nil {
		return nil, errors.Wrap(err, "failed to fetch the asset rules")
	}
	rules, err := runner.expandRootRules(ctx, rules)
	if err != nil {
		return nil, err
	}
	rules = slices.DeleteFunc(rules, func(rule models.VEXRule) bool {
		_, hasPurl := schemas.NewPurlIndex(*rule.PathPattern)
		return !hasPurl
	})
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

	electorate := crowdsourcevexing.NewElectorate(crowdsourcedCtx.CrowdSourceVexingOrgs, crowdsourcedCtx.CrowdSourceVexingProj, crowdsourcedCtx.Assets)
	for batch := range runner.prefetchOpenVulns(ctx, utils.Keys(vulnerabilities)) {
		if batch.err != nil {
			return nil, errors.Wrap(batch.err, "failed to fetch the open vulns")
		}
		matches, err := services.MatchVEXRules(ctx, batch.vulns, rules, services.ArtifactLoaderOf(runner.dependencyVulnRepository, nil))
		if err != nil {
			return nil, errors.Wrap(err, "failed to match the asset rules")
		}
		for _, matchingRules := range matches {
			winner, confidence, _, err := electorate.Vote(matchingRules)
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

// ROOT stands for the artifacts of the rule's own asset, so the same ROOT pattern of two assets makes two different
// statements and must not count as one vote. Every ROOT rule becomes one rule per artifact of its asset, the elements
// before ROOT are dropped since ROOT anchors the pattern at the start of the path.
func (runner *DaemonRunner) expandRootRules(ctx context.Context, rules []models.VEXRule) ([]models.VEXRule, error) {
	rootIndex := func(rule models.VEXRule) int {
		if rule.PathPattern == nil {
			return -1
		}
		return slices.Index(*rule.PathPattern, schemas.PathElement(normalize.GraphRootNodeID))
	}
	assetIDs := make(map[uuid.UUID]struct{})
	for _, rule := range rules {
		if rootIndex(rule) >= 0 {
			assetIDs[rule.AssetID] = struct{}{}
		}
	}
	if len(assetIDs) == 0 {
		return rules, nil
	}

	var artifacts []models.Artifact
	if err := runner.artifactRepository.GetDB(ctx, nil).Preload("AssetVersion").Where("asset_id = ANY (?)", pq.Array(utils.Keys(assetIDs))).Find(&artifacts).Error; err != nil {
		return nil, errors.Wrap(err, "failed to fetch the artifacts of the assets with ROOT rules")
	}
	artifactPurls := make(map[uuid.UUID][]string)
	for _, artifact := range artifacts {
		purl := normalize.Purlify(artifact.ArtifactName, artifact.AssetVersion.Name)
		if !slices.Contains(artifactPurls[artifact.AssetID], purl) {
			artifactPurls[artifact.AssetID] = append(artifactPurls[artifact.AssetID], purl)
		}
	}

	expanded := make([]models.VEXRule, 0, len(rules))
	for _, rule := range rules {
		root := rootIndex(rule)
		if root < 0 {
			expanded = append(expanded, rule)
			continue
		}
		for _, purl := range artifactPurls[rule.AssetID] {
			pattern := append(schemas.PathPattern{schemas.PathElement(purl)}, (*rule.PathPattern)[root+1:]...)
			artifactRule := rule
			artifactRule.PathPattern = &pattern
			artifactRule.SetPurlIndex(pattern)
			// the electorate maps the rule ids to their statements, the expansions of one rule need their own ids
			artifactRule.ID = utils.HashString(rule.ID + "/" + purl)
			expanded = append(expanded, artifactRule)
		}
	}
	return expanded, nil
}

type openVulnBatch struct {
	vulns []models.DependencyVuln
	err   error
}

// Fetching the vulns takes about as long as matching them, the next batch is loaded while the current one is matched.
// The batches stop once ctx is done, the caller cancels it when it returns early.
func (runner *DaemonRunner) prefetchOpenVulns(ctx context.Context, cveIDs []string) iter.Seq[openVulnBatch] {
	return func(yield func(openVulnBatch) bool) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		batches := make(chan openVulnBatch, 1)
		go func() {
			defer close(batches)
			for vulns, err := range runner.dependencyVulnRepository.GetOpenVulns(ctx, nil, cveIDs, 10_000) {
				select {
				case batches <- openVulnBatch{vulns: vulns, err: err}:
				case <-ctx.Done():
					return
				}
			}
		}()
		for batch := range batches {
			if !yield(batch) {
				return
			}
		}
	}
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
