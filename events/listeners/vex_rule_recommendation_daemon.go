package listeners

import (
	"context"
	"iter"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/pkg/errors"
)

const (
	recommendationBatchSize = 10_000

	vexRuleRecommendationLastRunKey = "vexRuleRecommendation.lastRun"
)

// The crowdsourced vexing daemon runs right before, its rules are recommended like the ones of every other dataset.
//
// A path pattern rule which did not match a vuln never will, unless the rule, the vuln or its artifacts changed. The first
// run evaluates the vulns of all rules.
//
// Every batch commits on its own, a transaction around the run would block the scans until it ends. The batches a failed
// run committed stay valid, evaluating a vuln again only replaces its recommendations.
func (runner *DaemonRunner) RunVEXRuleRecommendationDaemon(ctx context.Context) error {
	start := time.Now()
	var lastRun time.Time
	if err := runner.configService.GetJSONConfig(ctx, vexRuleRecommendationLastRunKey, &lastRun); err != nil && !shared.IsNotFound(err) {
		return errors.Wrap(err, "failed to read the last run of the recommendation daemon")
	}
	// a transaction commits its rules and vulns with timestamps from before the commit, no daemon runs longer than this
	changedSince := lastRun.Add(-events.HandlerTimeout)

	vulns, recommendations, err := runner.recommendChangedDatasetRules(ctx, changedSince, lastRun.IsZero())
	if err != nil {
		return errors.Wrap(err, "failed to recommend the dataset rules")
	}

	// The batches are not ordered by time, so a failed run has to evaluate all changes again.
	if err := runner.configService.SetJSONConfig(ctx, vexRuleRecommendationLastRunKey, start); err != nil {
		return errors.Wrap(err, "failed to store the last run of the recommendation daemon")
	}
	slog.Info("vex rule recommendation daemon: recommended the dataset rules", "duration", time.Since(start), "vulns", vulns, "recommendations", recommendations)
	return nil
}

func (runner *DaemonRunner) recommendChangedDatasetRules(ctx context.Context, changedSince time.Time, firstRun bool) (vulnCount int, recommendationCount int, err error) {
	cveIDs, err := runner.vexRuleRepository.FindVulnerabilitiesOfChangedDatasetRules(ctx, nil, changedSince)
	if err != nil {
		return 0, 0, errors.Wrap(err, "failed to fetch the vulnerabilities of the changed dataset rules")
	}
	var sources []iter.Seq2[[]models.DependencyVuln, error]
	// without vulnerabilities all open vulns would be loaded
	if len(cveIDs) > 0 {
		sources = append(sources, runner.dependencyVulnRepository.GetOpenVulns(ctx, nil, cveIDs, recommendationBatchSize))
	}
	if !firstRun {
		sources = append(sources, runner.dependencyVulnRepository.GetOpenVulnsChangedSince(ctx, nil, changedSince, recommendationBatchSize))
	}

	for _, source := range sources {
		for vulns, err := range source {
			if err != nil {
				return 0, 0, errors.Wrap(err, "failed to fetch the open vulns")
			}
			recommendations, err := services.DatasetRuleRecommendations(ctx, runner.vexRuleRepository, nil, vulns, services.ArtifactLoaderOf(runner.dependencyVulnRepository, nil))
			if err != nil {
				return 0, 0, err
			}
			vulnIDs := utils.Map(vulns, func(vuln models.DependencyVuln) uuid.UUID { return vuln.ID })
			if err := runner.vexRuleRecommendationRepository.ReplaceByDependencyVulnIDs(ctx, nil, vulnIDs, recommendations); err != nil {
				return 0, 0, errors.Wrap(err, "failed to store the recommendations")
			}
			vulnCount += len(vulns)
			recommendationCount += len(recommendations)
		}
	}
	return vulnCount, recommendationCount, errors.Wrap(runner.vexRuleRecommendationRepository.DeleteByClosedDependencyVulns(ctx, nil), "failed to delete the recommendations of closed vulns")
}

func (runner *DaemonRunner) recommendDatasetRulesToImportedAsset(ctx context.Context, payload events.AssetPayload) error {
	return services.RecommendDatasetRulesToAsset(ctx, nil, runner.vexRuleRepository, runner.vexRuleRecommendationRepository, runner.dependencyVulnRepository, payload.AssetID)
}
