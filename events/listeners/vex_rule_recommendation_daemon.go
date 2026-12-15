package listeners

import (
	"context"
	"log/slog"
	"time"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/services"
	"github.com/pkg/errors"
)

// The crowdsourced vexing daemon runs right before, its rules are recommended like the ones of every other dataset.
func (runner *DaemonRunner) RunVEXRuleRecommendationDaemon(ctx context.Context) error {
	start := time.Now()
	count, err := runner.recommendDatasetRules(ctx)
	if err != nil {
		return errors.Wrap(err, "failed to recommend the dataset rules")
	}
	slog.Info("vex rule recommendation daemon: recommended the dataset rules", "duration", time.Since(start), "recommendations", count)
	return nil
}

func (runner *DaemonRunner) recommendDatasetRules(ctx context.Context) (int, error) {
	var recommendations []models.VEXRuleRecommendation
	for vulns, err := range runner.dependencyVulnRepository.GetOpenVulns(ctx, nil, nil, 10_000) {
		if err != nil {
			return 0, errors.Wrap(err, "failed to fetch the open vulns")
		}
		batch, err := services.DatasetRuleRecommendations(ctx, runner.vexRuleRepository, nil, vulns, services.ArtifactLoaderOf(runner.dependencyVulnRepository, nil))
		if err != nil {
			return 0, err
		}
		recommendations = append(recommendations, batch...)
	}
	return len(recommendations), runner.vexRuleRecommendationRepository.ReplaceAll(ctx, nil, recommendations)
}
