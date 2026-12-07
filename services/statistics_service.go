package services

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"golang.org/x/sync/errgroup"
)

type statisticsService struct {
	statisticsRepository          shared.StatisticsRepository
	artifactRiskHistoryRepository shared.ArtifactRiskHistoryRepository
	dependencyVulnRepository      shared.DependencyVulnRepository
	artifactRepository            shared.ArtifactRepository
}

var _ shared.StatisticsService = (*statisticsService)(nil)

func NewStatisticsService(statisticsRepository shared.StatisticsRepository, assetRiskHistoryRepository shared.ArtifactRiskHistoryRepository, dependencyVulnRepository shared.DependencyVulnRepository, artifactRepository shared.ArtifactRepository) *statisticsService {
	return &statisticsService{
		statisticsRepository:          statisticsRepository,
		artifactRiskHistoryRepository: assetRiskHistoryRepository,
		dependencyVulnRepository:      dependencyVulnRepository,
		artifactRepository:            artifactRepository,
	}
}

func (s *statisticsService) GetComponentRisk(ctx context.Context, artifactID *uuid.UUID, assetVersionID uuid.UUID) (map[string]models.Distribution, error) {
	dependencyVulns, err := s.dependencyVulnRepository.GetAllOpenVulnsByAssetVersionID(ctx, nil, artifactID, assetVersionID)
	if err != nil {
		return nil, err
	}

	distributionPerComponent := make(map[string]models.Distribution)

	uniqueCombinations := make(map[string]struct{})
	for _, dependencyVuln := range dependencyVulns {
		cvss := float64(dependencyVuln.GetCVE().CVSS)
		if cvss < 0 {
			continue
		}

		componentName := dependencyVuln.ComponentPurl
		if _, exists := distributionPerComponent[componentName]; !exists {
			distributionPerComponent[componentName] = models.Distribution{}
		}

		combinationKey := fmt.Sprintf("%s|%s", dependencyVuln.CVEID, dependencyVuln.ComponentPurl)

		if _, exists := uniqueCombinations[combinationKey]; exists {
			continue // already counted this CVE+PURL combination
		}

		distribution := distributionPerComponent[componentName]

		risk := utils.OrDefault(dependencyVuln.RiskAssessment, 0)

		switch {
		case risk >= 0.0 && risk < 4.0:
			distribution.Low++
		case risk >= 4.0 && risk < 7.0:
			distribution.Medium++
		case risk >= 7.0 && risk < 9.0:
			distribution.High++
		case risk >= 9.0 && risk <= 10.0:
			distribution.Critical++
		}

		switch {
		case cvss >= 0.0 && cvss < 4.0:
			distribution.LowCVSS++
		case cvss >= 4.0 && cvss < 7.0:
			distribution.MediumCVSS++
		case cvss >= 7.0 && cvss < 9.0:
			distribution.HighCVSS++
		case cvss >= 9.0 && cvss <= 10.0:
			distribution.CriticalCVSS++
		}

		distributionPerComponent[componentName] = distribution

		uniqueCombinations[combinationKey] = struct{}{}
	}

	return distributionPerComponent, nil
}

func (s *statisticsService) GetArtifactRiskHistory(ctx context.Context, artifactID *uuid.UUID, assetVersionID uuid.UUID, start time.Time, end time.Time) ([]models.ArtifactRiskHistory, error) {
	return s.artifactRiskHistoryRepository.GetRiskHistory(ctx, nil, artifactID, assetVersionID, start, end)
}

func (s *statisticsService) GetArtifactRiskHistoryWithVersion(ctx context.Context, artifactName *string, assetID uuid.UUID, start time.Time, end time.Time) ([]models.ArtifactRiskHistoryWithVersion, error) {
	return s.artifactRiskHistoryRepository.GetRiskHistoryWithVersion(ctx, nil, artifactName, assetID, start, end)
}

// project-level aggregation via project_risk_history has been removed.
// Previously this method aggregated per-project risk history from asset histories.
// That behavior was intentionally removed to focus statistics on artifact histories only.
// If project-level aggregation is required in future, reintroduce with a new storage model.

func (s *statisticsService) RecalculateRiskHistory(ctx context.Context, tx shared.DB, assetID uuid.UUID) error {
	return s.artifactRiskHistoryRepository.RecalculateForAsset(ctx, tx, assetID)
}

func (s *statisticsService) GetLabelStatistics(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, labels []string, start, end time.Time) (dtos.LabelStatistics, error) {
	artifactIDs, err := s.artifactRepository.GetArtifactIDsByLabels(ctx, nil, orgID, projectID, labels)
	if err != nil {
		return dtos.LabelStatistics{}, fmt.Errorf("could not get artifacts by labels: %w", err)
	}

	stats := dtos.LabelStatistics{
		Artifacts:           []dtos.ArtifactStatistics{},
		KnownExploitedVulns: []dtos.KnownExploitedVuln{},
		MaliciousPackages:   []dtos.MaliciousPackageInOrg{},
		RiskHistory:         []dtos.OrgRiskHistory{},
		Ecosystems:          []dtos.EcosystemUsage{},
	}
	if len(artifactIDs) == 0 {
		return stats, nil
	}

	var averages dtos.DependencyAverages
	previousStart, previousEnd := previousRange(start, end)
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() (err error) {
		stats.Artifacts, err = s.statisticsRepository.GetArtifactStatistics(ctx, nil, artifactIDs)
		return err
	})
	group.Go(func() (err error) {
		stats.KnownExploitedVulns, err = s.statisticsRepository.GetKnownExploitedVulnsForArtifacts(ctx, nil, artifactIDs)
		return err
	})
	group.Go(func() (err error) {
		stats.OpenedVulns, stats.ClosedVulns, stats.AverageRemediationTimes, err = s.artifactRiskHistoryRepository.GetVulnFlowForArtifacts(ctx, nil, artifactIDs, start, end)
		return err
	})
	group.Go(func() (err error) {
		stats.PreviousOpenedVulns, stats.PreviousClosedVulns, stats.PreviousAverageRemediationTimes, err = s.artifactRiskHistoryRepository.GetVulnFlowForArtifacts(ctx, nil, artifactIDs, previousStart, previousEnd)
		return err
	})
	group.Go(func() (err error) {
		stats.RiskHistory, err = s.artifactRiskHistoryRepository.GetRiskHistoryForArtifacts(ctx, nil, artifactIDs, start, end)
		return err
	})
	group.Go(func() (err error) {
		averages, stats.Ecosystems, stats.MaliciousPackages, err = s.statisticsRepository.GetDependencyInsightsForArtifacts(ctx, nil, artifactIDs)
		return err
	})
	if err := group.Wait(); err != nil {
		return dtos.LabelStatistics{}, fmt.Errorf("could not get label statistics: %w", err)
	}

	stats.Structure = countArtifactStructure(stats.Artifacts)
	stats.AverageAgeOfDependencies = averages.AverageAgeSeconds
	stats.AverageScorecardScore = averages.AverageScorecardScore
	stats.AmountOfDependencies = averages.AmountOfDependencies
	stats.AmountOfDependenciesWithAge = averages.AmountOfDependenciesWithAge
	stats.AmountOfDependenciesWithScorecard = averages.AmountOfDependenciesWithScorecard
	return stats, nil
}

func previousRange(start, end time.Time) (time.Time, time.Time) {
	previousEnd := start.AddDate(0, 0, -1)
	return previousEnd.Add(-end.Sub(start)), previousEnd
}

func countArtifactStructure(artifacts []dtos.ArtifactStatistics) dtos.ArtifactStructureDistribution {
	projects := map[uuid.UUID]struct{}{}
	assets := map[uuid.UUID]struct{}{}
	assetVersions := map[uuid.UUID]struct{}{}
	for _, artifact := range artifacts {
		projects[artifact.ProjectID] = struct{}{}
		assets[artifact.AssetID] = struct{}{}
		assetVersions[artifact.AssetVersionID] = struct{}{}
	}
	return dtos.ArtifactStructureDistribution{
		AmountOfProjects:      len(projects),
		AmountOfAssets:        len(assets),
		AmountOfAssetVersions: len(assetVersions),
		AmountOfArtifacts:     len(artifacts),
	}
}
