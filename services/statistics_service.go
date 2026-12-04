package services

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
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

	if len(artifactIDs) == 0 {
		return dtos.LabelStatistics{
			Artifacts:           []dtos.ArtifactStatistics{},
			KnownExploitedVulns: []dtos.KnownExploitedVuln{},
			MaliciousPackages:   []dtos.MaliciousPackageInOrg{},
			RiskHistory:         []dtos.OrgRiskHistory{},
			Ecosystems:          []dtos.EcosystemUsage{},
		}, nil
	}

	return s.computeArtifactStatistics(ctx, artifactIDs, start, end)
}

func (s *statisticsService) computeArtifactStatistics(ctx context.Context, artifactIDs []uuid.UUID, start, end time.Time) (dtos.LabelStatistics, error) {
	res := utils.Concurrently(
		func() (any, error) { // 0: artifacts
			results, err := s.statisticsRepository.GetArtifactStatistics(ctx, nil, artifactIDs)
			if err != nil {
				return results, fmt.Errorf("could not get artifact statistics: %w", err)
			}
			return results, nil
		},
		func() (any, error) { // 1: knownExploitedVulns
			results, err := s.statisticsRepository.GetKnownExploitedVulnsForArtifacts(ctx, nil, artifactIDs)
			if err != nil {
				return results, fmt.Errorf("could not get known exploited vulns: %w", err)
			}
			return results, nil
		},
		func() (any, error) { // 2: vulnFlow
			opened, closed, averages, err := s.artifactRiskHistoryRepository.GetVulnFlowForArtifacts(ctx, nil, artifactIDs, start, end)
			if err != nil {
				return nil, fmt.Errorf("could not get opened and closed vulns: %w", err)
			}
			return vulnFlow{opened: opened, closed: closed, averageRemediationTimes: averages}, nil
		},
		func() (any, error) { // 3: riskHistory
			results, err := s.artifactRiskHistoryRepository.GetRiskHistoryForArtifacts(ctx, nil, artifactIDs, start, end)
			if err != nil {
				return results, fmt.Errorf("could not get risk history: %w", err)
			}
			return results, nil
		},
		func() (any, error) { // 4: dependencyInsights
			averages, ecosystems, maliciousPackages, err := s.statisticsRepository.GetDependencyInsightsForArtifacts(ctx, nil, artifactIDs)
			if err != nil {
				return nil, fmt.Errorf("could not get dependency insights: %w", err)
			}
			return dependencyInsights{averages: averages, ecosystems: ecosystems, maliciousPackages: maliciousPackages}, nil
		},
	)

	if res.HasErrors() {
		slog.Error("could not get label statistics", "errors", res.Errors())
		return dtos.LabelStatistics{}, fmt.Errorf("could not get label statistics")
	}

	artifacts := res.GetValue(0).([]dtos.ArtifactStatistics)
	flow := res.GetValue(2).(vulnFlow)
	dependencies := res.GetValue(4).(dependencyInsights)

	return dtos.LabelStatistics{
		Structure:                         countArtifactStructure(artifacts),
		Artifacts:                         artifacts,
		KnownExploitedVulns:               res.GetValue(1).([]dtos.KnownExploitedVuln),
		MaliciousPackages:                 dependencies.maliciousPackages,
		OpenedVulns:                       flow.opened,
		ClosedVulns:                       flow.closed,
		AverageRemediationTimes:           flow.averageRemediationTimes,
		RiskHistory:                       res.GetValue(3).([]dtos.OrgRiskHistory),
		AverageAgeOfDependencies:          dependencies.averages.AverageAgeSeconds,
		AverageScorecardScore:             dependencies.averages.AverageScorecardScore,
		AmountOfDependencies:              dependencies.averages.AmountOfDependencies,
		AmountOfDependenciesWithAge:       dependencies.averages.AmountOfDependenciesWithAge,
		AmountOfDependenciesWithScorecard: dependencies.averages.AmountOfDependenciesWithScorecard,
		Ecosystems:                        dependencies.ecosystems,
	}, nil
}

type vulnFlow struct {
	opened, closed          dtos.VulnSeverityDistribution
	averageRemediationTimes dtos.RemediationTimeAverages
}

type dependencyInsights struct {
	averages          dtos.DependencyAverages
	ecosystems        []dtos.EcosystemUsage
	maliciousPackages []dtos.MaliciousPackageInOrg
}

// counts the distinct projects, assets and asset versions the artifacts belong to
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
