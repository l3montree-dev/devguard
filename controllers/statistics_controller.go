package controllers

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
	"github.com/pkg/errors"
)

type StatisticsController struct {
	statisticsService             shared.StatisticsService
	statisticsRepository          shared.StatisticsRepository
	assetVersionRepository        shared.AssetVersionRepository
	artifactRiskHistoryRepository shared.ArtifactRiskHistoryRepository
	artifactRepository            shared.ArtifactRepository
}

func NewStatisticsController(statisticsService shared.StatisticsService, statisticsRepository shared.StatisticsRepository, assetVersionRepository shared.AssetVersionRepository, artifactRiskHistoryRepository shared.ArtifactRiskHistoryRepository, artifactRepository shared.ArtifactRepository) *StatisticsController {
	return &StatisticsController{
		statisticsService:             statisticsService,
		statisticsRepository:          statisticsRepository,
		assetVersionRepository:        assetVersionRepository,
		artifactRiskHistoryRepository: artifactRiskHistoryRepository,
		artifactRepository:            artifactRepository,
	}
}

// @Summary Get average fixing times for an asset version
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param artifactName query string false "Restrict results to a specific artifact"
// @Success 200 {object} dtos.RemediationTimeAverages
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/stats/average-fixing-time/ [get]
func (c *StatisticsController) GetAverageFixingTimes(ctx shared.Context) error {
	assetVersion := shared.GetAssetVersion(ctx)

	averages, err := c.statisticsRepository.AverageFixingTimes(ctx.Request().Context(), nil, maybeArtifactID(ctx), assetVersion.ID)
	if err != nil {
		return echo.NewHTTPError(500, "could not get average fixing time").WithInternal(err)
	}
	return ctx.JSON(200, averages)
}

// @Summary Get risk history for an asset version
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param artifactName query string false "Restrict results to a specific artifact"
// @Param start query string true "Start date (YYYY-MM-DD)"
// @Param end query string true "End date (YYYY-MM-DD)"
// @Success 200 {array} dtos.RiskHistory
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/stats/risk-history/ [get]
func (c *StatisticsController) GetArtifactRiskHistory(ctx shared.Context) error {
	// get the start and end query params
	start := ctx.QueryParam("start")
	end := ctx.QueryParam("end")

	assetVersion := shared.GetAssetVersion(ctx)

	results, err := c.getArtifactRiskHistory(ctx.Request().Context(), maybeArtifactID(ctx), assetVersion.ID, start, end)
	if err != nil {
		slog.Error("Error getting assetversion risk history", "error", err)
		return ctx.JSON(500, nil)
	}

	// convert to dto
	dtoResults := make([]dtos.RiskHistory, 0, len(results))
	for _, r := range results {
		dtoResults = append(dtoResults, transformer.ArtifactRiskHistoryToDTO(r))
	}

	return ctx.JSON(200, dtoResults)
}

func (c *StatisticsController) getArtifactRiskHistory(ctx context.Context, artifactID *uuid.UUID, assetVersionID uuid.UUID, start, end string) ([]models.ArtifactRiskHistory, error) {
	beginTime, endTime, err := parseDateRange(start, end)
	if err != nil {
		return nil, err
	}

	return c.statisticsService.GetArtifactRiskHistory(ctx, artifactID, assetVersionID, beginTime, endTime)
}

func parseDateRange(start, end string) (time.Time, time.Time, error) {
	if start == "" || end == "" {
		return time.Time{}, time.Time{}, fmt.Errorf("start and end query parameters are required")
	}

	beginTime, err := time.Parse(time.DateOnly, start)
	if err != nil {
		return time.Time{}, time.Time{}, errors.Wrap(err, "error parsing begin date")
	}

	endTime, err := time.Parse(time.DateOnly, end)
	if err != nil {
		return time.Time{}, time.Time{}, errors.Wrap(err, "error parsing end date")
	}

	return beginTime, endTime, nil
}

// @Summary Get statistics of all artifacts with the given labels in an organization
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param start query string true "Start date (YYYY-MM-DD)"
// @Param end query string true "End date (YYYY-MM-DD)"
// @Success 200 {object} dtos.LabelStatistics
// @Router /organizations/{organization}/stats/label-statistics/ [get]
func (c *StatisticsController) GetOrgLabelStatistics(ctx shared.Context) error {
	return c.getLabelStatistics(ctx, nil)
}

// @Summary Get statistics of all artifacts with the given labels in a project
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param start query string true "Start date (YYYY-MM-DD)"
// @Param end query string true "End date (YYYY-MM-DD)"
// @Success 200 {object} dtos.LabelStatistics
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/ [get]
func (c *StatisticsController) GetProjectLabelStatistics(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return c.getLabelStatistics(ctx, &project.ID)
}

func (c *StatisticsController) getLabelStatistics(ctx shared.Context, projectID *uuid.UUID) error {
	org := shared.GetOrg(ctx)
	labels := shared.GetLabelsQuery(ctx)
	if len(labels) == 0 {
		return echo.NewHTTPError(400, "at least one label is required")
	}

	start, end, err := parseDateRange(ctx.QueryParam("start"), ctx.QueryParam("end"))
	if err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("invalid time range: %s", err.Error())).WithInternal(err)
	}

	statistics, err := c.statisticsService.GetLabelStatistics(ctx.Request().Context(), org.ID, projectID, labels, start, end)
	if err != nil {
		return echo.NewHTTPError(500, "could not calculate label statistics").WithInternal(err)
	}

	return ctx.JSON(200, statistics)
}

// @Summary List the artifacts with the given labels in an organization and their open vulnerabilities
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.ArtifactStatistics]
// @Router /organizations/{organization}/stats/label-statistics/artifacts/ [get]
func (c *StatisticsController) GetOrgLabelArtifacts(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, c.statisticsRepository.GetArtifactStatistics)
}

// @Summary List the artifacts with the given labels in a project and their open vulnerabilities
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.ArtifactStatistics]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/artifacts/ [get]
func (c *StatisticsController) GetProjectLabelArtifacts(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, c.statisticsRepository.GetArtifactStatistics)
}

// @Summary List the packages with open known exploited vulnerabilities in the artifacts with the given labels in an organization
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id, package or artifact name"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/stats/label-statistics/known-exploited-vulns/packages/ [get]
func (c *StatisticsController) GetOrgLabelKnownExploitedPackages(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, c.statisticsRepository.GetKnownExploitedPackagesForArtifacts)
}

// @Summary List the packages with open known exploited vulnerabilities in the artifacts with the given labels in a project
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id, package or artifact name"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/known-exploited-vulns/packages/ [get]
func (c *StatisticsController) GetProjectLabelKnownExploitedPackages(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, c.statisticsRepository.GetKnownExploitedPackagesForArtifacts)
}

// @Summary List the open known exploited vulnerabilities of a package in the artifacts with the given labels in an organization, grouped by CVE
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param package query string true "Package purl without version"
// @Param page query int false "Page number of the CVEs"
// @Param pageSize query int false "CVEs per page"
// @Param search query string false "CVE id, package or artifact name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.KnownExploitedVuln]]
// @Router /organizations/{organization}/stats/label-statistics/known-exploited-vulns/packages/vulns/ [get]
func (c *StatisticsController) GetOrgLabelKnownExploitedPackageVulns(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, c.knownExploitedVulnsForPackage(ctx))
}

// @Summary List the open known exploited vulnerabilities of a package in the artifacts with the given labels in a project, grouped by CVE
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param package query string true "Package purl without version"
// @Param page query int false "Page number of the CVEs"
// @Param pageSize query int false "CVEs per page"
// @Param search query string false "CVE id, package or artifact name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.KnownExploitedVuln]]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/known-exploited-vulns/packages/vulns/ [get]
func (c *StatisticsController) GetProjectLabelKnownExploitedPackageVulns(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, c.knownExploitedVulnsForPackage(ctx))
}

func (c *StatisticsController) knownExploitedVulnsForPackage(ctx shared.Context) func(context.Context, shared.DB, []uuid.UUID, shared.PageInfo, string) (shared.Paged[dtos.GroupWithItems[dtos.KnownExploitedVuln]], error) {
	packageName := ctx.QueryParam("package")
	return func(reqCtx context.Context, tx shared.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.GroupWithItems[dtos.KnownExploitedVuln]], error) {
		return c.statisticsRepository.GetKnownExploitedVulnsForPackage(reqCtx, tx, artifactIDs, packageName, pageInfo, search)
	}
}

// @Summary List the malicious packages in the dependencies of the artifacts with the given labels in an organization
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Package, malicious package id or repository name"
// @Success 200 {object} shared.Paged[dtos.MaliciousPackageInOrg]
// @Router /organizations/{organization}/stats/label-statistics/malicious-packages/ [get]
func (c *StatisticsController) GetOrgLabelMaliciousPackages(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, c.statisticsRepository.GetMaliciousPackagesForArtifacts)
}

// @Summary List the malicious packages in the dependencies of the artifacts with the given labels in a project
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Package, malicious package id or repository name"
// @Success 200 {object} shared.Paged[dtos.MaliciousPackageInOrg]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/malicious-packages/ [get]
func (c *StatisticsController) GetProjectLabelMaliciousPackages(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, c.statisticsRepository.GetMaliciousPackagesForArtifacts)
}

// @Summary List the artifacts with the given labels in an organization without an SBOM in the last 30 days
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.OutdatedArtifact]
// @Router /organizations/{organization}/stats/label-statistics/outdated-artifacts/ [get]
func (c *StatisticsController) GetOrgLabelOutdatedArtifacts(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, c.statisticsRepository.GetOutdatedArtifacts)
}

// @Summary List the artifacts with the given labels in a project without an SBOM in the last 30 days
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.OutdatedArtifact]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/outdated-artifacts/ [get]
func (c *StatisticsController) GetProjectLabelOutdatedArtifacts(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, c.statisticsRepository.GetOutdatedArtifacts)
}

func listForLabels[T any](c *StatisticsController, ctx shared.Context, projectID *uuid.UUID, list func(context.Context, shared.DB, []uuid.UUID, shared.PageInfo, string) (shared.Paged[T], error)) error {
	labels := shared.GetLabelsQuery(ctx)
	if len(labels) == 0 {
		return echo.NewHTTPError(400, "at least one label is required")
	}

	pageInfo := shared.GetPageInfo(ctx)
	artifactIDs, err := c.artifactRepository.GetArtifactIDsByLabels(ctx.Request().Context(), nil, shared.GetOrg(ctx).ID, projectID, labels)
	if err != nil {
		return echo.NewHTTPError(500, "could not get artifacts by labels").WithInternal(err)
	}
	if len(artifactIDs) == 0 {
		return ctx.JSON(200, shared.NewPaged(pageInfo, 0, []T{}))
	}

	paged, err := list(ctx.Request().Context(), nil, artifactIDs, pageInfo, strings.TrimSpace(ctx.QueryParam("search")))
	if err != nil {
		return echo.NewHTTPError(500, "could not list label statistics").WithInternal(err)
	}
	return ctx.JSON(200, paged)
}

// @Summary Get risk history for an asset across all asset versions
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param artifactName query string false "Restrict results to a specific artifact"
// @Param start query string true "Start date (YYYY-MM-DD)"
// @Param end query string true "End date (YYYY-MM-DD)"
// @Success 200 {array} dtos.RiskHistoryWithVersion
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/stats/risk-history/ [get]
func (c *StatisticsController) GetAssetRiskHistory(ctx shared.Context) error {
	artifact := ctx.QueryParam("artifactName")
	asset := shared.GetAsset(ctx)

	beginTime, endTime, err := parseDateRange(ctx.QueryParam("start"), ctx.QueryParam("end"))
	if err != nil {
		return ctx.JSON(400, nil)
	}

	results, err := c.statisticsService.GetArtifactRiskHistoryWithVersion(ctx.Request().Context(), utils.EmptyThenNil(artifact), asset.ID, beginTime, endTime)
	if err != nil {
		slog.Error("Error getting asset risk history", "error", err)
		return ctx.JSON(500, nil)
	}

	dtoResults := make([]dtos.RiskHistoryWithVersion, 0, len(results))
	for _, r := range results {
		dtoResults = append(dtoResults, transformer.ArtifactRiskHistoryWithVersionToDTO(r))
	}

	return ctx.JSON(200, dtoResults)
}

// @Summary Get CVEs with known exploits for an asset
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200 {array} models.CVE
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/number-of-exploits/ [get]
func (c *StatisticsController) GetCVESWithKnownExploits(ctx shared.Context) error {
	var cves []models.CVE
	asset := shared.GetAsset(ctx)
	assetVersion, err := shared.MaybeGetAssetVersion(ctx)

	if err != nil {
		// we need to get the default asset version
		assetVersion, err = c.assetVersionRepository.GetDefaultAssetVersion(ctx.Request().Context(), nil, asset.ID)
		if err != nil {
			slog.Error("Error getting default asset version", "error", err)
			return ctx.JSON(404, nil)
		}
	}

	cves, err = c.statisticsRepository.CVESWithKnownExploitsInAssetVersion(ctx.Request().Context(), nil, assetVersion)
	if err != nil {
		return ctx.NoContent(500)
	}

	return ctx.JSON(200, cves)
}

// @Summary Get component risk distribution for an asset version
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param artifactName query string false "Restrict results to a specific artifact"
// @Success 200 {object} object
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/stats/component-risk/ [get]
func (c *StatisticsController) GetComponentRisk(ctx shared.Context) error {
	assetVersion := shared.GetAssetVersion(ctx)
	results, err := c.statisticsService.GetComponentRisk(ctx.Request().Context(), maybeArtifactID(ctx), assetVersion.ID)

	if err != nil {
		return err
	}

	return ctx.JSON(200, results)
}
