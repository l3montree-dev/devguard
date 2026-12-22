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
	return c.getLabelStatistics(ctx, nil, nil)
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
	return c.getLabelStatistics(ctx, &project.ID, nil)
}

// @Summary Get statistics of all artifacts with the given labels in an asset
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param start query string true "Start date (YYYY-MM-DD)"
// @Param end query string true "End date (YYYY-MM-DD)"
// @Success 200 {object} dtos.LabelStatistics
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/stats/label-statistics/ [get]
func (c *StatisticsController) GetAssetLabelStatistics(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return c.getLabelStatistics(ctx, &project.ID, &asset.ID)
}

func (c *StatisticsController) getLabelStatistics(ctx shared.Context, projectID, assetID *uuid.UUID) error {
	org := shared.GetOrg(ctx)
	labels := shared.GetLabelsQuery(ctx)
	if len(labels) == 0 {
		return echo.NewHTTPError(400, "at least one label is required")
	}

	start, end, err := parseDateRange(ctx.QueryParam("start"), ctx.QueryParam("end"))
	if err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("invalid time range: %s", err.Error())).WithInternal(err)
	}

	statistics, err := c.statisticsService.GetLabelStatistics(ctx.Request().Context(), org.ID, projectID, assetID, labels, start, end)
	if err != nil {
		return echo.NewHTTPError(500, "could not calculate label statistics").WithInternal(err)
	}

	return ctx.JSON(200, statistics)
}

// @Summary List the assets of the artifacts with the given labels in an organization
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Artifact, asset version or repository name"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/stats/label-statistics/artifacts/ [get]
func (c *StatisticsController) GetOrgLabelArtifacts(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, nil, c.statisticsRepository.GetArtifactStatistics)
}

// @Summary List the assets of the artifacts with the given labels in a project
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Artifact, asset version or repository name"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/artifacts/ [get]
func (c *StatisticsController) GetProjectLabelArtifacts(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, nil, c.statisticsRepository.GetArtifactStatistics)
}

// @Summary List the assets of the artifacts with the given labels in an asset
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Artifact, asset version or repository name"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/stats/label-statistics/artifacts/ [get]
func (c *StatisticsController) GetAssetLabelArtifacts(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return listForLabels(c, ctx, &project.ID, &asset.ID, c.statisticsRepository.GetArtifactStatistics)
}

// @Summary List the artifacts with the given labels of an asset in an organization and their open vulnerabilities, grouped by asset version
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param asset query string true "Asset path, projectSlug/assetSlug"
// @Param page query int false "Page number of the asset versions"
// @Param pageSize query int false "Asset versions per page"
// @Param search query string false "Artifact, asset version or repository name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.ArtifactStatistics]]
// @Router /organizations/{organization}/stats/label-statistics/artifacts/asset-versions/ [get]
func (c *StatisticsController) GetOrgLabelAssetVersions(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, nil, c.assetVersionsForAsset(ctx))
}

// @Summary List the artifacts with the given labels of an asset in a project and their open vulnerabilities, grouped by asset version
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param asset query string true "Asset path, projectSlug/assetSlug"
// @Param page query int false "Page number of the asset versions"
// @Param pageSize query int false "Asset versions per page"
// @Param search query string false "Artifact, asset version or repository name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.ArtifactStatistics]]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/artifacts/asset-versions/ [get]
func (c *StatisticsController) GetProjectLabelAssetVersions(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, nil, c.assetVersionsForAsset(ctx))
}

// @Summary List the artifacts with the given labels of an asset and their open vulnerabilities, grouped by asset version
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param asset query string true "Asset path, projectSlug/assetSlug"
// @Param page query int false "Page number of the asset versions"
// @Param pageSize query int false "Asset versions per page"
// @Param search query string false "Artifact, asset version or repository name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.ArtifactStatistics]]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/stats/label-statistics/artifacts/asset-versions/ [get]
func (c *StatisticsController) GetAssetLabelAssetVersions(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return listForLabels(c, ctx, &project.ID, &asset.ID, c.assetVersionsForAsset(ctx))
}

func (c *StatisticsController) assetVersionsForAsset(ctx shared.Context) labelList[dtos.GroupWithItems[dtos.ArtifactStatistics]] {
	assetPath := ctx.QueryParam("asset")
	return func(reqCtx context.Context, tx shared.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.GroupWithItems[dtos.ArtifactStatistics]], error) {
		return c.statisticsRepository.GetAssetVersionsForAsset(reqCtx, tx, artifactIDs, assetPath, pageInfo, search)
	}
}

// @Summary List the CVEs which are known to be exploited and open in the artifacts with the given labels in an organization
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id, package or artifact name"
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: maxRisk, maxCvss"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/stats/label-statistics/known-exploited-vulns/cves/ [get]
func (c *StatisticsController) GetOrgLabelKnownExploitedCVEs(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, nil, c.knownExploitedCVEs(ctx))
}

// @Summary List the CVEs which are known to be exploited and open in the artifacts with the given labels in a project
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
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: maxRisk, maxCvss"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/known-exploited-vulns/cves/ [get]
func (c *StatisticsController) GetProjectLabelKnownExploitedCVEs(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, nil, c.knownExploitedCVEs(ctx))
}

// @Summary List the CVEs which are known to be exploited and open in the artifacts with the given labels in an asset
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id, package or artifact name"
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: maxRisk, maxCvss"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/stats/label-statistics/known-exploited-vulns/cves/ [get]
func (c *StatisticsController) GetAssetLabelKnownExploitedCVEs(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return listForLabels(c, ctx, &project.ID, &asset.ID, c.knownExploitedCVEs(ctx))
}

func (c *StatisticsController) knownExploitedCVEs(ctx shared.Context) labelList[dtos.Group] {
	sort := shared.GetSortQuery(ctx)
	return func(reqCtx context.Context, tx shared.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.Group], error) {
		return c.statisticsRepository.GetKnownExploitedCVEsForArtifacts(reqCtx, tx, artifactIDs, pageInfo, search, sort)
	}
}

// @Summary List the open vulnerabilities of a known exploited CVE in the artifacts with the given labels in an organization, grouped by artifact
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param cve query string true "CVE id"
// @Param page query int false "Page number of the artifacts"
// @Param pageSize query int false "Artifacts per page"
// @Param search query string false "CVE id, package or artifact name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.KnownExploitedVuln]]
// @Router /organizations/{organization}/stats/label-statistics/known-exploited-vulns/cves/artifacts/ [get]
func (c *StatisticsController) GetOrgLabelKnownExploitedCVEArtifacts(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, nil, c.artifactsForKnownExploitedCVE(ctx))
}

// @Summary List the open vulnerabilities of a known exploited CVE in the artifacts with the given labels in a project, grouped by artifact
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param cve query string true "CVE id"
// @Param page query int false "Page number of the artifacts"
// @Param pageSize query int false "Artifacts per page"
// @Param search query string false "CVE id, package or artifact name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.KnownExploitedVuln]]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/known-exploited-vulns/cves/artifacts/ [get]
func (c *StatisticsController) GetProjectLabelKnownExploitedCVEArtifacts(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, nil, c.artifactsForKnownExploitedCVE(ctx))
}

// @Summary List the open vulnerabilities of a known exploited CVE in the artifacts with the given labels in an asset, grouped by artifact
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param cve query string true "CVE id"
// @Param page query int false "Page number of the artifacts"
// @Param pageSize query int false "Artifacts per page"
// @Param search query string false "CVE id, package or artifact name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.KnownExploitedVuln]]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/stats/label-statistics/known-exploited-vulns/cves/artifacts/ [get]
func (c *StatisticsController) GetAssetLabelKnownExploitedCVEArtifacts(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return listForLabels(c, ctx, &project.ID, &asset.ID, c.artifactsForKnownExploitedCVE(ctx))
}

func (c *StatisticsController) artifactsForKnownExploitedCVE(ctx shared.Context) labelList[dtos.GroupWithItems[dtos.KnownExploitedVuln]] {
	cveID := ctx.QueryParam("cve")
	return func(reqCtx context.Context, tx shared.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.GroupWithItems[dtos.KnownExploitedVuln]], error) {
		return c.statisticsRepository.GetArtifactsForKnownExploitedCVE(reqCtx, tx, artifactIDs, cveID, pageInfo, search)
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
// @Param search query string false "Package, malicious package id, artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/stats/label-statistics/malicious-packages/ [get]
func (c *StatisticsController) GetOrgLabelMaliciousPackages(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, nil, c.statisticsRepository.GetMaliciousPackagesForArtifacts)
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
// @Param search query string false "Package, malicious package id, artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/malicious-packages/ [get]
func (c *StatisticsController) GetProjectLabelMaliciousPackages(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, nil, c.statisticsRepository.GetMaliciousPackagesForArtifacts)
}

// @Summary List the malicious packages in the dependencies of the artifacts with the given labels in an asset
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Package, malicious package id, artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/stats/label-statistics/malicious-packages/ [get]
func (c *StatisticsController) GetAssetLabelMaliciousPackages(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return listForLabels(c, ctx, &project.ID, &asset.ID, c.statisticsRepository.GetMaliciousPackagesForArtifacts)
}

// @Summary List the components matching a malicious package in the artifacts with the given labels in an organization, grouped by artifact
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param maliciousPackage query string true "Malicious package id"
// @Param page query int false "Page number of the artifacts"
// @Param pageSize query int false "Artifacts per page"
// @Param search query string false "Package, malicious package id, artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.MaliciousComponent]]
// @Router /organizations/{organization}/stats/label-statistics/malicious-packages/artifacts/ [get]
func (c *StatisticsController) GetOrgLabelMaliciousPackageArtifacts(ctx shared.Context) error {
	return listForLabels(c, ctx, nil, nil, c.artifactsForMaliciousPackage(ctx))
}

// @Summary List the components matching a malicious package in the artifacts with the given labels in a project, grouped by artifact
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param maliciousPackage query string true "Malicious package id"
// @Param page query int false "Page number of the artifacts"
// @Param pageSize query int false "Artifacts per page"
// @Param search query string false "Package, malicious package id, artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.MaliciousComponent]]
// @Router /organizations/{organization}/projects/{projectSlug}/stats/label-statistics/malicious-packages/artifacts/ [get]
func (c *StatisticsController) GetProjectLabelMaliciousPackageArtifacts(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return listForLabels(c, ctx, &project.ID, nil, c.artifactsForMaliciousPackage(ctx))
}

// @Summary List the components matching a malicious package in the artifacts with the given labels in an asset, grouped by artifact
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param maliciousPackage query string true "Malicious package id"
// @Param page query int false "Page number of the artifacts"
// @Param pageSize query int false "Artifacts per page"
// @Param search query string false "Package, malicious package id, artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.MaliciousComponent]]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/stats/label-statistics/malicious-packages/artifacts/ [get]
func (c *StatisticsController) GetAssetLabelMaliciousPackageArtifacts(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return listForLabels(c, ctx, &project.ID, &asset.ID, c.artifactsForMaliciousPackage(ctx))
}

func (c *StatisticsController) artifactsForMaliciousPackage(ctx shared.Context) labelList[dtos.GroupWithItems[dtos.MaliciousComponent]] {
	maliciousPackageID := ctx.QueryParam("maliciousPackage")
	return func(reqCtx context.Context, tx shared.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.GroupWithItems[dtos.MaliciousComponent]], error) {
		return c.statisticsRepository.GetArtifactsForMaliciousPackage(reqCtx, tx, artifactIDs, maliciousPackageID, pageInfo, search)
	}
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
	return listForLabels(c, ctx, nil, nil, c.statisticsRepository.GetOutdatedArtifacts)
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
	return listForLabels(c, ctx, &project.ID, nil, c.statisticsRepository.GetOutdatedArtifacts)
}

// @Summary List the artifacts with the given labels in an asset without an SBOM in the last 30 days
// @Tags Statistics
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param labels query []string true "Label texts, an artifact has to have all of them" collectionFormat(multi)
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Artifact or repository name"
// @Success 200 {object} shared.Paged[dtos.OutdatedArtifact]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/stats/label-statistics/outdated-artifacts/ [get]
func (c *StatisticsController) GetAssetLabelOutdatedArtifacts(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return listForLabels(c, ctx, &project.ID, &asset.ID, c.statisticsRepository.GetOutdatedArtifacts)
}

// Lists for the artifacts with the labels of the request, extra parameters are read by the controller.
type labelList[T any] func(ctx context.Context, tx shared.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string) (shared.Paged[T], error)

func listForLabels[T any](c *StatisticsController, ctx shared.Context, projectID, assetID *uuid.UUID, list labelList[T]) error {
	labels := shared.GetLabelsQuery(ctx)
	if len(labels) == 0 {
		return echo.NewHTTPError(400, "at least one label is required")
	}

	pageInfo := shared.GetPageInfo(ctx)
	artifactIDs, err := c.artifactRepository.GetArtifactIDsByLabels(ctx.Request().Context(), nil, shared.GetOrg(ctx).ID, projectID, assetID, labels)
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
