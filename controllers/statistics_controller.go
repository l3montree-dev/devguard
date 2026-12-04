package controllers

import (
	"context"
	"fmt"
	"log/slog"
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
}

func NewStatisticsController(statisticsService shared.StatisticsService, statisticsRepository shared.StatisticsRepository, assetVersionRepository shared.AssetVersionRepository, artifactRiskHistoryRepository shared.ArtifactRiskHistoryRepository) *StatisticsController {
	return &StatisticsController{
		statisticsService:             statisticsService,
		statisticsRepository:          statisticsRepository,
		assetVersionRepository:        assetVersionRepository,
		artifactRiskHistoryRepository: artifactRiskHistoryRepository,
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

	labels := []string{}
	for _, label := range ctx.QueryParams()["labels"] {
		if label != "" {
			labels = append(labels, label)
		}
	}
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
	start := ctx.QueryParam("start")
	end := ctx.QueryParam("end")

	asset := shared.GetAsset(ctx)

	if start == "" || end == "" {
		return ctx.JSON(400, nil)
	}

	beginTime, err := time.Parse(time.DateOnly, start)
	if err != nil {
		return ctx.JSON(400, nil)
	}

	endTime, err := time.Parse(time.DateOnly, end)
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
