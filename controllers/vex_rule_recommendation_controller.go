package controllers

import (
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

type VexRuleRecommendationController struct {
	vexRuleRepository               shared.VEXRuleRepository
	vexRuleRecommendationRepository shared.VEXRuleRecommendationRepository
	assetRepository                 shared.AssetRepository
	dependencyVulnRepository        shared.DependencyVulnRepository
	broker                          events.Broker
}

func NewVexRuleRecommendationController(vexRuleRepository shared.VEXRuleRepository, vexRuleRecommendationRepository shared.VEXRuleRecommendationRepository, assetRepository shared.AssetRepository, dependencyVulnRepository shared.DependencyVulnRepository, broker events.Broker) *VexRuleRecommendationController {
	return &VexRuleRecommendationController{
		vexRuleRepository:               vexRuleRepository,
		vexRuleRecommendationRepository: vexRuleRecommendationRepository,
		assetRepository:                 assetRepository,
		dependencyVulnRepository:        dependencyVulnRepository,
		broker:                          broker,
	}
}

// @Summary Get a crowdsourced VEX recommendation for a dependency vuln
// @Tags CrowdsourcedVexing
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param dependencyVulnID path string true "Dependency vuln ID"
// @Success 200 {object} dtos.VexRuleRecommendation
// @Success 204 "No recommendation available"
// @Success 404 "Dependency vulnerability not found"
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/recommendations/{dependencyVulnID} [get]
func (c *VexRuleRecommendationController) Recommend(ctx shared.Context) error {
	reqCtx, span := controllersTracer.Start(ctx.Request().Context(), "CrowdsourcedVexingController.Recommend")
	defer span.End()
	ctx.SetRequest(ctx.Request().WithContext(reqCtx))

	dependencyVulnID := ctx.Param("dependencyVulnID")
	if dependencyVulnID == "" {
		return echo.NewHTTPError(400, "dependencyVulnId query parameter is required")
	}
	span.SetAttributes(attribute.String("dependencyVuln.id", dependencyVulnID))

	dependencyVulnIDParsed, err := uuid.Parse(dependencyVulnID)
	if err != nil {
		return traceErr(span, 400, "could not parse vuln ID to uuid", err)
	}

	vuln, err := c.dependencyVulnRepository.Read(reqCtx, nil, dependencyVulnIDParsed)
	if err != nil {
		if shared.IsNotFound(err) {
			return ctx.NoContent(404)
		}
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}

	sessionAssetIDs, err := sessionAssetIDsExcluding(ctx, vuln.AssetID)
	if err != nil {
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}

	vexRules, err := c.vexRuleRepository.FindOpenVexRulesByAssetIDs(reqCtx, nil, sessionAssetIDs)
	if err != nil {
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}

	matchingSessionRules, err := services.MatchVEXRules(reqCtx, []models.DependencyVuln{vuln}, vexRules, services.ArtifactLoaderOf(c.dependencyVulnRepository, nil))
	if err != nil {
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}

	if rules := matchingSessionRules[vuln.ID]; len(rules) > 0 {
		rule := rules[0]

		// same as in RecommendForAsset: these assets are session assets, not the one in the URL, so they have to be read outside of the request scoped ownership scope
		asset, err := c.assetRepository.ReadWithProject(shared.WithoutOwnershipScope(reqCtx), nil, rule.AssetID)
		if err != nil {
			return traceErr(span, 500, "Could not calculate recommendation.", err)
		}
		return ctx.JSON(200, transformer.VEXRuleToOriginRecommendationDTO(rule, asset.Project.Slug, asset.Slug))
	}

	// no session rule was found - lets look for upstream or crowdsourced recommendations
	recommendation, err := c.vexRuleRecommendationRepository.FindByDependencyVulnID(reqCtx, nil, dependencyVulnIDParsed)
	if err != nil {
		if shared.IsNotFound(err) {
			return ctx.NoContent(204)
		}
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}

	return ctx.JSON(200, transformer.VEXRuleRecommendationToDTO(recommendation))
}

// @Summary Get crowdsourced VEX recommendations for all vulns of an asset
// @Tags CrowdsourcedVexing
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200 {object} map[string]dtos.VexRuleRecommendation
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/recommendations [get]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/vex-rules/recommendations [get]
func (c *VexRuleRecommendationController) RecommendForAsset(ctx shared.Context) error {
	reqCtx, span := controllersTracer.Start(ctx.Request().Context(), "CrowdsourcedVexingController.RecommendForAsset")
	defer span.End()
	ctx.SetRequest(ctx.Request().WithContext(reqCtx))

	unmatchedVulnIDs, matchingSessionRuleIDs, toDTO, err := c.recommendationsForAsset(ctx)
	if err != nil {
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}

	pagedRecommendations, err := c.vexRuleRecommendationRepository.FindByDependencyVulnIDsAndVexRuleIDsPaged(reqCtx, nil, unmatchedVulnIDs, matchingSessionRuleIDs, shared.GetPageInfo(ctx), ctx.QueryParam("search"), shared.GetFilterQuery(ctx), shared.GetSortQuery(ctx))
	if err != nil {
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}
	span.SetAttributes(attribute.Int("recommendations.page_size", len(pagedRecommendations.Data)))

	return ctx.JSON(200, pagedRecommendations.Map(func(recommendation models.VEXRuleRecommendation) any {
		return toDTO(recommendation)
	}))
}

// @Summary List the packages the VEX recommendations for the vulns of an asset state about
// @Tags CrowdsourcedVexing
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param page query int false "Page number of the packages (default: 1)"
// @Param pageSize query int false "Packages per page (default: 10, max: 100)"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/recommendations/packages [get]
func (c *VexRuleRecommendationController) RecommendationPackagesForAsset(ctx shared.Context) error {
	reqCtx, span := controllersTracer.Start(ctx.Request().Context(), "CrowdsourcedVexingController.RecommendationPackagesForAsset")
	defer span.End()
	ctx.SetRequest(ctx.Request().WithContext(reqCtx))

	unmatchedVulnIDs, matchingSessionRuleIDs, _, err := c.recommendationsForAsset(ctx)
	if err != nil {
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}

	packages, err := c.vexRuleRecommendationRepository.FindPackagesByDependencyVulnIDsAndVexRuleIDsPaged(reqCtx, nil, unmatchedVulnIDs, matchingSessionRuleIDs, shared.GetPageInfo(ctx), ctx.QueryParam("search"), shared.GetFilterQuery(ctx))
	if err != nil {
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}
	return ctx.JSON(200, packages)
}

// @Summary Get the VEX recommendations for the vulns of an asset about a package grouped by vulnerability
// @Tags CrowdsourcedVexing
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param package query string true "The package, empty for the recommendations without one"
// @Param page query int false "Page number of the vulnerabilities (default: 1)"
// @Param pageSize query int false "Vulnerabilities per page (default: 10, max: 100)"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.VexRuleRecommendation]]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/recommendations/packages/vulns [get]
func (c *VexRuleRecommendationController) RecommendForAssetByPackage(ctx shared.Context) error {
	reqCtx, span := controllersTracer.Start(ctx.Request().Context(), "CrowdsourcedVexingController.RecommendForAssetByPackage")
	defer span.End()
	ctx.SetRequest(ctx.Request().WithContext(reqCtx))

	unmatchedVulnIDs, matchingSessionRuleIDs, toDTO, err := c.recommendationsForAsset(ctx)
	if err != nil {
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}

	pagedRecommendations, err := c.vexRuleRecommendationRepository.FindByDependencyVulnIDsAndVexRuleIDsAndPackagePaged(reqCtx, nil, unmatchedVulnIDs, matchingSessionRuleIDs, ctx.QueryParam("package"), shared.GetPageInfo(ctx), ctx.QueryParam("search"), shared.GetFilterQuery(ctx))
	if err != nil {
		return traceErr(span, 500, "Could not calculate recommendation.", err)
	}
	return ctx.JSON(200, shared.NewPaged(pagedRecommendations.PageInfo, pagedRecommendations.Total, dtos.MapGroupItems(pagedRecommendations.Data, toDTO)))
}

func (c *VexRuleRecommendationController) recommendationsForAsset(ctx shared.Context) ([]uuid.UUID, []string, func(models.VEXRuleRecommendation) dtos.VexRuleRecommendation, error) {
	reqCtx := ctx.Request().Context()
	span := trace.SpanFromContext(reqCtx)

	asset := shared.GetAsset(ctx)
	span.SetAttributes(attribute.String("asset.id", asset.ID.String()))

	var assetVersionID *uuid.UUID = nil
	if assetVersion, err := shared.MaybeGetAssetVersion(ctx); err == nil {
		assetVersionID = &assetVersion.ID
	}

	sessionAssetIDs, err := sessionAssetIDsExcluding(ctx, asset.ID)
	if err != nil {
		return nil, nil, nil, err
	}

	vexRules, err := c.vexRuleRepository.FindOpenVexRulesByAssetIDs(reqCtx, nil, sessionAssetIDs)
	if err != nil {
		return nil, nil, nil, err
	}

	// split vexrules into open and closed
	reopenRules := make([]models.VEXRule, 0)
	closedRules := make([]models.VEXRule, 0)
	for _, rule := range vexRules {
		if rule.EventType == dtos.EventTypeReopened {
			reopenRules = append(reopenRules, rule)
		} else {
			closedRules = append(closedRules, rule)
		}
	}

	idFunc := func(rule models.VEXRule) string {
		return utils.SafeDereference(rule.CELExpression)
	}

	// dedup the session rules by cel expression
	reopenRules = utils.DeduplicateSlice(reopenRules, idFunc)
	closedRules = utils.DeduplicateSlice(closedRules, idFunc)

	// closed rules (accept/false-positive) only make sense against open vulns, and
	// reopen rules only make sense against already-accepted vulns - so match each
	// rule set against its own vuln set instead of running every rule against every vuln.
	openVulns, err := c.dependencyVulnRepository.GetVulnsDistinctBySignature(reqCtx, nil, asset.ID, assetVersionID, dtos.VulnStateOpen)
	if err != nil {
		return nil, nil, nil, err
	}
	acceptedVulns, err := c.dependencyVulnRepository.GetVulnsDistinctBySignature(reqCtx, nil, asset.ID, assetVersionID, dtos.VulnStateAccepted)
	if err != nil {
		return nil, nil, nil, err
	}
	vulns := append(openVulns, acceptedVulns...)
	span.SetAttributes(attribute.Int("dependencyVulns.total", len(vulns)))

	matchingClosedRules, err := services.MatchVEXRules(reqCtx, openVulns, closedRules, services.ArtifactLoaderOf(c.dependencyVulnRepository, nil))
	if err != nil {
		return nil, nil, nil, err
	}
	matchingReopenRules, err := services.MatchVEXRules(reqCtx, acceptedVulns, reopenRules, services.ArtifactLoaderOf(c.dependencyVulnRepository, nil))
	if err != nil {
		return nil, nil, nil, err
	}
	matchingSessionRules := matchingClosedRules
	for vulnID, rules := range matchingReopenRules {
		matchingSessionRules[vulnID] = append(matchingSessionRules[vulnID], rules...)
	}
	// fetch all assets for the matched rules in one query to avoid N+1 queries
	assetIDs := make([]uuid.UUID, 0, len(matchingSessionRules))
	for _, rules := range matchingSessionRules {
		for _, rule := range rules {
			assetIDs = append(assetIDs, rule.AssetID)
		}
	}

	// same as in Recommend: these assets are session assets, not the one in the URL, so they
	// have to be read outside of the request scoped ownership scope
	assets, err := c.assetRepository.ReadWithProjects(shared.WithoutOwnershipScope(reqCtx), nil, assetIDs)
	if err != nil {
		return nil, nil, nil, err
	}
	// create a map of assetID to asset for easy lookup

	assetsByID := make(map[uuid.UUID]models.Asset)
	for _, asset := range assets {
		assetsByID[asset.ID] = asset
	}

	// look for unmatched vulns that don't have any matching rules for the session
	unmatchedVulnIDs := make([]uuid.UUID, 0, len(vulns))
	for _, vuln := range vulns {
		if len(matchingSessionRules[vuln.ID]) == 0 {
			unmatchedVulnIDs = append(unmatchedVulnIDs, vuln.ID)
		}
	}

	vulnsByID := make(map[uuid.UUID]models.DependencyVuln, len(vulns))
	for _, vuln := range vulns {
		vulnsByID[vuln.ID] = vuln
	}

	// a session rule has no stored recommendation row and therefore no vuln signature of its
	// own - take the asset signature of the vuln it matched against instead
	matchingSessionRuleIDs := make([]string, 0, len(matchingSessionRules))
	assetSignatureByRuleID := make(map[string]int64, len(matchingSessionRules))
	for vulnID, rules := range matchingSessionRules {
		for _, rule := range rules {
			if _, ok := assetSignatureByRuleID[rule.ID]; ok {
				continue
			}
			assetSignatureByRuleID[rule.ID] = vulnsByID[vulnID].AssetSignature
			matchingSessionRuleIDs = append(matchingSessionRuleIDs, rule.ID)
		}
	}

	toDTO := func(recommendation models.VEXRuleRecommendation) dtos.VexRuleRecommendation {
		if recommendation.VEXRuleID != nil {
			if assetSignature, ok := assetSignatureByRuleID[*recommendation.VEXRuleID]; ok {
				originAsset := assetsByID[recommendation.VEXRule.AssetID]
				dto := transformer.VEXRuleToOriginRecommendationDTO(recommendation.VEXRule, originAsset.Project.Slug, originAsset.Slug)
				dto.AssetSignature = assetSignature
				return dto
			}
		}
		return transformer.VEXRuleRecommendationToDTO(recommendation)
	}
	return unmatchedVulnIDs, matchingSessionRuleIDs, toDTO, nil
}

// @Summary Accept the VEX rule recommendations of an asset in bulk
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param body body dtos.AcceptVEXRuleRecommendationsRequest true "The recommendations, a package selects all of its recommendations"
// @Param search query string false "Search term of the listed recommendations"
// @Param filterQuery query string false "Filter query of the listed recommendations"
// @Success 200 {object} dtos.AcceptVEXRuleRecommendationsResponse
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/recommendations/accept [post]
func (c *VexRuleRecommendationController) AcceptRecommendations(ctx shared.Context) error {
	var req dtos.AcceptVEXRuleRecommendationsRequest
	if err := ctx.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "invalid request body").WithInternal(err)
	}
	if err := dtos.V.Struct(req); err != nil {
		return echo.NewHTTPError(400, "invalid request body").WithInternal(err)
	}
	asset := shared.GetAsset(ctx)
	reqCtx := ctx.Request().Context()

	unmatchedVulnIDs, matchingSessionRuleIDs, _, err := c.recommendationsForAsset(ctx)
	if err != nil {
		return echo.NewHTTPError(500, "failed to compute the recommendations").WithInternal(err)
	}
	recommendations, err := c.vexRuleRecommendationRepository.FindByDependencyVulnIDsAndVexRuleIDs(reqCtx, nil, unmatchedVulnIDs, matchingSessionRuleIDs, req.RecommendationIDs, req.Packages, req.ExcludedRecommendationIDs, ctx.QueryParam("search"), shared.GetFilterQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "failed to fetch the recommendations").WithInternal(err)
	}

	tx := c.vexRuleRepository.Begin(reqCtx)
	defer tx.Rollback()
	rules, err := services.CopyRecommendations(reqCtx, tx, c.vexRuleRepository, c.vexRuleRecommendationRepository, asset.ID, recommendations, shared.GetSession(ctx).GetActorName())
	if err != nil {
		return echo.NewHTTPError(500, "failed to accept the recommendations").WithInternal(err)
	}
	if err := services.ApplyVEXRulesToAsset(reqCtx, tx, c.dependencyVulnRepository, asset.ID, rules); err != nil {
		return echo.NewHTTPError(500, "failed to apply the accepted recommendations").WithInternal(err)
	}
	if err := tx.Commit().Error; err != nil {
		return echo.NewHTTPError(500, "failed to commit the accepted recommendations").WithInternal(err)
	}
	if len(rules) > 0 {
		events.NotifyVEXRuleCreated(reqCtx, c.broker, asset.ID)
	}
	return ctx.JSON(200, dtos.AcceptVEXRuleRecommendationsResponse{CreatedRules: len(rules)})
}
