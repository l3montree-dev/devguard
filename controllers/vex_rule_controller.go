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

package controllers

import (
	"context"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"github.com/google/uuid"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
)

const vulnCacheTTL = 2 * time.Minute
const vulnCacheSize = 32

type vulnMapCacheKey struct {
	AssetID uuid.UUID
	State   dtos.VulnState
}

var vulnMapCache = expirable.NewLRU[vulnMapCacheKey, []map[string]any](vulnCacheSize, nil, vulnCacheTTL)

type VEXRuleController struct {
	vexRuleRepository               shared.VEXRuleRepository
	vexRuleRecommendationRepository shared.VEXRuleRecommendationRepository
	vulnEventRepository             shared.VulnEventRepository
	dependencyVulnRepository        shared.DependencyVulnRepository
	broker                          events.Broker
}

func NewVEXRuleController(vexRuleRepository shared.VEXRuleRepository, vexRuleRecommendationRepository shared.VEXRuleRecommendationRepository, vulnEventRepository shared.VulnEventRepository, dependencyVulnRepository shared.DependencyVulnRepository, broker events.Broker) *VEXRuleController {
	return &VEXRuleController{
		vexRuleRepository:               vexRuleRepository,
		vexRuleRecommendationRepository: vexRuleRecommendationRepository,
		vulnEventRepository:             vulnEventRepository,
		dependencyVulnRepository:        dependencyVulnRepository,
		broker:                          broker,
	}
}

func (c *VEXRuleController) countMatchingVulns(ctx context.Context, ruleID string) (int, error) {
	counts, err := c.vulnEventRepository.CountByVexRuleIDs(ctx, nil, []string{ruleID})
	if err != nil {
		return 0, err
	}
	return counts[ruleID], nil
}

func (c *VEXRuleController) countMatchingVulnsForRules(ctx context.Context, ruleIDs []string) (map[string]int, error) {
	if len(ruleIDs) == 0 {
		return make(map[string]int), nil
	}
	return c.vulnEventRepository.CountByVexRuleIDs(ctx, nil, ruleIDs)
}

// @Summary List VEX rules for an asset
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param page query int false "Page number (default: 1)"
// @Param pageSize query int false "Page size (default: 10, max: 100)"
// @Param search query string false "Search term for CVE ID or justification"
// @Success 200 {object} object{pageSize=int,page=int,total=int64,data=[]dtos.VEXRule}
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules [get]
func (c *VEXRuleController) List(ctx shared.Context) error {
	reqCtx, span := controllersTracer.Start(ctx.Request().Context(), "VEXRuleController.List")
	defer span.End()
	ctx.SetRequest(ctx.Request().WithContext(reqCtx))

	asset := shared.GetAsset(ctx)
	span.SetAttributes(attribute.String("asset.id", asset.ID.String()))

	pageInfo := shared.GetPageInfo(ctx)
	search := ctx.QueryParam("search")
	filterQuery := shared.GetFilterQuery(ctx)
	sortQuery := shared.GetSortQuery(ctx)

	pagedRules, err := c.vexRuleRepository.FindByAssetIDPaged(reqCtx, nil, asset.ID, pageInfo, search, filterQuery, sortQuery)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return echo.NewHTTPError(500, "failed to list VEX rules").WithInternal(err)
	}
	span.SetAttributes(attribute.Int("rules.page_size", len(pagedRules.Data)))

	toDTO := c.ruleToDTOWithCount(ctx, pagedRules.Data)
	return ctx.JSON(200, pagedRules.Map(func(rule models.VEXRule) any {
		return toDTO(rule)
	}))
}

// @Summary List the packages the VEX rules of an asset state about
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param page query int false "Page number of the packages (default: 1)"
// @Param pageSize query int false "Packages per page (default: 10, max: 100)"
// @Param search query string false "Search term for the vulnerability, package, title or justification"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/packages [get]
func (c *VEXRuleController) ListPackages(ctx shared.Context) error {
	packages, err := c.vexRuleRepository.FindPackagesByAssetIDPaged(ctx.Request().Context(), nil, shared.GetAsset(ctx).ID, shared.GetPageInfo(ctx), ctx.QueryParam("search"), shared.GetFilterQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "failed to list the packages of the VEX rules").WithInternal(err)
	}
	return ctx.JSON(200, packages)
}

// @Summary List the VEX rules of an asset about a package grouped by vulnerability
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param package query string true "The package, empty for the rules without one"
// @Param page query int false "Page number of the vulnerabilities (default: 1)"
// @Param pageSize query int false "Vulnerabilities per page (default: 10, max: 100)"
// @Param search query string false "Search term for the vulnerability, package, title or justification"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.VEXRule]]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/packages/vulns [get]
func (c *VEXRuleController) ListByPackage(ctx shared.Context) error {
	pagedRules, err := c.vexRuleRepository.FindByAssetIDAndPackagePaged(ctx.Request().Context(), nil, shared.GetAsset(ctx).ID, ctx.QueryParam("package"), shared.GetPageInfo(ctx), ctx.QueryParam("search"), shared.GetFilterQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "failed to list VEX rules").WithInternal(err)
	}
	var rules []models.VEXRule
	for _, group := range pagedRules.Data {
		rules = append(rules, group.Items...)
	}
	return ctx.JSON(200, shared.NewPaged(pagedRules.PageInfo, pagedRules.Total, dtos.MapGroupItems(pagedRules.Data, c.ruleToDTOWithCount(ctx, rules))))
}

func (c *VEXRuleController) ruleToDTOWithCount(ctx shared.Context, rules []models.VEXRule) func(models.VEXRule) dtos.VEXRule {
	counts, err := c.countMatchingVulnsForRules(ctx.Request().Context(), utils.Map(rules, func(rule models.VEXRule) string { return rule.ID }))
	if err != nil {
		ctx.Logger().Error("failed to count matching vulns for rules", "error", err)
		counts = make(map[string]int)
	}
	return func(rule models.VEXRule) dtos.VEXRule {
		return transformer.VEXRuleToDTOWithCount(rule, counts[rule.ID])
	}
}

// @Summary Get a VEX rule
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param ruleId path string true "Rule ID"
// @Success 200 {object} dtos.VEXRule
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/{ruleId} [get]
func (c *VEXRuleController) Get(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)

	ruleID := ctx.Param("ruleId")
	if ruleID == "" {
		return echo.NewHTTPError(400, "ruleId path parameter is required")
	}

	rule, err := c.vexRuleRepository.FindByID(ctx.Request().Context(), nil, ruleID)
	if err != nil {
		return echo.NewHTTPError(404, "rule not found").WithInternal(err)
	}

	if rule.AssetID != asset.ID {
		return echo.NewHTTPError(403, "rule does not belong to this asset")
	}

	count, err := c.countMatchingVulns(ctx.Request().Context(), rule.ID)
	if err != nil {
		ctx.Logger().Error("failed to count matching vulns for rule", "ruleId", rule.ID, "error", err)
		count = 0
	}

	return ctx.JSON(200, transformer.VEXRuleToDTOWithCount(rule, count))
}

func (c *VEXRuleController) cachedVulns(ctx shared.Context, state dtos.VulnState) ([]map[string]any, error) {
	asset := shared.GetAsset(ctx)
	key := vulnMapCacheKey{AssetID: asset.ID, State: state}

	if vulns, ok := vulnMapCache.Get(key); ok {
		return vulns, nil
	}

	vulns, err := c.dependencyVulnRepository.GetVulnsDistinctBySignature(ctx.Request().Context(), nil, asset.ID, nil, state)
	if err != nil {
		return nil, err
	}

	vulnMaps, err := celrules.PrepareVulnsForEval(ctx.Request().Context(), vulns)
	if err != nil {
		return nil, err
	}

	vulnMapCache.Add(key, vulnMaps)
	return vulnMaps, nil
}

// @Summary Test VEX rules against the vulnerabilities they'd apply to
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param body body dtos.TestVEXRulesRequest true "CEL expressions to test"
// @Success 200 {object} map[string]int
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/test [post]
func (c *VEXRuleController) TestVexRules(ctx shared.Context) error {
	var req dtos.TestVEXRulesRequest
	if err := ctx.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "invalid request body").WithInternal(err)
	}
	if err := dtos.V.Struct(&req); err != nil {
		return echo.NewHTTPError(400, "invalid request body").WithInternal(err)
	}

	// a reopen rule only makes sense against already-accepted vulns; every
	// other event type only makes sense against currently open ones.
	vulns, err := c.cachedVulns(ctx, services.VulnStateForVEXRuleEventType(req.EventType))
	if err != nil {
		return echo.NewHTTPError(500, "failed to fetch vulns for asset").WithInternal(err)
	}
	response := make(map[string]int)

	var vexRules []models.VEXRule
	for _, expr := range req.CelExpression {
		vexRules = append(vexRules, models.VEXRule{
			ID:            expr,
			CELExpression: new(expr),
		})
		response[expr] = 0
	}

	requestCtx := ctx.Request().Context()

	compiledRules, err := celrules.CompileVEXRules(requestCtx, vexRules)
	if err != nil {
		return echo.NewHTTPError(500, "failed to compile CEL expression").WithInternal(err)
	}

	matches, err := celrules.EvalCompiledVEXRules(requestCtx, compiledRules, vulns)
	if err != nil {
		return echo.NewHTTPError(500, "failed to evaluate CEL expression").WithInternal(err)
	}

	for _, rule := range vexRules {
		for _, matchingRuleIDs := range matches {
			for _, matchingRuleID := range matchingRuleIDs {
				if matchingRuleID == rule.ID {
					response[rule.ID]++
				}
			}
		}
	}

	return ctx.JSON(200, response)

}

// @Summary Create a VEX rule
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param body body dtos.CreateVEXRuleRequest true "Rule data"
// @Success 201 {object} dtos.VEXRule
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules [post]
func (c *VEXRuleController) Create(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)
	session := shared.GetSession(ctx)

	var req dtos.CreateVEXRuleRequest
	if err := ctx.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "invalid request body").WithInternal(err)
	}
	if err := dtos.V.Struct(&req); err != nil {
		return echo.NewHTTPError(400, "invalid request body").WithInternal(err)
	}

	rule := models.VEXRule{
		AssetID:                 asset.ID,
		CreatedByID:             session.GetActorName(),
		Title:                   req.Title,
		VexSource:               models.AssetVEXRuleSourceManual,
		Justification:           req.Justification,
		MechanicalJustification: req.MechanicalJustification,
		EventType:               req.EventType,
		CELExpression:           new(req.CELExpression),
	}

	rule.SetVulnerabilityFromCELExpression()
	rule.EnsureID()
	return c.createAndApply(ctx, transformer.ToPathPatternRule(rule))
}

// @Summary Accept a VEX rule recommendation
// @Description Copies the dataset rule of the recommendation into the rules of the asset, like the automatic apply does. A rule that exists already is returned unchanged.
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param recommendationId path string true "Recommendation ID"
// @Success 201 {object} dtos.VEXRule
// @Success 200 {object} dtos.VEXRule
// @Failure 404 "Recommendation not found"
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/recommendations/{recommendationId}/accept [post]
func (c *VEXRuleController) AcceptRecommendation(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)
	reqCtx := ctx.Request().Context()

	recommendation, err := c.vexRuleRecommendationRepository.FindByIDAndAssetID(reqCtx, nil, ctx.Param("recommendationId"), asset.ID)
	if err != nil {
		if shared.IsNotFound(err) {
			return echo.NewHTTPError(404, "recommendation not found")
		}
		return echo.NewHTTPError(500, "failed to fetch the recommendation").WithInternal(err)
	}
	rule, ok := transformer.RecommendationToVEXRule(recommendation, shared.GetSession(ctx).GetActorName())
	if !ok {
		return echo.NewHTTPError(404, "recommendation not found")
	}

	existing, err := c.vexRuleRepository.FindByID(reqCtx, nil, rule.ID)
	if err == nil {
		count, err := c.countMatchingVulns(reqCtx, existing.ID)
		if err != nil {
			ctx.Logger().Error("failed to count matching vulns for rule", "ruleId", existing.ID, "error", err)
		}
		return ctx.JSON(200, transformer.VEXRuleToDTOWithCount(existing, count))
	}
	if !shared.IsNotFound(err) {
		return echo.NewHTTPError(500, "failed to fetch the VEX rule").WithInternal(err)
	}
	return c.createAndApply(ctx, rule)
}

func (c *VEXRuleController) createAndApply(ctx shared.Context, rule models.VEXRule) error {
	reqCtx := ctx.Request().Context()
	tx := c.vexRuleRepository.Begin(reqCtx)
	defer tx.Rollback()

	if err := c.vexRuleRepository.Create(reqCtx, tx, &rule); err != nil {
		return echo.NewHTTPError(500, "failed to create VEX rule").WithInternal(err)
	}
	c.applyRule(reqCtx, tx, rule.AssetID, rule)
	if err := tx.Commit().Error; err != nil {
		tx.Rollback()
		return echo.NewHTTPError(500, "failed to commit VEX rule creation").WithInternal(err)
	}

	events.NotifyVEXRuleCreated(reqCtx, c.broker, rule.AssetID)

	count, err := c.countMatchingVulns(reqCtx, rule.ID)
	if err != nil {
		ctx.Logger().Error("failed to count matching vulns for rule", "ruleId", rule.ID, "error", err)
		count = 0
	}
	return ctx.JSON(201, transformer.VEXRuleToDTOWithCount(rule, count))
}

// a failure only leaves the rule unapplied, the asset pipeline applies it again later
func (c *VEXRuleController) applyRule(ctx context.Context, tx shared.DB, assetID uuid.UUID, rule models.VEXRule) {
	representativeVulns, err := c.dependencyVulnRepository.GetVulnsDistinctBySignatureWithEvents(ctx, tx, assetID, nil, services.VulnStateForVEXRuleEventType(rule.EventType))
	if err != nil {
		slog.Error("failed to fetch existing vulns for asset", "error", err, "assetID", assetID)
		return
	}
	groupEvents, err := services.ComputeGroupVEXRuleEvents(ctx, []models.VEXRule{rule}, representativeVulns, services.ArtifactLoaderOf(c.dependencyVulnRepository, tx))
	if err != nil {
		slog.Error("failed to apply VEX rules to vulns", "error", err)
		return
	}
	if _, err := c.dependencyVulnRepository.ApplyGroupEventsAndSave(ctx, tx, groupEvents); err != nil {
		slog.Error("failed to save group VEX rule events", "error", err)
	}
}

// @Summary Delete a VEX rule
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param ruleId path string true "Rule ID"
// @Success 204
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/{ruleId} [delete]
func (c *VEXRuleController) Delete(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)

	ruleID := ctx.Param("ruleId")
	if ruleID == "" {
		return echo.NewHTTPError(400, "ruleId path parameter is required")
	}

	reqCtx := ctx.Request().Context()

	tx := c.vexRuleRepository.Begin(reqCtx)
	defer tx.Rollback()

	rule, err := c.vexRuleRepository.FindByID(reqCtx, tx, ruleID)
	if err != nil {
		return echo.NewHTTPError(404, "rule not found").WithInternal(err)
	}

	if rule.AssetID != asset.ID {
		return echo.NewHTTPError(403, "rule does not belong to this asset")
	}
	if err := services.RevertVEXRules(reqCtx, tx, c.dependencyVulnRepository, []string{ruleID}); err != nil {
		return echo.NewHTTPError(500, "failed to revert the vulns of the VEX rule").WithInternal(err)
	}
	if err := c.vexRuleRepository.Delete(reqCtx, tx, rule); err != nil {
		return echo.NewHTTPError(500, "failed to delete VEX rule").WithInternal(err)
	}
	// deleting a copy which only commented a vuln does not change the vuln, the recommendation daemon would not notice it
	if rule.WasRecommended {
		if err := services.RecommendDatasetRulesToAsset(reqCtx, tx, c.vexRuleRepository, c.vexRuleRecommendationRepository, c.dependencyVulnRepository, asset.ID); err != nil {
			return echo.NewHTTPError(500, "failed to recommend the dataset rules again").WithInternal(err)
		}
	}

	if err := tx.Commit().Error; err != nil {
		return echo.NewHTTPError(500, "failed to commit VEX rule deletion").WithInternal(err)
	}

	events.NotifyVEXRuleDeleted(reqCtx, c.broker, asset.ID)

	return ctx.NoContent(204)
}

// @Summary List VEX datasets
// @Description Lists the datasets of the instance and the VEX documents of the organization, project or asset, including the ones inherited from the levels above.
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200 {array} dtos.VEXDataset
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/datasets [get]
// @Router /organizations/{organization}/projects/{projectSlug}/vex-rules/datasets [get]
// @Router /organizations/{organization}/vex-rules/datasets [get]
func (c *VEXRuleController) ListDatasets(ctx shared.Context) error {
	organizationID, projectID, assetID := scopeIDs(ctx)
	datasets, err := c.vexRuleRepository.ListDatasets(ctx.Request().Context(), nil, organizationID, projectID, assetID)
	if err != nil {
		return echo.NewHTTPError(500, "failed to list VEX datasets").WithInternal(err)
	}
	return ctx.JSON(200, datasets)
}

// @Summary Delete an uploaded VEX document
// @Description Deletes the rules of a VEX document uploaded to the organization, project or asset. A document of an upstream URL is deleted with its external reference.
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param datasetID path string true "Dataset ID"
// @Success 204
// @Failure 404 "Uploaded VEX document not found"
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/datasets/{datasetID} [delete]
// @Router /organizations/{organization}/projects/{projectSlug}/vex-rules/datasets/{datasetID} [delete]
// @Router /organizations/{organization}/vex-rules/datasets/{datasetID} [delete]
func (c *VEXRuleController) DeleteUploadedDataset(ctx shared.Context) error {
	organizationID, projectID, assetID := scopeIDs(ctx)

	datasetID, err := uuid.Parse(ctx.Param("datasetID"))
	if err != nil {
		return echo.NewHTTPError(400, "invalid dataset id").WithInternal(err)
	}

	reqCtx := ctx.Request().Context()

	tx := c.vexRuleRepository.Begin(reqCtx)
	defer tx.Rollback()

	if err := c.vexRuleRepository.DeleteUploadedDataset(reqCtx, tx, organizationID, projectID, assetID, datasetID); err != nil {
		if shared.IsNotFound(err) {
			return echo.NewHTTPError(404, "uploaded VEX document not found")
		}
		return echo.NewHTTPError(500, "failed to delete the VEX rules of the uploaded document").WithInternal(err)
	}
	if assetID != nil {
		if err := services.SyncRecommendedVEXRules(reqCtx, tx, c.vexRuleRepository, c.vexRuleRecommendationRepository, c.dependencyVulnRepository, shared.GetAsset(ctx)); err != nil {
			return echo.NewHTTPError(500, "failed to sync the recommended VEX rules").WithInternal(err)
		}
	}

	if err := tx.Commit().Error; err != nil {
		return echo.NewHTTPError(500, "failed to commit the deletion of the uploaded document").WithInternal(err)
	}
	if assetID == nil {
		events.NotifyInheritedVEXDatasetChanged(reqCtx, c.broker)
	}

	return ctx.NoContent(204)
}

// @Summary List the packages the rules of a VEX dataset state about
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param datasetID path string true "Dataset ID"
// @Param page query int false "Page number of the packages (default: 1)"
// @Param pageSize query int false "Packages per page (default: 10, max: 100)"
// @Param search query string false "Search term for the vulnerability or purl"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/datasets/{datasetID}/packages [get]
// @Router /organizations/{organization}/projects/{projectSlug}/vex-rules/datasets/{datasetID}/packages [get]
// @Router /organizations/{organization}/vex-rules/datasets/{datasetID}/packages [get]
func (c *VEXRuleController) ListDatasetPackages(ctx shared.Context) error {
	datasetID, err := uuid.Parse(ctx.Param("datasetID"))
	if err != nil {
		return echo.NewHTTPError(400, "invalid dataset id").WithInternal(err)
	}
	organizationID, projectID, assetID := scopeIDs(ctx)
	packages, err := c.vexRuleRepository.FindDatasetPackagesPaged(ctx.Request().Context(), nil, organizationID, projectID, assetID, datasetID, shared.GetPageInfo(ctx), ctx.QueryParam("search"))
	if err != nil {
		return echo.NewHTTPError(500, "failed to list the packages of the VEX dataset").WithInternal(err)
	}
	return ctx.JSON(200, packages)
}

// @Summary List the rules of a VEX dataset about a package grouped by vulnerability
// @Tags VEXRules
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param datasetID path string true "Dataset ID"
// @Param package query string true "The package, empty for the rules without one"
// @Param page query int false "Page number of the vulnerabilities (default: 1)"
// @Param pageSize query int false "Vulnerabilities per page (default: 10, max: 100)"
// @Param search query string false "Search term for the vulnerability or purl"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.DatasetVEXRule]]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/vex-rules/datasets/{datasetID}/packages/vulns [get]
// @Router /organizations/{organization}/projects/{projectSlug}/vex-rules/datasets/{datasetID}/packages/vulns [get]
// @Router /organizations/{organization}/vex-rules/datasets/{datasetID}/packages/vulns [get]
func (c *VEXRuleController) ListDatasetRulesByPackage(ctx shared.Context) error {
	datasetID, err := uuid.Parse(ctx.Param("datasetID"))
	if err != nil {
		return echo.NewHTTPError(400, "invalid dataset id").WithInternal(err)
	}
	organizationID, projectID, assetID := scopeIDs(ctx)
	pagedRules, err := c.vexRuleRepository.FindDatasetRulesByPackagePaged(ctx.Request().Context(), nil, organizationID, projectID, assetID, datasetID, ctx.QueryParam("package"), shared.GetPageInfo(ctx), ctx.QueryParam("search"))
	if err != nil {
		return echo.NewHTTPError(500, "failed to list the rules of the VEX dataset").WithInternal(err)
	}
	toDTO := func(rule models.DatasetVEXRule) dtos.DatasetVEXRule {
		// a status without event type is listed without result, it is never applied
		vexRule, _ := transformer.DatasetVEXRuleToVEXRule(rule)
		return dtos.DatasetVEXRule{
			VEXRule:    transformer.VEXRuleToDTOWithCount(vexRule, 0),
			Confidence: rule.Confidence,
		}
	}
	return ctx.JSON(200, shared.NewPaged(pagedRules.PageInfo, pagedRules.Total, dtos.MapGroupItems(pagedRules.Data, toDTO)))
}
