package controllers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/integrations/commonint"
	"github.com/l3montree-dev/devguard/integrations/githubint"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
)

type AssetController struct {
	assetRepository                 shared.AssetRepository
	assetVersionRepository          shared.AssetVersionRepository
	artifactRiskHistoryRepository   shared.ArtifactRiskHistoryRepository
	assetService                    shared.AssetService
	dependencyVulnService           shared.DependencyVulnService
	statisticsService               shared.StatisticsService
	thirdPartyIntegration           shared.IntegrationAggregate
	daemonRunner                    shared.DaemonRunner
	broker                          events.Broker
	githubAppInstallationRepository shared.GithubAppInstallationRepository
	gitlabIntegrationRepository     shared.GitlabIntegrationRepository
	jiraIntegrationRepository       shared.JiraIntegrationRepository
	redmineIntegrationRepository    shared.RedmineIntegrationRepository
	dataTransferService             shared.DataTransferService
	webhookRepository               shared.WebhookIntegrationRepository
}

func NewAssetController(repository shared.AssetRepository, assetVersionRepository shared.AssetVersionRepository, artifactRiskHistoryRepository shared.ArtifactRiskHistoryRepository, assetService shared.AssetService, dependencyVulnService shared.DependencyVulnService, statisticsService shared.StatisticsService, thirdPartyIntegration shared.IntegrationAggregate, broker events.Broker, daemonRunner shared.DaemonRunner, githubAppInstallationRepository shared.GithubAppInstallationRepository, gitlabIntegrationRepository shared.GitlabIntegrationRepository, jiraIntegrationRepository shared.JiraIntegrationRepository, redmineIntegrationRepository shared.RedmineIntegrationRepository, webhookRepository shared.WebhookIntegrationRepository, dataTransferService shared.DataTransferService) *AssetController {
	return &AssetController{
		githubAppInstallationRepository: githubAppInstallationRepository,
		gitlabIntegrationRepository:     gitlabIntegrationRepository,
		jiraIntegrationRepository:       jiraIntegrationRepository,
		redmineIntegrationRepository:    redmineIntegrationRepository,
		webhookRepository:               webhookRepository,
		assetRepository:                 repository,
		assetVersionRepository:          assetVersionRepository,
		artifactRiskHistoryRepository:   artifactRiskHistoryRepository,
		assetService:                    assetService,
		dependencyVulnService:           dependencyVulnService,
		statisticsService:               statisticsService,
		thirdPartyIntegration:           thirdPartyIntegration,
		broker:                          broker,
		daemonRunner:                    daemonRunner,
		dataTransferService:             dataTransferService,
	}
}

// @Summary Trigger asset daemon pipeline
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/pipeline-trigger/ [post]
func (a *AssetController) RunDaemonPipeline(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)

	if err := a.daemonRunner.RunDaemonPipelineForAsset(ctx.Request().Context(), asset.ID); err != nil {
		slog.Error("Failed to run daemon pipeline for asset", "assetID", asset.ID, "error", err)
		return echo.NewHTTPError(500, fmt.Sprintf("could not run asset pipeline: %s", err.Error())).WithInternal(err)
	}

	return ctx.NoContent(200)
}

// @Summary Get the background job status of an asset
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200 {object} dtos.AssetPipelineDTO
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/pipeline/ [get]
func (a *AssetController) PipelineStatus(ctx shared.Context) error {
	status, err := a.daemonRunner.AssetPipelineStatus(ctx.Request().Context(), shared.GetAsset(ctx).ID)
	if err != nil {
		return echo.NewHTTPError(500, "could not fetch the background job status").WithInternal(err)
	}
	return ctx.JSON(200, status)
}

// @Summary Lookup asset by provider
// @Tags Assets
// @Param provider query string true "Provider name"
// @Param id query string true "Repository ID"
// @Success 200 {object} dtos.LookupResponse
// @Router /lookup [get]
func (a *AssetController) HandleLookup(ctx shared.Context) error {
	reqCtx := ctx.Request().Context()
	provider := ctx.QueryParam("provider")
	if provider == "" {
		return echo.NewHTTPError(400, "missing provider")
	}

	id := ctx.QueryParam("id")
	if id == "" {
		return echo.NewHTTPError(400, "missing repository id ('id')")
	}

	asset, err := a.assetRepository.FindAssetByExternalProviderID(reqCtx, nil, provider, id)

	if err != nil {
		return echo.NewHTTPError(404, "asset not found").WithInternal(err)
	}

	assetFqn, err := a.assetRepository.GetFQNByID(reqCtx, nil, asset.ID)

	// split the fqn into organization, project and asset
	if err != nil {
		return echo.NewHTTPError(500, "could not get asset FQN").WithInternal(err)
	}
	parts := strings.Split(assetFqn, "/")
	if len(parts) != 3 {
		return echo.NewHTTPError(500, "invalid asset FQN format")
	}

	response := dtos.LookupResponse{
		Org:     parts[0],
		Project: parts[1],
		Asset:   parts[2],
		Link:    fmt.Sprintf("/api/v1/organizations/%s/projects/%s/assets/%s", parts[0], parts[1], parts[2]),
	}

	return ctx.JSON(200, response)
}

// @Summary List assets
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Success 200 {array} dtos.Asset
// @Router /organizations/{organization}/projects/{projectSlug}/assets [get]
func (a *AssetController) List(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	rbac := shared.GetRBAC(ctx)
	allowedAssetIDs, err := rbac.GetAllAssetsForSession(ctx.Request().Context(), shared.GetSession(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get allowed assets for user").WithInternal(err)
	}

	apps, err := a.assetRepository.GetAllowedAssetsByProjectID(ctx.Request().Context(), nil, allowedAssetIDs, project.GetID())
	if err != nil {
		return err
	}

	return ctx.JSON(200, transformer.AssetModelsToDTOs(apps))
}

// @Summary Attach signing key to asset
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param body body object true "Request body"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/signing-key/ [post]
func (a *AssetController) AttachSigningKey(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)

	// read the fingerprint from request body
	var req struct {
		PubKey string `json:"publicKey" validate:"required"`
	}

	if err := ctx.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "unable to process request").WithInternal(err)
	}
	if err := dtos.V.Struct(&req); err != nil {
		return echo.NewHTTPError(400, "unable to process request").WithInternal(err)
	}

	asset.SigningPubKey = &req.PubKey
	// save the asset
	err := a.assetRepository.Update(ctx.Request().Context(), nil, &asset)
	if err != nil {
		return echo.NewHTTPError(500, "could not attach signing key").WithInternal(err)
	}

	return nil
}

// @Summary Delete asset
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug} [delete]
func (a *AssetController) Delete(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)
	err := a.assetRepository.Delete(ctx.Request().Context(), nil, asset.GetID())
	if err != nil {
		return err
	}

	// remove all rbac rules of the asset
	if err := shared.GetRBAC(ctx).RevokeAllRolesInAsset(ctx.Request().Context(), asset.GetID().String()); err != nil {
		return err
	}

	return ctx.NoContent(200)
}

// @Summary Get asset secrets
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200 {object} map[string]string
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/secrets/ [get]
func (a *AssetController) GetSecrets(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)

	secrets := map[string]string{}

	if asset.WebhookSecret != nil {
		secrets["webhookSecret"] = asset.WebhookSecret.String()
	}

	return ctx.JSON(200, secrets)
}

// @Summary Create asset
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param body body dtos.AssetCreateRequest true "Request body"
// @Success 200 {object} dtos.Asset
// @Router /organizations/{organization}/projects/{projectSlug}/assets [post]
func (a *AssetController) Create(ctx shared.Context) error {
	var req dtos.AssetCreateRequest
	if err := ctx.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "unable to process request").WithInternal(err)
	}

	if err := dtos.V.Struct(req); err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("could not validate request: %s", err.Error()))
	}

	if req.TicketRangeCelExpression != nil && *req.TicketRangeCelExpression != "" {
		if _, err := celrules.CompileTicketRangeRule(*req.TicketRangeCelExpression); err != nil {
			return echo.NewHTTPError(400, fmt.Sprintf("invalid ticket range cel expression: %s", err.Error()))
		}
	}

	project := shared.GetProject(ctx)

	newAsset := transformer.AssetCreateRequestToModel(req, project.GetID())
	newAsset.ProjectID = project.GetID()

	asset, err := a.assetService.CreateAsset(ctx.Request().Context(), shared.GetRBAC(ctx), shared.GetSession(ctx), newAsset)
	if err != nil {
		return err
	}

	return ctx.JSON(200, transformer.AssetModelToDTO(*asset))
}

// @Summary Get asset details
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200 {object} dtos.AssetDetails
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug} [get]
func (a *AssetController) Read(ctx shared.Context) error {
	app := shared.GetAsset(ctx)
	// fetch the members of the asset
	members, err := services.FetchMembersOfAsset(ctx)
	if err != nil {
		return err
	}

	details := transformer.AssetModelToDetailsDTO(app, members)

	allowed, err := shared.GetRBAC(ctx).IsAllowedInAsset(ctx.Request().Context(), &app, shared.GetSession(ctx), shared.ObjectAsset, shared.ActionUpdate)
	if err == nil && allowed {
		webhooks, err := a.webhookRepository.GetAssetWebhooks(ctx.Request().Context(), nil, shared.GetOrg(ctx).GetID(), shared.GetProject(ctx).GetID(), app.ID)
		if err != nil {
			return echo.NewHTTPError(500, "could not fetch webhooks").WithInternal(err)
		}
		details.Webhooks = utils.Map(webhooks, transformer.ObfuscateWebhookIntegrations)
	}

	return ctx.JSON(200, details)
}

func applyChange[T ~string](changes *[]string, label string, field *T, patch *T) {
	if patch == nil || *patch == *field {
		return
	}
	*changes = append(*changes, fmt.Sprintf("%s updated: %s -> %s", label, *field, *patch))
	*field = *patch
}

// @Summary Test an asset version retention policy against the current asset versions without deleting anything
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param body body dtos.TestAssetVersionRetentionPolicyRequest true "Retention policy to test"
// @Success 200 {object} dtos.TestAssetVersionRetentionPolicyResponse
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/retention-policy/test/ [post]
func (a *AssetController) TestAssetVersionRetentionPolicy(ctx shared.Context) error {
	var req dtos.TestAssetVersionRetentionPolicyRequest
	if err := ctx.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "invalid request body").WithInternal(err)
	}
	if err := dtos.V.Struct(&req); err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("could not validate request: %s", err.Error()))
	}

	asset := shared.GetAsset(ctx)
	assetVersions, err := a.assetVersionRepository.GetAssetVersionsByAssetID(ctx.Request().Context(), nil, asset.ID)
	if err != nil {
		return echo.NewHTTPError(500, "could not fetch asset versions").WithInternal(err)
	}

	toDelete, err := celrules.AssetVersionsToDelete(req.AssetVersionRetentionPolicy, assetVersions)
	if err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("invalid asset version retention policy: %s", err.Error()))
	}

	deleted := make(map[uuid.UUID]bool, len(toDelete))
	for _, assetVersion := range toDelete {
		deleted[assetVersion.ID] = true
	}
	kept := utils.Filter(assetVersions, func(assetVersion models.AssetVersion) bool {
		return !deleted[assetVersion.ID]
	})

	return ctx.JSON(200, dtos.TestAssetVersionRetentionPolicyResponse{
		ToDelete: utils.Map(toDelete, transformer.AssetVersionModelToDTO),
		Kept:     utils.Map(kept, transformer.AssetVersionModelToDTO),
	})
}

// @Summary Update asset
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param body body dtos.AssetPatchRequest true "Request body"
// @Success 200 {object} dtos.AssetDetailsWithSecrets
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug} [patch]
func (a *AssetController) Update(ctx shared.Context) error {
	reqCtx := ctx.Request().Context()
	asset := shared.GetAsset(ctx)

	req := ctx.Request().Body
	defer req.Close()

	var patchRequest dtos.AssetPatchRequest

	err := json.NewDecoder(req).Decode(&patchRequest)
	// a missing/empty body is a client error (e.g. io.EOF), not a server fault
	if err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("error decoding request: %s", err.Error()))
	}

	if err := dtos.V.Struct(patchRequest); err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("could not validate request: %s", err.Error()))
	}
	// the validator cannot see into a dtos.Nullable
	if threshold := patchRequest.RecommendationConfidenceThreshold.Value; threshold != nil && (*threshold < 0 || *threshold > 1) {
		return echo.NewHTTPError(400, "recommendationConfidenceThreshold has to be between 0 and 1")
	}

	if patchRequest.RepositoryID != nil && !a.repositoryIDBelongsToOrg(reqCtx, *patchRequest.RepositoryID, shared.GetOrg(ctx).GetID()) {
		return echo.NewHTTPError(403, "the referenced integration does not belong to this organization")
	}

	if patchRequest.AssetVersionRetentionPolicy != nil && *patchRequest.AssetVersionRetentionPolicy != "" {
		if _, err := celrules.CompileAssetVersionRetentionPolicy(*patchRequest.AssetVersionRetentionPolicy); err != nil {
			return echo.NewHTTPError(400, fmt.Sprintf("invalid asset version retention policy: %s", err.Error()))
		}
	}

	if patchRequest.TicketRangeCelExpression != nil && *patchRequest.TicketRangeCelExpression != "" {
		if _, err := celrules.CompileTicketRangeRule(*patchRequest.TicketRangeCelExpression); err != nil {
			return echo.NewHTTPError(400, fmt.Sprintf("invalid ticket range cel expression: %s", err.Error()))
		}
	}

	var changes []string
	applyChange(&changes, "Confidentiality Requirement", &asset.ConfidentialityRequirement, patchRequest.ConfidentialityRequirement)
	applyChange(&changes, "Integrity Requirement", &asset.IntegrityRequirement, patchRequest.IntegrityRequirement)
	applyChange(&changes, "Availability Requirement", &asset.AvailabilityRequirement, patchRequest.AvailabilityRequirement)
	applyChange(&changes, "Modified Attack Vector", &asset.ModifiedAttackVector, patchRequest.ModifiedAttackVector)
	applyChange(&changes, "Modified Attack Complexity", &asset.ModifiedAttackComplexity, patchRequest.ModifiedAttackComplexity)
	applyChange(&changes, "Modified Privileges Required", &asset.ModifiedPrivilegesRequired, patchRequest.ModifiedPrivilegesRequired)
	applyChange(&changes, "Modified Scope", &asset.ModifiedScope, patchRequest.ModifiedScope)
	applyChange(&changes, "Modified UserInteraction", &asset.ModifiedUserInteraction, patchRequest.ModifiedUserInteraction)
	applyChange(&changes, "Modified Confidentiality", &asset.ModifiedConfidentiality, patchRequest.ModifiedConfidentiality)
	applyChange(&changes, "Modified Integrity", &asset.ModifiedIntegrity, patchRequest.ModifiedIntegrity)
	applyChange(&changes, "Modified Availability", &asset.ModifiedAvailability, patchRequest.ModifiedAvailability)

	if len(changes) > 0 {
		if err := a.assetService.UpdateAssetRequirements(reqCtx, asset, shared.GetSession(ctx).GetActorName(), strings.Join(changes, ", ")); err != nil {
			return fmt.Errorf("error updating requirements: %v", err)
		}
	}

	enableTicketRangeUpdated := false

	if patchRequest.TicketRangeCelExpression != nil {
		oldExpr := utils.SafeDereference(asset.TicketRangeCelExpression)
		if oldExpr != *patchRequest.TicketRangeCelExpression {
			if *patchRequest.TicketRangeCelExpression == "" {
				asset.TicketRangeCelExpression = nil
			} else {
				asset.TicketRangeCelExpression = patchRequest.TicketRangeCelExpression
			}
			enableTicketRangeUpdated = true
		}
	}

	syncTickets := enableTicketRangeUpdated || len(changes) > 0
	if syncTickets {
		//check if we have already created the labels in gitlab, if not create them
		// do NOT update the asset in the database yet, we do this after the ticket sync
		//we can't do this in the background task, because we need this before we save the asset
		if commonint.GitlabLabelsOutdated(asset) {
			err = a.thirdPartyIntegration.CreateLabels(reqCtx, asset)
			if err != nil {
				slog.Error("could not create labels in gitlab", "err", err)
			} else {
				commonint.MarkGitlabLabelsCreated(&asset)
			}
		}
	}

	if patchRequest.IsPublic != nil && *patchRequest.IsPublic {
		if !shared.GetProject(ctx).IsPublic {
			return echo.NewHTTPError(409, "project is not set to public")
		}
	}

	oldRetentionPolicy := asset.AssetVersionRetentionPolicy
	updated := transformer.ApplyAssetPatchRequestToModel(patchRequest, &asset)
	if asset.Name == "" || asset.Slug == "" {
		return echo.NewHTTPError(409, "assets with an empty name or an empty slug are not allowed").WithInternal(fmt.Errorf("assets with an empty name or an empty slug are not allowed"))
	}

	if updated || enableTicketRangeUpdated {
		err = a.assetRepository.Update(reqCtx, nil, &asset)
		if err != nil {
			return fmt.Errorf("error updating asset: %v", err)
		}
	}

	// after the update - the job reads the new thresholds from the database
	if syncTickets {
		events.NotifyAssetTicketSettingsChanged(reqCtx, a.broker, asset.ID)
	}

	if asset.AssetVersionRetentionPolicy != oldRetentionPolicy {
		if err := a.broker.Notify(reqCtx, nil, events.TopicPipelineDeleteOldAssetVersions, events.AssetPipelinePayload{AssetID: asset.ID}, nil); err != nil {
			slog.Error("could not enqueue asset version cleanup", "assetID", asset.ID, "err", err)
		}
	}

	members, err := services.FetchMembersOfAsset(ctx)
	if err != nil {
		return err
	}

	return ctx.JSON(200, transformer.AssetModelToDetailsWithSecretsDTO(asset, members))
}

func (a *AssetController) repositoryIDBelongsToOrg(ctx context.Context, repositoryID string, orgID uuid.UUID) bool {
	prefix, rest, found := strings.Cut(repositoryID, ":")
	if !found {
		return true
	}

	if prefix == "github" {
		installation, err := a.githubAppInstallationRepository.Read(ctx, nil, githubint.InstallationIDFromRepositoryID(repositoryID))
		return err == nil && installation.OrgID != nil && *installation.OrgID == orgID
	}

	if prefix != "gitlab" && prefix != "jira" && prefix != "redmine" {
		return true
	}

	integrationID, err := uuid.Parse(strings.Split(rest, ":")[0])
	if err != nil {
		return false
	}

	switch prefix {
	case "gitlab":
		integration, err := a.gitlabIntegrationRepository.Read(ctx, nil, integrationID)
		return err == nil && integration.OrgID == orgID
	case "jira":
		integration, err := a.jiraIntegrationRepository.Read(ctx, nil, integrationID)
		return err == nil && integration.OrgID == orgID
	default:
		integration, err := a.redmineIntegrationRepository.Read(ctx, nil, integrationID)
		return err == nil && integration.OrgID == orgID
	}
}

// @Summary Get asset config file
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param config-file path string true "Config file ID"
// @Produce text/plain
// @Success 200 {string} string "Config file content"
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/config-files/{config-file} [get]
func (a *AssetController) GetConfigFile(ctx shared.Context) error {
	organization := shared.GetOrg(ctx)
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	configID := ctx.Param("config-file")

	configContent, ok := asset.ConfigFiles[configID]
	if !ok { //if we have no config files in this asset we want to look in the corresponding project and then in the organization
		configContent, ok = project.ConfigFiles[configID]
		if !ok {
			configContent, ok = organization.ConfigFiles[configID]
			if !ok {
				return ctx.NoContent(404)
			}
			return ctx.String(200, configContent.(string))
		}
		return ctx.String(200, configContent.(string))
	}
	return ctx.String(200, configContent.(string))
}

// @Summary Update asset config file
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param config-file path string true "Config file ID"
// @Param body body string true "Config file content"
// @Produce text/plain
// @Success 200 {string} string "Updated config file content"
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/config-files/{config-file} [put]
func (a *AssetController) UpdateConfigFile(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)
	configID := ctx.Param("config-file")

	if configID == "" {
		return echo.NewHTTPError(400, "config file id is required")
	}

	// read the body as string
	body, err := io.ReadAll(ctx.Request().Body)
	if err != nil {
		return echo.NewHTTPError(400, "could not read request body").WithInternal(err)
	}
	configContent := string(body)

	if configID == dtos.DependencyProxyConfigFileID {
		if err := dtos.ValidateDependencyProxyConfigFile(body); err != nil {
			return echo.NewHTTPError(400, fmt.Sprintf("invalid dependency proxy config: %s", err.Error()))
		}
	}

	if asset.ConfigFiles == nil {
		asset.ConfigFiles = make(map[string]any)
	}

	if configContent == "" {
		// if the content is empty, we want to delete the config file
		delete(asset.ConfigFiles, configID)
	} else {
		asset.ConfigFiles[configID] = configContent
	}
	err = a.assetRepository.Update(ctx.Request().Context(), nil, &asset)
	if err != nil {
		return echo.NewHTTPError(500, "could not update config file").WithInternal(err)
	}
	if configID == dtos.DependencyProxyConfigFileID {
		events.PublishDependencyProxyConfigChanged(ctx.Request().Context(), a.broker, asset.ID)
	}

	return ctx.String(200, configContent)
}

// @Summary Get asset badge
// @Tags Assets
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param badge path string true "Badge type"
// @Produce image/svg+xml
// @Success 200 {string} string "SVG badge"
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/badges/{badge}/ [get]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/artifacts/{artifactName}/badges/{badge} [get]
// @Router /public/{assetID}/refs/{assetVersionSlug}/artifacts/{artifactName}/badges/{badge} [get]
func (a *AssetController) GetBadges(ctx shared.Context) error {
	reqCtx := ctx.Request().Context()

	badge := ctx.Param("badge")
	if badge == "" {
		return echo.NewHTTPError(400, "missing badge")
	}

	asset := shared.GetAsset(ctx)

	assetVersion, err := shared.MaybeGetAssetVersion(ctx)
	if err != nil {
		// get default asset version
		assetVersion, err = a.assetVersionRepository.GetDefaultAssetVersion(reqCtx, nil, asset.ID)
		if err != nil {
			slog.Error("Error getting default asset version", "error", err)
		}
	}
	artifactID := maybeArtifactID(ctx)

	svg := ""

	if badge == "cvss" {
		// Use the latest snapshot regardless of when the daily aggregation last ran —
		// a public badge should not go gray on days the daemon hasn't ticked yet.
		latest, err := a.artifactRiskHistoryRepository.GetLatestRiskHistory(reqCtx, nil, artifactID, assetVersion.ID)
		if err != nil {
			return err
		}
		svg = a.assetService.GetCVSSBadgeSVG(reqCtx, latest)

		if svg == "" {
			return echo.NewHTTPError(404, "badge not found")
		}
	} else {
		return echo.NewHTTPError(400, "invalid badge type")
	}

	ctx.Response().Header().Set(echo.HeaderContentType, "image/svg+xml")
	ctx.Response().Header().Set(echo.HeaderCacheControl, "no-cache, no-store")

	return ctx.String(200, svg)
}

// @Summary List asset members
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/members/ [get]
func (a *AssetController) Members(c shared.Context) error {
	members, err := services.FetchMembersOfAsset(c)
	if err != nil {
		return err
	}

	return c.JSON(200, members)
}

// @Summary Invite members to asset
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param body body dtos.AssetInviteToAssetRequest true "Request body"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/members/ [post]
func (a *AssetController) InviteMembers(c shared.Context) error {
	asset := shared.GetAsset(c)

	// get rbac
	rbac := shared.GetRBAC(c)

	var req dtos.AssetInviteToAssetRequest
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "unable to process request").WithInternal(err)
	}

	if err := dtos.V.Struct(req); err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("could not validate request: %s", err.Error()))
	}

	members, err := rbac.GetAllMembersOfProject(asset.ProjectID.String())
	if err != nil {
		return echo.NewHTTPError(500, "could not get members of asset").WithInternal(err)
	}
	invitations, err := projectInvitationIDs(rbac, asset.ProjectID.String())
	if err != nil {
		return err
	}

	session := shared.GetSession(c)
	for _, newMember := range req.Members {
		switch newMember.Type {
		case dtos.MemberTypeUser:
			if !utils.Contains(members, newMember.ID) {
				return echo.NewHTTPError(400, "user is not a member of the project")
			}
		case dtos.MemberTypeInvitation:
			if !utils.Contains(invitations, newMember.ID) {
				return echo.NewHTTPError(400, "invitation is not a member of the project")
			}
		}

		// log the invitation for audit
		slog.Info("adding member to asset",
			"addedBy", session.GetActorID(),
			"addedByType", string(session.GetSessionActorType()),
			"addedUser", newMember.ID,
			"addedUserType", string(newMember.Type),
			"assetID", asset.ID.String())

		if newMember.Type == dtos.MemberTypeInvitation {
			err = rbac.GrantInvitationRoleInAsset(c.Request().Context(), newMember.ID, shared.RoleMember, asset.ID.String())
		} else {
			err = rbac.GrantRoleInAsset(c.Request().Context(), shared.NewSession(newMember.ID, shared.SessionActorUser, nil, false), shared.RoleMember, asset.ID.String())
		}
		if err != nil {
			return err
		}
	}
	return c.NoContent(200)
}

// @Summary Remove member from asset
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param userID path string true "User ID"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/members/{userID}/ [delete]
func (a *AssetController) RemoveMember(c shared.Context) error {
	reqCtx := c.Request().Context()
	asset := shared.GetAsset(c)

	// get rbac
	rbac := shared.GetRBAC(c)

	userID := c.Param("userID")
	if userID == "" {
		return echo.NewHTTPError(400, "userID is required")
	}
	if err := ensureNotManagedViaTeamInAsset(rbac, userID, asset.ID.String()); err != nil {
		return err
	}
	if err := ensureRoleNotInheritedInAsset(rbac, userID, asset.ID.String(), ""); err != nil {
		return err
	}
	// Log the removal for audit
	session := shared.GetSession(c)
	slog.Info("removing member from asset",
		"removedBy", session.GetActorID(),
		"removedByType", string(session.GetSessionActorType()),
		"removedUser", userID,
		"assetID", asset.ID.String())

	// revoke admin and member role
	rbac.RevokeRoleInAsset(reqCtx, shared.NewSession(userID, shared.SessionActorUser, nil, false), shared.RoleAdmin, asset.ID.String())  // nolint:errcheck // we don't care if the user is not an admin
	rbac.RevokeRoleInAsset(reqCtx, shared.NewSession(userID, shared.SessionActorUser, nil, false), shared.RoleMember, asset.ID.String()) // nolint:errcheck // we don't care if the user is not a member

	return c.NoContent(200)
}

// @Summary Remove pending invitation from asset
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param invitationID path string true "Invitation ID"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/members/invitations/{invitationID}/ [delete]
func (a *AssetController) RemoveInvitation(c shared.Context) error {
	reqCtx := c.Request().Context()
	asset := shared.GetAsset(c)
	rbac := shared.GetRBAC(c)

	invitationID := c.Param("invitationID")
	if invitationID == "" {
		return echo.NewHTTPError(400, "invitationID is required")
	}

	session := shared.GetSession(c)
	slog.Info("removing invitation from asset",
		"removedBy", session.GetActorID(),
		"removedByType", string(session.GetSessionActorType()),
		"removedInvitation", invitationID,
		"assetID", asset.ID.String())

	rbac.RevokeInvitationRoleInAsset(reqCtx, invitationID, shared.RoleAdmin, asset.ID.String())  // nolint:errcheck // we don't care if the invitation is not an admin
	rbac.RevokeInvitationRoleInAsset(reqCtx, invitationID, shared.RoleMember, asset.ID.String()) // nolint:errcheck // we don't care if the invitation is not a member

	return c.NoContent(200)
}

// @Summary Change role of asset member
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param userID path string true "User ID"
// @Param body body dtos.AssetChangeRoleRequest true "Request body"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/members/{userID}/ [put]
func (a *AssetController) ChangeRole(c shared.Context) error {
	reqCtx := c.Request().Context()
	asset := shared.GetAsset(c)

	// get rbac
	rbac := shared.GetRBAC(c)

	var req dtos.AssetChangeRoleRequest

	userID := c.Param("userID")
	if userID == "" {
		return echo.NewHTTPError(400, "userID is required")
	}

	if err := ensureNotManagedViaTeamInAsset(rbac, userID, asset.ID.String()); err != nil {
		return err
	}

	session := shared.GetSession(c)
	if userID == session.GetActorID() {
		return echo.NewHTTPError(400, "cannot change your own role")
	}

	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "unable to process request").WithInternal(err)
	}

	if err := dtos.V.Struct(req); err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("could not validate request: %s", err.Error()))
	}

	// check if role is valid
	if role := req.Role; role != "admin" && role != "member" {
		return echo.NewHTTPError(400, "invalid role")
	}
	if err := ensureRoleNotInheritedInAsset(rbac, userID, asset.ID.String(), shared.Role(req.Role)); err != nil {
		return err
	}

	members, err := rbac.GetAllMembersOfProject(asset.ProjectID.String())
	if err != nil {
		return echo.NewHTTPError(500, "could not get members of project").WithInternal(err)
	}

	if !utils.Contains(members, userID) {
		return echo.NewHTTPError(400, "user is not a member of the project")
	}

	// log for audit
	slog.Info("changing role of member in asset",
		"changedBy", session.GetActorID(),
		"changedByType", string(session.GetSessionActorType()),
		"changedUser", userID,
		"assetID", asset.ID.String(),
		"newRole", req.Role)

	rbac.RevokeRoleInAsset(reqCtx, shared.NewSession(userID, shared.SessionActorUser, nil, false), shared.RoleAdmin, asset.ID.String())  // nolint:errcheck // we don't care if the user is not an admin
	rbac.RevokeRoleInAsset(reqCtx, shared.NewSession(userID, shared.SessionActorUser, nil, false), shared.RoleMember, asset.ID.String()) // nolint:errcheck // we don't care if the user is not a member

	if err := rbac.GrantRoleInAsset(reqCtx, shared.NewSession(userID, shared.SessionActorUser, nil, false), shared.Role(req.Role), asset.ID.String()); err != nil {
		return err
	}

	return c.NoContent(200)
}

// @Summary Change role of pending invitation in asset
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param invitationID path string true "Invitation ID"
// @Param body body dtos.AssetChangeRoleRequest true "Request body"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/members/invitations/{invitationID}/ [put]
func (a *AssetController) ChangeInvitationRole(c shared.Context) error {
	reqCtx := c.Request().Context()
	asset := shared.GetAsset(c)
	rbac := shared.GetRBAC(c)

	invitationID := c.Param("invitationID")
	if invitationID == "" {
		return echo.NewHTTPError(400, "invitationID is required")
	}

	role, err := bindMemberRoleRequest(c)
	if err != nil {
		return err
	}

	invitations, err := projectInvitationIDs(rbac, asset.ProjectID.String())
	if err != nil {
		return err
	}
	if !utils.Contains(invitations, invitationID) {
		return echo.NewHTTPError(400, "invitation is not a member of the project")
	}

	session := shared.GetSession(c)
	slog.Info("changing role of invitation in asset",
		"changedBy", session.GetActorID(),
		"changedByType", string(session.GetSessionActorType()),
		"changedInvitation", invitationID,
		"assetID", asset.ID.String(),
		"newRole", string(role))

	rbac.RevokeInvitationRoleInAsset(reqCtx, invitationID, shared.RoleAdmin, asset.ID.String())  // nolint:errcheck // we don't care if the invitation is not an admin
	rbac.RevokeInvitationRoleInAsset(reqCtx, invitationID, shared.RoleMember, asset.ID.String()) // nolint:errcheck // we don't care if the invitation is not a member

	if err := rbac.GrantInvitationRoleInAsset(reqCtx, invitationID, role, asset.ID.String()); err != nil {
		return err
	}

	return c.NoContent(200)
}

// @Summary Export asset
// @Description Exports the asset as an archive which can be imported into another DevGuard instance.
// @Tags Assets
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Produce application/x-tar
// @Success 200 {file} file "Export archive"
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/export [get]
func (a *AssetController) ExportAsset(ctx shared.Context) error {
	exportOptions := dtos.DataTransferExportOptions{
		EntityType: dtos.DataTransferEntityAsset,
		EntityID:   shared.GetAsset(ctx).GetID(),
	}

	ctx.Response().Header().Set(echo.HeaderContentType, "application/x-tar")
	ctx.Response().Header().Set(echo.HeaderContentDisposition, `attachment; filename="devguard-export.tar"`)

	err := a.dataTransferService.StartExport(ctx.Request().Context(), exportOptions, ctx.Response())
	if err != nil {
		ctx.Response().Header().Del(echo.HeaderContentDisposition)
		return echo.NewHTTPError(500, "asset export failed").WithInternal(err)
	}
	return nil
}
