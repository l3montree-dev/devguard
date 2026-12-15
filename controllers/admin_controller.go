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
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gosimple/slug"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events/listeners"
	"github.com/l3montree-dev/devguard/integrations/gitlabint"
	"github.com/l3montree-dev/devguard/monitoring"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// daemonCooldown is the minimum interval between two manual triggers of the same daemon.
const daemonCooldown = 5 * time.Minute

type daemonTriggerTimestamp struct {
	Time time.Time `json:"time"`
}

type AdminController struct {
	adminService    shared.AdminService
	adminRepository shared.AdminRepository

	logService shared.LogService

	assetService      shared.AssetService
	statisticsService shared.StatisticsService

	daemonRunner  shared.DaemonRunner
	configService shared.ConfigService

	gitlabOAuth2 map[string]*gitlabint.GitlabOauth2Config
}

func NewAdminController(
	daemonRunner shared.DaemonRunner,
	adminService shared.AdminService,
	adminRepository shared.AdminRepository,
	statisticsService shared.StatisticsService,
	assetService shared.AssetService,
	configService shared.ConfigService,
	logService shared.LogService,
	gitlabOAuth2 map[string]*gitlabint.GitlabOauth2Config,
) *AdminController {
	return &AdminController{
		daemonRunner:      daemonRunner,
		adminService:      adminService,
		adminRepository:   adminRepository,
		assetService:      assetService,
		statisticsService: statisticsService,
		configService:     configService,
		logService:        logService,
		gitlabOAuth2:      gitlabOAuth2,
	}
}

// @Summary Confirm admin credentials are accepted
// @Tags Admin
// @Security AdminSignedAuth
// @Success 200 {object} object{status=string}
// @Router /admin [get]
func (controller *AdminController) Ping(ctx shared.Context) error {
	return ctx.JSON(200, map[string]string{"status": "ok"})
}

// @Summary Get admins for all external organizations
// @Tags Admin
// @Security AdminSignedAuth
// @Success 200 {array} dtos.AdminsInOrg
// @Router /admin/external-orgs/ [get]
func (controller *AdminController) GetAdminsForExternalOrgs(ctx shared.Context) error {
	orgs, err := controller.adminRepository.GetAllExternalEntityOrganizations(ctx.Request().Context(), nil)
	if err != nil {
		return echo.NewHTTPError(500, "could not get external organizations")
	}

	adminClient := shared.GetAuthAdminClient(ctx)

	orgsWithAdmins := make([]dtos.AdminsInOrg, 0, len(orgs))
	for _, org := range orgs {
		if org.ExternalEntityProviderID == nil {
			return echo.NewHTTPError(500, "could not correctly fetch external organization")
		}
		admins, err := controller.adminService.GetAdminsForOrg(ctx.Request().Context(), org.ID, adminClient)
		if err != nil {
			return echo.NewHTTPError(500, "could not get admins for organization")
		}
		orgsWithAdmins = append(orgsWithAdmins, dtos.AdminsInOrg{
			Admins:     admins,
			ID:         org.ID,
			Slug:       org.Slug,
			InstanceID: *org.ExternalEntityProviderID,
		})
	}
	return ctx.JSON(200, orgsWithAdmins)
}

// @Summary Add an admin to an organization
// @Tags Admin
// @Security AdminSignedAuth
// @Param orgID path string true "Organization ID"
// @Param userMail path string true "User email"
// @Success 201
// @Router /admin/external-orgs/{orgID}/admins/{userMail}/ [put]
func (controller *AdminController) AddAdminToOrg(ctx shared.Context) error {
	orgID := ctx.Param("orgID")
	parsedOrgID, err := uuid.Parse(orgID)
	if err != nil {
		return echo.NewHTTPError(400, "invalid or missing organization id in path parameters")
	}

	user, err := extractMailFromRequest(ctx)
	if err != nil {
		return echo.NewHTTPError(400, "user is not a valid mail address")
	}

	authAdminClient := shared.GetAuthAdminClient(ctx)

	userID, err := controller.adminService.GetUserIDFromMail(ctx.Request().Context(), authAdminClient, user)
	if err != nil {
		switch {
		case errors.Is(err, dtos.ErrCouldNotFindUserWithMail):
			return echo.NewHTTPError(404, "could not find a user associated with this email")
		case errors.Is(err, dtos.ErrCouldNotFindDefinitiveUserWithMail):
			return echo.NewHTTPError(400, "could not find a definitive user associated with this email")
		default:
			return echo.NewHTTPError(500, "could not determine user based on email").WithInternal(err)
		}
	}

	err = controller.adminService.AddAdminToOrg(ctx.Request().Context(), parsedOrgID, userID)
	if err != nil {
		return echo.NewHTTPError(500, "could not add admin to organization").WithInternal(err)
	}
	return ctx.NoContent(201)
}

// @Summary Revoke admin role from a user in an organization
// @Tags Admin
// @Security AdminSignedAuth
// @Param orgID path string true "Organization ID"
// @Param userID path string true "User ID"
// @Success 204
// @Router /admin/external-orgs/{orgID}/admins/{userID}/ [delete]
func (controller *AdminController) RevokeAdmin(ctx shared.Context) error {
	orgID := ctx.Param("orgID")
	parsedOrgID, err := uuid.Parse(orgID)
	if err != nil {
		return echo.NewHTTPError(400, "invalid or missing organization id in path parameters")
	}

	userID := ctx.Param("userID")
	parsedUserID, err := uuid.Parse(userID)
	if err != nil {
		return echo.NewHTTPError(400, "invalid or missing user id in path parameters")
	}

	err = controller.adminService.RevokeAdminFromOrg(ctx.Request().Context(), parsedOrgID, parsedUserID)
	if err != nil {
		return echo.NewHTTPError(500, "could not revoke admin role from user")
	}
	return ctx.NoContent(204)
}

// @Summary Get information about an organization
// @Tags Admin
// @Security AdminSignedAuth
// @Param orgID path string true "Organization ID"
// @Success 200 {object} dtos.OrgInformation
// @Router /admin/organizations/{orgID}/ [get]
func (controller *AdminController) GetOrgInformation(ctx shared.Context) error {
	orgID := ctx.Param("orgID")
	orgIDParsed, err := uuid.Parse(orgID)
	if err != nil {
		return echo.NewHTTPError(400, "invalid or missing organization id in path parameters")
	}

	err = controller.adminService.CheckIfOrgExists(ctx.Request().Context(), orgIDParsed)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			return echo.NewHTTPError(404, "organization does not exist")
		}
		return echo.NewHTTPError(500, "could not get organization information")
	}

	ownerID, err := controller.adminService.GetOwnerForOrg(ctx.Request().Context(), orgIDParsed)
	if err != nil {
		return echo.NewHTTPError(500, "could not get owner of organization")
	}

	authAdminClient := shared.GetAuthAdminClient(ctx)

	email, err := controller.adminService.GetMailFromUserID(ctx.Request().Context(), authAdminClient, ownerID)
	if err != nil {
		return echo.NewHTTPError(500, "could not get email of the owner")
	}

	return ctx.JSON(200, dtos.OrgInformation{OwnerEmail: email})
}

// @Summary Get organizations where the user is owner
// @Tags Admin
// @Security AdminSignedAuth
// @Param userID path string true "User ID"
// @Success 200 {array} models.Org
// @Router /admin/users/{userID}/ [get]
func (controller *AdminController) GetUserInformation(ctx shared.Context) error {
	userID := ctx.Param("userID")
	parsedUserID, err := uuid.Parse(userID)
	if err != nil {
		return echo.NewHTTPError(400, "invalid or missing user id in path parameters")
	}

	var orgs []models.Org
	orgs, err = controller.adminService.GetOrgsWhereUserIsOwner(ctx.Request().Context(), parsedUserID)
	if err != nil {
		return echo.NewHTTPError(500, "could not get organizations for user").WithInternal(err)
	}
	return ctx.JSON(200, orgs)
}

// @Summary Update an asset's slug
// @Tags Admin
// @Security AdminSignedAuth
// @Param assetID path string true "Asset ID"
// @Param body body dtos.UpdateAssetRequest true "Request body"
// @Success 200
// @Router /admin/assets/{assetID}/ [patch]
func (controller *AdminController) UpdateAsset(ctx shared.Context) error {
	assetID := ctx.Param("assetID")
	parsedAssetID, err := uuid.Parse(assetID)
	if err != nil {
		return echo.NewHTTPError(400, "invalid or missing assetID url parameter")
	}

	var updateRequest dtos.UpdateAssetRequest
	err = ctx.Bind(&updateRequest)
	if err != nil {
		return echo.NewHTTPError(400, "could not parse request body")
	}
	if err := dtos.V.Struct(&updateRequest); err != nil {
		return echo.NewHTTPError(400, "could not parse request body").WithInternal(err)
	}

	if !slug.IsSlug(updateRequest.NewSlug) {
		return echo.NewHTTPError(400, "slug contains invalid characters")
	}

	err = controller.assetService.UpdateAssetSlug(ctx.Request().Context(), parsedAssetID, updateRequest.NewSlug)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			return echo.NewHTTPError(404, "asset does not exist")
		}
		return echo.NewHTTPError(500, "could not update asset slug").WithInternal(err)
	}
	return ctx.NoContent(200)
}

// @Summary Get instance usage statistics
// @Tags Admin
// @Security AdminSignedAuth
// @Success 200 {object} dtos.InstanceUsageStatistics
// @Router /admin/statistics/usage/ [get]
func (controller *AdminController) GetInstanceUsageStatistics(ctx shared.Context) error {
	authAdminClient := shared.GetAuthAdminClient(ctx)

	usageStatistics, err := controller.adminService.GetInstanceUsageStatistics(ctx.Request().Context(), nil, authAdminClient)
	if err != nil {
		return echo.NewHTTPError(500, "could not calculate instance statistics").WithInternal(err)
	}
	return ctx.JSON(200, usageStatistics)
}

// @Summary Get instance vulnerability statistics
// @Tags Admin
// @Security AdminSignedAuth
// @Param topCVEsLimit query int false "Limit of top CVEs to return"
// @Param topComponentsLimit query int false "Limit of top components to return"
// @Param topProjectsLimit query int false "Limit of top projects to return"
// @Success 200 {object} dtos.InstanceOverview
// @Router /admin/statistics/vulnerabilities/ [get]
func (controller *AdminController) GetInstanceVulnStatistics(ctx shared.Context) error {
	topCVEsLimit, topComponentsLimit, topProjectsLimit := evaluateInstanceStatisticsParams(ctx)

	instanceStatistics, err := controller.adminService.GetInstanceVulnStatistics(ctx.Request().Context(), topCVEsLimit, topComponentsLimit, topProjectsLimit)
	if err != nil {
		return echo.NewHTTPError(500, "could not get instance statistics").WithInternal(err)
	}
	return ctx.JSON(200, instanceStatistics)
}

// @Summary Get malicious packages across the instance
// @Tags Admin
// @Security AdminSignedAuth
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Success 200 {object} shared.Paged[dtos.MaliciousPackage]
// @Router /admin/statistics/malicious-packages/ [get]
func (controller *AdminController) GetInstanceMaliciousPackages(ctx shared.Context) error {
	packages, err := controller.adminService.GetInstanceMaliciousPackages(ctx.Request().Context(), shared.GetPageInfo(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get malicious packages").WithInternal(err)
	}
	return ctx.JSON(200, packages)
}

func evaluateInstanceStatisticsParams(ctx shared.Context) (topCVEsLimit, topComponentsLimit, topProjectsLimit int) {
	defaultValue := 5
	queryParams := []string{"topCVEsLimit", "topComponentsLimit", "topProjectsLimit"}
	queryValues := []int{}
	for _, paramName := range queryParams {
		if ctx.QueryParam(paramName) != "" {
			limit, err := strconv.Atoi(ctx.QueryParam(paramName))
			if err == nil {
				queryValues = append(queryValues, limit)
			} else {
				slog.Warn("invalid value for query param detected, using default value", "param", paramName)
				queryValues = append(queryValues, defaultValue)
			}
		} else {
			queryValues = append(queryValues, defaultValue)
		}
	}
	return queryValues[0], queryValues[1], queryValues[2]
}

// @Summary Update instance settings
// @Tags Admin
// @Security AdminSignedAuth
// @Param body body dtos.UpdateInstanceSettingsRequest true "Request body"
// @Success 200
// @Router /admin/settings/ [patch]
func (controller *AdminController) UpdateInstanceSettings(ctx shared.Context) error {
	var updateRequest dtos.UpdateInstanceSettingsRequest
	err := ctx.Bind(&updateRequest) // nosemgrep: bind-without-validate -- DisableOrgCreation is an optional pointer with no constraints
	if err != nil {
		return echo.NewHTTPError(400, "could not parse update request parameters")
	}

	instanceSettings, err := controller.configService.GetInstanceSettings(ctx.Request().Context())
	if err != nil {
		return echo.NewHTTPError(500, "could not get current instance settings state from config").WithInternal(err)
	}

	if updateRequest.DisableOrgCreation != nil {
		updateInstanceSettings := instanceSettings
		updateInstanceSettings.SingleOrganizationMode = *updateRequest.DisableOrgCreation
		err = controller.configService.SetJSONConfig(ctx.Request().Context(), "instanceSettings", updateInstanceSettings)
		if err != nil {
			return echo.NewHTTPError(500, "could not update instance settings config").WithInternal(err)
		}
	}
	return ctx.NoContent(200)
}

// @Summary Get instance settings
// @Tags Admin
// @Security AdminSignedAuth
// @Success 200 {object} shared.InstanceSettings
// @Router /admin/settings/ [get]
func (controller *AdminController) GetInstanceSettings(ctx shared.Context) error {
	instanceSettings, err := controller.configService.GetInstanceSettings(ctx.Request().Context())
	if err != nil {
		return echo.NewHTTPError(500, "could not get current instance settings state from config").WithInternal(err)
	}
	return ctx.JSON(200, instanceSettings)
}

// A missing setting is a valid, unconfigured state for a fresh instance, not an error.
// @Summary Get public instance settings
// @Tags Admin
// @Success 200 {object} dtos.InstanceSettings
// @Router /instance-settings [get]
func (controller *AdminController) InstanceSettingsPublic(ctx shared.Context) error {
	settings, err := controller.configService.GetInstanceSettings(ctx.Request().Context())
	if err != nil {
		return ctx.JSON(200, dtos.InstanceSettings{})
	}

	gitlabOAuthConfigs := make([]dtos.GitlabOauth2Config, 0, len(controller.gitlabOAuth2))
	for _, config := range controller.gitlabOAuth2 {
		gitlabOAuthConfigs = append(gitlabOAuthConfigs, dtos.GitlabOauth2Config{ProviderID: config.ProviderID, GitlabBaseURL: config.GitlabBaseURL})
	}

	return ctx.JSON(200, transformer.InstanceSettingsToDTO(settings, gitlabOAuthConfigs))
}

// checkCooldown reads the config DB for the last trigger time and returns an
// error message if the cooldown has not elapsed yet.
// Because the timestamp lives in the shared config DB table, this correctly
// prevents duplicate triggers across multiple API instances.
func (controller *AdminController) checkCooldown(ctx context.Context, configKey string) (ok bool, retryAfter time.Duration) {
	var ts daemonTriggerTimestamp
	err := controller.configService.GetJSONConfig(ctx, configKey, &ts)
	if err != nil {
		// No record yet → ok to proceed
		return true, 0
	}
	elapsed := time.Since(ts.Time)
	if elapsed < daemonCooldown {
		return false, daemonCooldown - elapsed
	}
	return true, 0
}

// markTriggered writes the current timestamp to the config DB so that other
// instances (and subsequent requests) respect the cooldown.
func (controller *AdminController) markTriggered(ctx context.Context, configKey string) {
	if err := controller.configService.SetJSONConfig(ctx, configKey, daemonTriggerTimestamp{Time: time.Now()}); err != nil {
		slog.Error("admin: failed to mark daemon triggered in config DB",
			"key", configKey, "err", err)
	}
}

// sseWriter wraps an http.ResponseWriter for Server-Sent Events.
type sseWriter struct {
	w       http.ResponseWriter
	flusher http.Flusher
}

func newSSEWriter(w http.ResponseWriter) *sseWriter {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // nginx
	w.WriteHeader(http.StatusOK)

	var flusher http.Flusher
	if f, ok := w.(http.Flusher); ok {
		flusher = f
	}
	return &sseWriter{w: w, flusher: flusher}
}

func (s *sseWriter) sendEvent(event, data string) {
	// (SSE frames are delimited by \n\n).
	safeData := strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(data)
	fmt.Fprintf(s.w, "event: %s\ndata: %s\n\n", event, safeData)
	if s.flusher != nil {
		s.flusher.Flush()
	}
}

func (s *sseWriter) sendLog(msg string) {
	s.sendEvent("log", msg)
}

func (s *sseWriter) sendDone() {
	s.sendEvent("done", `{"status":"completed"}`)
}

func (s *sseWriter) sendError(msg string) {
	// json.Marshal produces spec-compliant JSON, unlike %q which emits
	// Go-syntax escape sequences (\a, \v, \f) that are invalid in JSON.
	b, err := json.Marshal(map[string]string{"message": msg})
	if err != nil {
		// Fallback: send a static payload so the SSE stream still terminates cleanly.
		s.sendEvent("error", `{"message":"internal error"}`)
		return
	}
	s.sendEvent("error", string(b))
}

// TriggerOpenSourceInsights runs the open-source-insights daemon.
//
// @Summary Trigger the Open Source Insights daemon
// @Description Syncs open-source project metadata from deps.dev. Returns an SSE stream with log, done, and error events. Subject to a 5-minute cooldown (enforced across all API instances via the config DB).
// @Tags Admin Daemons
// @Security AdminSignedAuth
// @Produce text/event-stream
// @Success 200 {string} string "SSE stream (event: log | done | error)"
// @Failure 429 {object} echo.HTTPError "Cooldown not elapsed – try again later"
// @Router /admin/daemons/open-source-insights/trigger [post]
func (controller *AdminController) TriggerOpenSourceInsights(ctx shared.Context) error {
	return controller.runDaemonSSE(ctx, listeners.DaemonOpenSourceInsights, "Open Source Insights", func(sse *sseWriter) error {
		return controller.daemonRunner.UpdateOpenSourceInsightInformation(ctx.Request().Context())
	})
}

// TriggerVulnDB runs the VulnDB import daemon.
//
// @Summary Trigger the VulnDB import daemon
// @Description Runs an incremental VulnDB import from upstream diffs. Sets the vulndb.vulndb config timestamp at the start of processing. Returns an SSE stream with log, done, and error events. Subject to a 5-minute cooldown.
// @Tags Admin Daemons
// @Security AdminSignedAuth
// @Produce text/event-stream
// @Success 200 {string} string "SSE stream (event: log | done | error)"
// @Failure 429 {object} echo.HTTPError "Cooldown not elapsed – try again later"
// @Router /admin/daemons/vulndb/trigger [post]
func (controller *AdminController) TriggerVulnDB(ctx shared.Context) error {
	// The vulndb.vulndb timestamp is already set by markTriggered in
	// runDaemonSSE (before the handler runs), so no extra write needed here.
	return controller.runDaemonSSE(ctx, listeners.DaemonVulnDB, "VulnDB Import", func(sse *sseWriter) error {
		sse.sendLog("Running VulnDB import…")
		return controller.daemonRunner.UpdateVulnDB(ctx.Request().Context())
	})
}

// TriggerFixedVersions runs the fixed-versions daemon.
//
// @Summary Trigger the Fixed Versions daemon
// @Description Updates known fixed versions for tracked vulnerabilities. Returns an SSE stream with log, done, and error events. Subject to a 5-minute cooldown.
// @Tags Admin Daemons
// @Security AdminSignedAuth
// @Produce text/event-stream
// @Success 200 {string} string "SSE stream (event: log | done | error)"
// @Failure 429 {object} echo.HTTPError "Cooldown not elapsed – try again later"
// @Router /admin/daemons/fixed-versions/trigger [post]
func (controller *AdminController) TriggerFixedVersions(ctx shared.Context) error {
	return controller.runDaemonSSE(ctx, listeners.DaemonFixedVersions, "Fixed Versions", func(sse *sseWriter) error {
		return controller.daemonRunner.UpdateFixedVersions(ctx.Request().Context())
	})
}

// TriggerAssetPipelineAll runs the asset pipeline for every asset.
//
// @Summary Trigger the asset pipeline for all assets
// @Description Runs the full asset pipeline (scan, sync, risk calculation, statistics) for every asset on this instance. Returns an SSE stream with log, done, and error events. Subject to a 5-minute cooldown.
// @Tags Admin Daemons
// @Security AdminSignedAuth
// @Produce text/event-stream
// @Success 200 {string} string "SSE stream (event: log | done | error)"
// @Failure 429 {object} echo.HTTPError "Cooldown not elapsed – try again later"
// @Router /admin/daemons/asset-pipeline-all/trigger [post]
func (controller *AdminController) TriggerAssetPipelineAll(ctx shared.Context) error {
	return controller.runDaemonSSE(ctx, listeners.DaemonAssetPipelineAll, "Asset Pipeline (all)", func(sse *sseWriter) error {
		controller.daemonRunner.RunAssetPipeline(ctx.Request().Context(), true)
		return nil
	})
}

// TriggerAssetPipelineSingle runs the asset pipeline for a single asset.
//
// @Summary Trigger the asset pipeline for a single asset
// @Description Runs the full asset pipeline for one asset identified by its UUID. Returns an SSE stream with log, done, and error events. Subject to a 5-minute cooldown per asset.
// @Tags Admin Daemons
// @Security AdminSignedAuth
// @Accept json
// @Produce text/event-stream
// @Param body body object true "Request body" example({"assetId":"550e8400-e29b-41d4-a716-446655440000"})
// @Success 200 {string} string "SSE stream (event: log | done | error)"
// @Failure 400 {object} echo.HTTPError "Invalid or missing assetId"
// @Failure 429 {object} echo.HTTPError "Cooldown not elapsed – try again later"
// @Router /admin/daemons/asset-pipeline-single/trigger [post]
func (controller *AdminController) TriggerAssetPipelineSingle(ctx shared.Context) error {
	var req struct {
		AssetID string `json:"assetId" validate:"required"`
	}
	if err := ctx.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "invalid request body")
	}
	if err := dtos.V.Struct(&req); err != nil {
		return echo.NewHTTPError(400, "assetId is required").WithInternal(err)
	}
	assetID, err := uuid.Parse(req.AssetID)
	if err != nil {
		return echo.NewHTTPError(400, "assetId must be a valid UUID")
	}

	// Use "." as separator to stay consistent with the dotted-path configKey
	// convention (a ":" would be an anomalous character in the DB key).
	configKey := listeners.DaemonAssetPipelineSinglePrefix + assetID.String()
	return controller.runDaemonSSE(ctx, configKey, "Asset Pipeline ("+assetID.String()+")", func(sse *sseWriter) error {
		return controller.daemonRunner.RunDaemonPipelineForAsset(ctx.Request().Context(), assetID)
	})
}

// --------------------------------------------------------------------------
// Core SSE runner
// --------------------------------------------------------------------------

// runDaemonSSE is the shared helper that:
//  1. Checks the 5-minute cooldown via the config DB.
//  2. Marks the trigger in the config DB before processing starts.
//  3. Opens an SSE stream and executes fn synchronously, streaming logs.
//  4. Sends a done or error event when finished.
//
// configKey is the config DB key used for cooldown tracking.
func (controller *AdminController) runDaemonSSE(
	ctx shared.Context,
	configKey string,
	label string,
	fn func(sse *sseWriter) error,
) error {
	session := shared.GetSession(ctx)
	ownerID, ownerType := session.GetActorID(), session.GetSessionActorType()

	// ---- cooldown check (multi-instance safe via config DB) ----
	ok, retryAfter := controller.checkCooldown(ctx.Request().Context(), configKey)
	if !ok {
		secs := int(retryAfter.Seconds()) + 1
		return echo.NewHTTPError(429, fmt.Sprintf(
			"%s was triggered recently. Please try again in %d seconds.", label, secs,
		))
	}

	// Mark triggered NOW (before processing) so parallel requests / other
	// instances see the cooldown immediately.
	controller.markTriggered(ctx.Request().Context(), configKey)

	slog.Info("admin: triggering daemon via SSE", "key", configKey, "actor", ownerID, "actorType", string(ownerType))

	// ---- open SSE stream ----
	sse := newSSEWriter(ctx.Response().Writer)
	sse.sendLog(fmt.Sprintf("Starting %s…", label))

	// Run synchronously inside the HTTP handler so the SSE stream stays open.
	func() {
		defer monitoring.RecoverPanicAndSaveInErrorLog(ctx.Request().Context(), nil, monitoring.AlertContext{}, "admin: panic in "+configKey)
		if err := fn(sse); err != nil {
			slog.Error("admin: daemon failed", "key", configKey, "actor", ownerID, "actorType", string(ownerType), "err", err)
			sse.sendError(err.Error())
			return
		}
		slog.Info("admin: daemon completed", "key", configKey, "actor", ownerID, "actorType", string(ownerType))
		sse.sendDone()
	}()

	// The response is already committed (SSE headers + body sent).
	// Return nil so Echo does not try to write again.
	return nil
}

func extractMailFromRequest(ctx shared.Context) (string, error) {
	userID, err := shared.GetURLDecodedParam(ctx, "userMail")
	if err != nil {
		return "", err
	}

	if !utils.IsEmail(userID) {
		return "", fmt.Errorf("mail is invalid")
	}
	return userID, nil
}

// @Summary Get logs
// @Tags Admin
// @Security AdminSignedAuth
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Search term"
// @Param sort query string false "Sort query, e.g. sort[createdAt]=desc"
// @Param filterQuery query string false "Filter query, e.g. filterQuery[logs.log_level][is]=error"
// @Success 200 {object} shared.Paged[dtos.Log]
// @Router /admin/logs/ [get]
func (controller *AdminController) GetLogs(ctx shared.Context) error {

	logs, err := controller.logService.ListPaged(ctx, nil, nil, nil, nil, shared.GetPageInfo(ctx), ctx.QueryParam("search"), shared.GetFilterQuery(ctx), shared.GetSortQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get logs").WithInternal(err)
	}
	return ctx.JSON(200, logs)
}
