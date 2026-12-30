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
	"fmt"
	"log/slog"
	neturl "net/url"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
)

type ExternalReferenceController struct {
	assetVersionRepository      shared.AssetVersionRepository
	externalReferenceRepository shared.ExternalReferenceRepository
	artifactRepository          shared.ArtifactRepository
	shared.ScanService
	broker events.Broker
}

func NewExternalReferenceController(
	assetVersionRepository shared.AssetVersionRepository,
	externalReferenceRepository shared.ExternalReferenceRepository,
	artifactRepository shared.ArtifactRepository,
	scanService shared.ScanService,
	broker events.Broker,
) *ExternalReferenceController {
	return &ExternalReferenceController{
		assetVersionRepository:      assetVersionRepository,
		externalReferenceRepository: externalReferenceRepository,
		artifactRepository:          artifactRepository,
		ScanService:                 scanService,
		broker:                      broker,
	}
}

// @Summary List external references for an asset
// @Tags ExternalReferences
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200 {array} dtos.ExternalReference
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/external-references [get]
func (c *ExternalReferenceController) List(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)

	pageInfo := shared.GetPageInfo(ctx)
	search := ctx.QueryParam("search")
	filterQuery := shared.GetFilterQuery(ctx)
	sortQuery := shared.GetSortQuery(ctx)

	pagedRefs, err := c.externalReferenceRepository.FindByAssetIDWithVexRuleCountPaged(ctx.Request().Context(), nil, asset.ID, pageInfo, search, filterQuery, sortQuery)
	if err != nil {
		slog.Error("failed to list external references", "error", err)
		return echo.NewHTTPError(500, "failed to list external references").WithInternal(err)
	}
	return ctx.JSON(200, pagedRefs)
}

// @Summary Create an external reference
// @Tags ExternalReferences
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param request body dtos.CreateExternalReferenceRequest true "Create request"
// @Success 201 {object} dtos.ExternalReference
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/external-references [post]
func (c *ExternalReferenceController) Create(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)

	var req dtos.CreateExternalReferenceRequest
	if err := ctx.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "unable to process request").WithInternal(err)
	}

	// validate
	if err := dtos.V.Struct(req); err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("could not validate request: %s", err.Error()))
	}

	reqCtx := ctx.Request().Context()
	documents, valid, invalid := c.FetchVexFromUpstream(reqCtx, asset.ID, []string{req.URL})
	if len(valid) == 0 {
		reason := "could not detect the VEX format of the url"
		if len(invalid) > 0 && invalid[0].Error != nil {
			reason = *invalid[0].Error
		}
		return echo.NewHTTPError(400, fmt.Sprintf("could not import the VEX document: %s", reason))
	}

	ref := valid[0]

	tx := c.artifactRepository.Begin(reqCtx)
	defer tx.Rollback()

	if err := c.externalReferenceRepository.Create(reqCtx, tx, shared.GetOrg(ctx).ID, asset.ProjectID, &ref); err != nil {
		slog.Error("failed to create external reference", "error", err)
		return echo.NewHTTPError(500, "failed to create external reference").WithInternal(err)
	}

	ruleCount, err := c.IngestVEXDocuments(reqCtx, tx, shared.GetOrg(ctx).ID, asset, documents)
	if err != nil {
		slog.Error("could not ingest the rules of the external reference", "err", err, "assetID", asset.ID, "url", ref.URL)
		return echo.NewHTTPError(500, "could not ingest the rules of the external reference").WithInternal(err)
	}

	if commitResult := tx.Commit(); commitResult.Error != nil {
		slog.Error("could not commit the external reference", "err", commitResult.Error, "assetID", asset.ID)
		return echo.NewHTTPError(500, "could not persist the external reference").WithInternal(commitResult.Error)
	}

	return ctx.JSON(201, dtos.ExternalReference{
		AssetID:      ref.AssetID.String(),
		URL:          ref.URL,
		Type:         ref.Type,
		VexRuleCount: ruleCount,
	})
}

func (c *ExternalReferenceController) syncArtifact(reqCtx context.Context, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, artifact models.Artifact, ownerID string, userAgent string) error {
	tx := c.artifactRepository.Begin(reqCtx)
	defer tx.Rollback()

	_, opened, err := c.SyncArtifactUpstreamSBOMSources(reqCtx, tx, org, project, asset, assetVersion, artifact, ownerID, &userAgent)
	if err != nil {
		tx.Rollback()
		slog.Error("could not scan sbom after syncing external sources", "err", err, "artifact", artifact.ArtifactName)
		return echo.NewHTTPError(500, "could not scan sbom after syncing external sources").WithInternal(err)
	}

	if commitResult := tx.Commit(); commitResult.Error != nil {
		slog.Error("could not commit transaction after syncing external sources", "err", commitResult.Error, "artifact", artifact.ArtifactName)
		return echo.NewHTTPError(500, "could not persist scan results after syncing external sources").WithInternal(commitResult.Error)
	}

	artifactEvent := events.ArtifactPayload{AssetID: assetVersion.AssetID, AssetVersionName: assetVersion.Name, ArtifactName: artifact.ArtifactName, UserAgent: userAgent}
	events.NotifySBOMCreatedWithVulns(reqCtx, c.broker, artifactEvent, utils.Map(opened, func(v models.DependencyVuln) uuid.UUID { return v.CalculateHash() }))
	return nil
}

// syncVEXSources fetches all VEX external references of the asset and ingests the resulting rules
// in its own transaction.
func (c *ExternalReferenceController) syncVEXSources(reqCtx context.Context, organizationID uuid.UUID, asset models.Asset) error {
	refs, err := c.externalReferenceRepository.FindByAssetID(reqCtx, nil, asset.ID)
	if err != nil {
		slog.Error("could not fetch external references for asset", "err", err, "assetID", asset.ID)
		return echo.NewHTTPError(500, "could not fetch external references for asset").WithInternal(err)
	}
	if len(refs) == 0 {
		return nil
	}

	documents, valid, invalid := c.FetchVexFromUpstream(reqCtx, asset.ID, utils.Map(refs, func(el models.ExternalReference) string {
		return el.URL
	}))

	tx := c.artifactRepository.Begin(reqCtx)
	defer tx.Rollback()

	if err := c.externalReferenceRepository.SaveFetched(reqCtx, tx, organizationID, asset.ProjectID, valid, invalid); err != nil {
		slog.Error("could not store vex external reference", "err", err, "assetID", asset.ID)
	}

	if _, err := c.IngestVEXDocuments(reqCtx, tx, organizationID, asset, documents); err != nil {
		tx.Rollback()
		slog.Error("could not sync vex external references", "err", err, "assetID", asset.ID)
		return echo.NewHTTPError(500, "could not sync vex external references").WithInternal(err)
	}

	if commitResult := tx.Commit(); commitResult.Error != nil {
		slog.Error("could not commit transaction after syncing vex external references", "err", commitResult.Error, "assetID", asset.ID)
		return echo.NewHTTPError(500, "could not persist vex external reference sync").WithInternal(commitResult.Error)
	}

	return nil
}

// @Summary Sync external sources for all artifacts of an asset version
// @Tags ExternalReferences
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/external-references/sync [post]
func (c *ExternalReferenceController) Sync(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)
	org := shared.GetOrg(ctx)
	project := shared.GetProject(ctx)
	ownerID := shared.GetSession(ctx).GetActorName()
	userAgent := ctx.Request().UserAgent()
	if err := c.syncVEXSources(ctx.Request().Context(), org.ID, asset); err != nil {
		return err
	}

	assetVersions, err := c.assetVersionRepository.GetAssetVersionsByAssetIDWithArtifacts(ctx.Request().Context(), nil, asset.ID)
	if err != nil {
		slog.Error("could not get asset versions for asset", "err", err)
		return echo.NewHTTPError(500, "could not get asset versions for asset").WithInternal(err)
	}
	for _, assetVersion := range assetVersions {
		for _, artifact := range assetVersion.Artifacts {
			if err := c.syncArtifact(ctx.Request().Context(), org, project, asset, assetVersion, artifact, ownerID, userAgent); err != nil {
				return err
			}
		}
	}

	return ctx.NoContent(200)
}

// @Summary Sync external sources for a single artifact
// @Tags ExternalReferences
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param artifactName path string true "Artifact name"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/artifacts/{artifactName}/sync-external-sources [post]
func (c *ExternalReferenceController) SyncArtifact(ctx shared.Context) error {
	if err := c.syncArtifact(ctx.Request().Context(), shared.GetOrg(ctx), shared.GetProject(ctx), shared.GetAsset(ctx), shared.GetAssetVersion(ctx), shared.GetArtifact(ctx), shared.GetSession(ctx).GetActorName(), ctx.Request().UserAgent()); err != nil {
		return err
	}
	return ctx.NoContent(200)
}

// @Summary Delete an external reference by URL
// @Tags ExternalReferences
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param url path string true "URL-encoded external reference URL"
// @Success 204
// @Failure 404 "External reference not found"
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/external-references/{url} [delete]
func (c *ExternalReferenceController) Delete(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)

	encodedURL := ctx.Param("url")
	url, err := neturl.QueryUnescape(encodedURL)
	if err != nil {
		return echo.NewHTTPError(400, "invalid url path parameter").WithInternal(err)
	}

	reqCtx := ctx.Request().Context()
	tx := c.artifactRepository.Begin(reqCtx)
	defer tx.Rollback()

	// the reference no longer lists any statement
	if _, err := c.IngestVEXDocuments(reqCtx, tx, shared.GetOrg(ctx).ID, asset, map[string][]schemas.VEXStatement{url: nil}); err != nil {
		return echo.NewHTTPError(500, "failed to delete the VEX rules of the external reference").WithInternal(err)
	}
	if err := c.externalReferenceRepository.DeleteByURL(reqCtx, tx, asset.ID, url); err != nil {
		if shared.IsNotFound(err) {
			return echo.NewHTTPError(404, "external reference not found")
		}
		slog.Error("failed to delete external reference", "error", err)
		return echo.NewHTTPError(500, "failed to delete external reference").WithInternal(err)
	}
	if err := tx.Commit().Error; err != nil {
		return echo.NewHTTPError(500, "failed to commit the deletion of the external reference").WithInternal(err)
	}

	return ctx.NoContent(204)
}
