package controllers

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/vulndb"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
)

type DependencyVulnController struct {
	dependencyVulnRepository shared.DependencyVulnRepository
	dependencyVulnService    shared.DependencyVulnService
	artifactRepository       shared.ArtifactRepository
	vulnEventRepository      shared.VulnEventRepository
	cveRepository            shared.CveRepository
	broker                   events.Broker
}

func NewDependencyVulnController(dependencyVulnRepository shared.DependencyVulnRepository, dependencyVulnService shared.DependencyVulnService, artifactRepository shared.ArtifactRepository, vulnEventRepository shared.VulnEventRepository, broker events.Broker, cveRepository shared.CveRepository) *DependencyVulnController {
	return &DependencyVulnController{
		dependencyVulnRepository: dependencyVulnRepository,
		dependencyVulnService:    dependencyVulnService,
		artifactRepository:       artifactRepository,
		vulnEventRepository:      vulnEventRepository,
		broker:                   broker,
		cveRepository:            cveRepository,
	}
}

// @Summary Search the dependency vulnerabilities of the labeled artifacts in an organization
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param cve query string false "Only the occurrences of this CVE"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id or an alias of it"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[state]=asc, sortable: cveID, artifactName, contact, state"
// @Success 200 {object} shared.Paged[dtos.DependencyVulnInArtifact]
// @Router /organizations/{organization}/dependency-vulns/ [get]
func (controller *DependencyVulnController) ListByOrgPaged(ctx shared.Context) error {
	return controller.searchDependencyVulns(ctx, nil, nil)
}

// @Summary Search the dependency vulnerabilities of the labeled artifacts in a project
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param cve query string false "Only the occurrences of this CVE"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id or an alias of it"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[state]=asc, sortable: cveID, artifactName, contact, state"
// @Success 200 {object} shared.Paged[dtos.DependencyVulnInArtifact]
// @Router /organizations/{organization}/projects/{projectSlug}/dependency-vulns/ [get]
func (controller *DependencyVulnController) ListByProjectPaged(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return controller.searchDependencyVulns(ctx, &project.ID, nil)
}

// @Summary Search the dependency vulnerabilities of the labeled artifacts in an asset
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param cve query string false "Only the occurrences of this CVE"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id or an alias of it"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[state]=asc, sortable: cveID, artifactName, contact, state"
// @Success 200 {object} shared.Paged[dtos.DependencyVulnInArtifact]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/dependency-vulns/ [get]
func (controller *DependencyVulnController) ListByAssetPaged(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return controller.searchDependencyVulns(ctx, &project.ID, &asset.ID)
}

// @Summary Search the CVEs of the labeled artifacts in an organization
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id or an alias of it"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: key, total, maxRisk, maxCvss"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/dependency-vulns/cves/ [get]
func (controller *DependencyVulnController) ListCVEsByOrgPaged(ctx shared.Context) error {
	return controller.searchDependencyVulnCVEs(ctx, nil, nil)
}

// @Summary Search the CVEs of the labeled artifacts in a project
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id or an alias of it"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: key, total, maxRisk, maxCvss"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/dependency-vulns/cves/ [get]
func (controller *DependencyVulnController) ListCVEsByProjectPaged(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return controller.searchDependencyVulnCVEs(ctx, &project.ID, nil)
}

// @Summary Search the CVEs of the labeled artifacts in an asset
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id or an alias of it"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: key, total, maxRisk, maxCvss"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/dependency-vulns/cves/ [get]
func (controller *DependencyVulnController) ListCVEsByAssetPaged(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return controller.searchDependencyVulnCVEs(ctx, &project.ID, &asset.ID)
}

func (controller *DependencyVulnController) searchDependencyVulnCVEs(ctx shared.Context, projectID, assetID *uuid.UUID) error {
	pageInfo := shared.GetPageInfo(ctx)
	artifactIDs, err := controller.artifactRepository.GetArtifactIDsByLabels(ctx.Request().Context(), nil, shared.GetOrg(ctx).ID, projectID, assetID, shared.GetLabelsQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get artifacts by labels").WithInternal(err)
	}
	if len(artifactIDs) == 0 {
		return ctx.JSON(200, shared.NewPaged(pageInfo, 0, []dtos.Group{}))
	}

	cves, err := controller.dependencyVulnRepository.SearchDependencyVulnCVEsByArtifacts(ctx.Request().Context(), nil, artifactIDs, pageInfo, strings.TrimSpace(ctx.QueryParam("search")), shared.GetSortQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not search the CVEs").WithInternal(err)
	}
	return ctx.JSON(200, cves)
}

func (controller *DependencyVulnController) searchDependencyVulns(ctx shared.Context, projectID, assetID *uuid.UUID) error {
	org := shared.GetOrg(ctx)
	pageInfo := shared.GetPageInfo(ctx)
	search := strings.TrimSpace(ctx.QueryParam("search"))

	artifactIDs, err := controller.artifactRepository.GetArtifactIDsByLabels(ctx.Request().Context(), nil, org.ID, projectID, assetID, shared.GetLabelsQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get artifacts by labels").WithInternal(err)
	}
	if len(artifactIDs) == 0 {
		return ctx.JSON(200, shared.NewPaged(pageInfo, 0, []dtos.DependencyVulnInArtifact{}))
	}

	vulns, err := controller.dependencyVulnRepository.SearchDependencyVulnsByArtifacts(ctx.Request().Context(), nil, artifactIDs, ctx.QueryParam("cve"), pageInfo, search, shared.GetSortQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not search dependency vulns").WithInternal(err)
	}
	return ctx.JSON(200, vulns)
}

// @Summary List dependency vulnerabilities
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Search term, CVE id or alias, description or purl"
// @Success 200 {object} shared.Paged[dtos.DetailedDependencyVuln]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/dependency-vulns [get]
func (controller *DependencyVulnController) ListPaged(ctx shared.Context) error {
	dependencyVulns, err := controller.dependencyVulnRepository.GetDependencyVulnsByAssetVersionPagedAndFlat(ctx.Request().Context(), nil, shared.GetAssetVersion(ctx).ID, shared.GetPageInfo(ctx), strings.TrimSpace(ctx.QueryParam("search")), shared.GetFilterQuery(ctx), shared.GetSortQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get dependencyVulns").WithInternal(err)
	}
	return ctx.JSON(200, shared.NewPaged(dependencyVulns.PageInfo, dependencyVulns.Total, utils.Map(dependencyVulns.Data, transformer.DependencyVulnToDetailedDTO)))
}

// @Summary List the packages with dependency vulnerabilities
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param page query int false "Page number of the packages"
// @Param pageSize query int false "Packages per page"
// @Param search query string false "Search term, CVE id or alias, description or purl"
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: key, total, maxRisk, maxCvss"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/dependency-vulns/packages [get]
func (controller *DependencyVulnController) ListPackages(ctx shared.Context) error {
	packages, err := controller.dependencyVulnRepository.GetPackagesByAssetVersionPaged(ctx.Request().Context(), nil, shared.GetAssetVersion(ctx).ID, shared.GetPageInfo(ctx), strings.TrimSpace(ctx.QueryParam("search")), shared.GetFilterQuery(ctx), shared.GetSortQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get the packages of the dependency vulns").WithInternal(err)
	}
	return ctx.JSON(200, packages)
}

// @Summary List the dependency vulnerabilities of a package grouped by CVE
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param package query string true "Package purl"
// @Param page query int false "Page number of the CVEs"
// @Param pageSize query int false "CVEs per page"
// @Param search query string false "Search term, CVE id or alias, description or purl"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.DependencyVuln]]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/dependency-vulns/packages/vulns [get]
func (controller *DependencyVulnController) ListByPackage(ctx shared.Context) error {
	groups, err := controller.dependencyVulnRepository.GetByPackageAndAssetVersionPaged(ctx.Request().Context(), nil, shared.GetAssetVersion(ctx).ID, ctx.QueryParam("package"), shared.GetPageInfo(ctx), strings.TrimSpace(ctx.QueryParam("search")), shared.GetFilterQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get the dependency vulns of the package").WithInternal(err)
	}
	return ctx.JSON(200, shared.NewPaged(groups.PageInfo, groups.Total, dtos.MapGroupItems(groups.Data, transformer.DependencyVulnToDTO)))
}

// @Summary Mitigate a dependency vulnerability
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param dependencyVulnID path string true "Vulnerability ID"
// @Param body body object{comment=string} true "Request body"
// @Success 200 {object} dtos.DetailedDependencyVuln
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/dependency-vulns/{dependencyVulnID}/mitigate [post]
func (controller *DependencyVulnController) Mitigate(ctx shared.Context) error {
	type justification struct {
		Comment string `json:"comment" validate:"required,max=2000"`
	}

	var j justification

	err := ctx.Bind(&j)
	if err != nil {
		slog.Error("could not bind justification", "err", err)
	}
	if err := dtos.V.Struct(&j); err != nil {
		return echo.NewHTTPError(400, "comment is required").WithInternal(err)
	}

	dependencyVulnID, _, err := shared.GetVulnID(ctx)
	if err != nil {
		return echo.NewHTTPError(400, "invalid dependencyVuln id")
	}

	thirdPartyIntegrations := shared.GetThirdPartyIntegration(ctx)
	userAgent := ctx.Request().UserAgent()
	if err = thirdPartyIntegrations.HandleEvent(ctx.Request().Context(), shared.ManualMitigateEvent{
		Ctx:           ctx,
		Justification: j.Comment,
	}, &userAgent); err != nil {
		if shared.IsNotFound(err) {
			return echo.NewHTTPError(404, "could not find dependencyVuln")
		}
		return echo.NewHTTPError(500, "could not mitigate dependencyVuln").WithInternal(err)
	}

	// fetch the dependencyVuln again from the database. We do not know anything what might have changed. The third party integrations might have changed the state of the dependency_vuln.
	dependencyVuln, err := controller.dependencyVulnRepository.Read(ctx.Request().Context(), nil, dependencyVulnID)
	if err != nil {
		return echo.NewHTTPError(404, "could not find dependencyVuln")
	}

	return ctx.JSON(200, transformer.DependencyVulnToDetailedDTO(dependencyVuln))
}

// @Summary Get dependency vulnerability details
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param dependencyVulnID path string true "Vulnerability ID"
// @Success 200 {object} dtos.DetailedDependencyVulnWithRelations
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/dependency-vulns/{dependencyVulnID} [get]
func (controller *DependencyVulnController) Read(ctx shared.Context) error {
	dependencyVulnID, _, err := shared.GetVulnID(ctx)
	if err != nil {
		return echo.NewHTTPError(400, "invalid dependencyVuln id")
	}
	asset := shared.GetAsset(ctx)

	dependencyVuln, err := controller.dependencyVulnRepository.Read(ctx.Request().Context(), nil, dependencyVulnID)
	if err != nil {
		return echo.NewHTTPError(404, "could not find dependencyVuln")
	}

	related, err := controller.cveRepository.GetAllRelatedCVEsForCVE(ctx.Request().Context(), nil, dependencyVuln.CVEID)
	if err != nil {
		return echo.NewHTTPError(500, "could not get advisories for dependency vuln").WithInternal(err)
	}
	// convert the related CVEs to DTOs
	relatedDTOs := map[dtos.RelationshipType][]dtos.CVE{}
	for relationshipType, cves := range related {
		relatedDTOs[relationshipType] = utils.Map(cves, func(cve models.CVE) dtos.CVE {
			return transformer.CVEToDTO(cve)
		})
	}

	risk, vector := vulndb.RiskCalculation(dependencyVuln.CVE, asset.Environmental)
	if dependencyVuln.CVE != nil {
		dependencyVuln.CVE.Risk = risk
		dependencyVuln.CVE.Vector = vector
	}

	return ctx.JSON(200, dtos.DetailedDependencyVulnWithRelations{
		DetailedDependencyVuln: transformer.DependencyVulnToDetailedDTO(dependencyVuln),
		Related:                relatedDTOs,
	})
}

// @Summary Get hints for a dependency vulnerability
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param dependencyVulnID path string true "Vulnerability ID"
// @Success 200 {object} object
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/dependency-vulns/{dependencyVulnID}/hints [get]
func (controller *DependencyVulnController) Hints(ctx shared.Context) error {
	//if enabled in org settings we also want to send hints
	org := shared.GetOrg(ctx)

	dependencyVulnID, _, err := shared.GetVulnID(ctx)
	if err != nil {
		return echo.NewHTTPError(400, "invalid dependencyVuln id")
	}

	dependencyVuln, err := controller.dependencyVulnRepository.Read(ctx.Request().Context(), nil, dependencyVulnID)
	if err != nil {
		return echo.NewHTTPError(404, "could not find dependencyVuln")
	}

	hints, err := controller.dependencyVulnRepository.GetHintsInOrganizationForVuln(ctx.Request().Context(), nil, org.ID, dependencyVuln.ComponentPurl, dependencyVuln.CVEID)
	if err != nil {
		return err
	}
	return ctx.JSON(200, hints)
}

// @Summary Create vulnerability event
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param dependencyVulnID path string true "Vulnerability ID"
// @Param body body dtos.CreateEventRequest true "Request body"
// @Success 200 {object} dtos.DetailedDependencyVuln
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/dependency-vulns/{dependencyVulnID} [post]
func (controller *DependencyVulnController) CreateEvent(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)
	assetVersion := shared.GetAssetVersion(ctx)
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	dependencyVulnID, _, err := shared.GetVulnID(ctx)
	if err != nil {
		return echo.NewHTTPError(400, "invalid dependencyVuln id")
	}

	dependencyVuln, err := controller.dependencyVulnRepository.Read(ctx.Request().Context(), nil, dependencyVulnID)
	if err != nil {
		return echo.NewHTTPError(404, "could not find dependencyVuln")
	}
	ownerID := shared.GetSession(ctx).GetActorName()

	//check the last event which is not a rawRiskAssessmentUpdated event. If it was created by a VEX rule, we cannot create a new event.
	vulnEvents := dependencyVuln.Events
	for i := len(vulnEvents) - 1; i >= 0; i-- {
		event := vulnEvents[i]
		if event.Type == dtos.EventTypeRawRiskAssessmentUpdated {
			continue
		} else if event.CreatedByVexRule && event.Type != dtos.EventTypeReopened {
			return echo.NewHTTPError(400, "cannot create a new event. The last event was created by a VEX rule. Please create a new event of type 'rawRiskAssessmentUpdated' to override the risk assessment created by the VEX rule.")
		}
		break
	}

	var status dtos.CreateEventRequest
	err = json.NewDecoder(ctx.Request().Body).Decode(&status)
	if err != nil {
		return echo.NewHTTPError(400, "invalid payload").WithInternal(err)
	}

	if err := dtos.V.Struct(status); err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("could not validate request: %s", err.Error()))
	}

	statusType := status.StatusType
	err = models.CheckStatusType(statusType)
	if err != nil {
		return echo.NewHTTPError(400, "invalid status type")
	}
	justification := status.Justification
	mechanicalJustification := status.MechanicalJustification

	userAgent := ctx.Request().UserAgent()
	ev, err := controller.dependencyVulnService.CreateVulnEventAndApply(ctx.Request().Context(), nil, asset.ID, ownerID, &dependencyVuln, dtos.VulnEventType(statusType), justification, mechanicalJustification, assetVersion.Name, &userAgent)
	if err != nil {
		return err
	}

	//update risk history if the risk has changed
	eventType := dtos.VulnEventType(statusType)

	events.NotifyVulnEventCreated(ctx.Request().Context(), controller.broker, asset.ID, eventType)

	err = thirdPartyIntegration.HandleEvent(ctx.Request().Context(), shared.VulnEvent{
		Ctx:   ctx,
		Event: ev,
	}, &userAgent)
	// we do not want the transaction to be rolled back if the third party integration fails
	if err != nil {
		// just log the error
		slog.Error("could not handle event", "err", err)
	}

	/* 	if err != nil {
		return echo.NewHTTPError(500, "could not create dependencyVuln event").WithInternal(err)
	} */

	return ctx.JSON(200, transformer.DependencyVulnToDetailedDTO(dependencyVuln))
}

// @Summary Batch create vulnerability events
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param body body dtos.BatchDependencyVulnStatusRequest true "Request body"
// @Param search query string false "Search of the list the packages were selected in"
// @Success 200 {array} dtos.DetailedDependencyVuln
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/dependency-vulns/batch [post]
func (controller *DependencyVulnController) BatchCreateEvent(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)
	assetVersion := shared.GetAssetVersion(ctx)
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	ownerID := shared.GetSession(ctx).GetActorName()

	var status dtos.BatchDependencyVulnStatusRequest
	err := json.NewDecoder(ctx.Request().Body).Decode(&status)
	if err != nil {
		return echo.NewHTTPError(400, "invalid payload").WithInternal(err)
	}

	if err := dtos.V.Struct(status); err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("could not validate request: %s", err.Error()))
	}

	if len(status.VulnIDs) == 0 && len(status.Packages) == 0 {
		return echo.NewHTTPError(400, "vulnIds and packages must not both be empty")
	}

	vulnIDs := status.VulnIDs
	if len(status.Packages) > 0 {
		packageVulnIDs, err := controller.dependencyVulnRepository.GetSelectableIDsByPackages(ctx.Request().Context(), nil, assetVersion.ID, status.Packages, strings.TrimSpace(ctx.QueryParam("search")), shared.GetFilterQuery(ctx))
		if err != nil {
			return echo.NewHTTPError(500, "could not resolve the vulns of the packages").WithInternal(err)
		}
		// a vuln selected on its own and through its package must get one event
		vulnIDs = utils.UniqBy(append(vulnIDs, utils.Filter(packageVulnIDs, func(id uuid.UUID) bool {
			return !slices.Contains(status.ExcludedVulnIDs, id)
		})...), func(id uuid.UUID) uuid.UUID { return id })
	}

	err = models.CheckStatusType(status.StatusType)
	if err != nil {
		return echo.NewHTTPError(400, "invalid status type")
	}

	eventType := dtos.VulnEventType(status.StatusType)
	updatedVulns := make([]dtos.DetailedDependencyVuln, 0, len(vulnIDs))

	for _, vulnID := range vulnIDs {
		dependencyVuln, err := controller.dependencyVulnRepository.Read(ctx.Request().Context(), nil, vulnID)
		if err != nil {
			slog.Error("could not find dependencyVuln", "err", err, "vulnID", vulnID)
			continue
		}

		userAgent := ctx.Request().UserAgent()
		ev, err := controller.dependencyVulnService.CreateVulnEventAndApply(ctx.Request().Context(), nil, asset.ID, ownerID, &dependencyVuln, eventType, status.Justification, status.MechanicalJustification, assetVersion.Name, &userAgent)
		if err != nil {
			slog.Error("could not create event for dependencyVuln", "err", err, "vulnID", vulnID)
			continue
		}

		if err := thirdPartyIntegration.HandleEvent(ctx.Request().Context(), shared.VulnEvent{
			Ctx:   ctx,
			Event: ev,
		}, &userAgent); err != nil {
			slog.Error("could not handle event", "err", err)
		}

		updatedVulns = append(updatedVulns, transformer.DependencyVulnToDetailedDTO(dependencyVuln))
	}

	if len(updatedVulns) > 0 {
		events.NotifyVulnEventCreated(ctx.Request().Context(), controller.broker, asset.ID, eventType)
	}

	return ctx.JSON(200, updatedVulns)
}
