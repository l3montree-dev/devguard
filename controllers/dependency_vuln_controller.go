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
	"github.com/package-url/packageurl-go"
)

type dependencyVulnsByPackage struct {
	PackageName         string  `json:"packageName"`
	AvgRisk             float64 `json:"avgRisk"`
	MaxRisk             float64 `json:"maxRisk"`
	MaxCVSS             float64 `json:"maxCvss"`
	DependencyVulnCount int     `json:"vulnCount"`
	TotalRisk           float64 `json:"totalRisk"`
	//TODO: change the name to DependencyVulns
	DependencyVulns []dtos.DependencyVuln `json:"vulns"`
}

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
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id or an alias of it"
// @Param labels query []string true "Label texts, only artifacts which have all of them are searched" collectionFormat(multi)
// @Success 200 {object} shared.Paged[dtos.DependencyVulnInArtifact]
// @Router /organizations/{organization}/dependency-vulns/ [get]
func (controller *DependencyVulnController) ListByOrgPaged(ctx shared.Context) error {
	return controller.searchDependencyVulns(ctx, nil)
}

// @Summary Search the dependency vulnerabilities of the labeled artifacts in a project
// @Tags Vulnerabilities
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id or an alias of it"
// @Param labels query []string true "Label texts, only artifacts which have all of them are searched" collectionFormat(multi)
// @Success 200 {object} shared.Paged[dtos.DependencyVulnInArtifact]
// @Router /organizations/{organization}/projects/{projectSlug}/dependency-vulns/ [get]
func (controller *DependencyVulnController) ListByProjectPaged(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return controller.searchDependencyVulns(ctx, &project.ID)
}

// searches the artifacts which have all given labels for dependency vulns whose cve or one of its aliases matches the search
func (controller *DependencyVulnController) searchDependencyVulns(ctx shared.Context, projectID *uuid.UUID) error {
	org := shared.GetOrg(ctx)
	pageInfo := shared.GetPageInfo(ctx)

	search := strings.TrimSpace(ctx.QueryParam("search"))

	// the labels are passed as repeated param (labels=a&labels=b)
	labels := []string{}
	for _, label := range ctx.QueryParams()["labels"] {
		if label != "" {
			labels = append(labels, label)
		}
	}
	if len(labels) == 0 {
		return echo.NewHTTPError(400, "at least one label is required")
	}

	artifactIDs, err := controller.artifactRepository.GetArtifactIDsByLabels(ctx.Request().Context(), nil, org.ID, projectID, labels)
	if err != nil {
		return echo.NewHTTPError(500, "could not get artifacts by labels").WithInternal(err)
	}
	if len(artifactIDs) == 0 {
		return ctx.JSON(200, shared.NewPaged(pageInfo, 0, []dtos.DependencyVulnInArtifact{}))
	}

	vulns, err := controller.dependencyVulnRepository.SearchDependencyVulnsByArtifacts(ctx.Request().Context(), nil, artifactIDs, pageInfo, search)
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
// @Param flat query string false "Flat list flag"
// @Param search query string false "Search term"
// @Success 200 {object} object
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/dependency-vulns [get]
func (controller *DependencyVulnController) ListPaged(ctx shared.Context) error {
	formattedSearch := strings.TrimSpace(ctx.QueryParam("search"))
	// get the asset
	assetVersion := shared.GetAssetVersion(ctx)
	// check if we should list flat - this means not grouped by package
	if ctx.QueryParam("flat") == "true" {
		dependencyVulns, err := controller.dependencyVulnRepository.GetDependencyVulnsByAssetVersionPagedAndFlat(ctx.Request().Context(), nil, assetVersion.ID, shared.GetPageInfo(ctx), formattedSearch, shared.GetFilterQuery(ctx), shared.GetSortQuery(ctx))
		if err != nil {
			return echo.NewHTTPError(500, "could not get dependencyVulns").WithInternal(err)
		}

		return ctx.JSON(200, dependencyVulns.Map(func(dependencyVuln models.DependencyVuln) any {
			return transformer.DependencyVulnToDetailedDTO(dependencyVuln)
		}))
	}

	pagedResp, packageNameIndexMap, err := controller.dependencyVulnRepository.GetByAssetVersionPaged(
		ctx.Request().Context(), nil,
		assetVersion.ID,
		shared.GetPageInfo(ctx),
		formattedSearch,
		shared.GetFilterQuery(ctx),
		shared.GetSortQuery(ctx),
	)

	if err != nil {
		return echo.NewHTTPError(500, "could not get dependencyVulns").WithInternal(err)
	}

	res := map[string]dependencyVulnsByPackage{}
	for _, dependencyVuln := range pagedResp.Data {
		// get the package name
		if _, ok := res[dependencyVuln.ComponentPurl]; !ok {
			res[dependencyVuln.ComponentPurl] = dependencyVulnsByPackage{
				PackageName: dependencyVuln.ComponentPurl,
			}
		}
		dependencyVulnsByPackage := res[dependencyVuln.ComponentPurl]
		// append the dependencyVuln to the package
		dependencyVulnsByPackage.DependencyVulns = append(res[dependencyVuln.ComponentPurl].DependencyVulns, transformer.DependencyVulnToDTO(dependencyVuln))
		res[dependencyVuln.ComponentPurl] = dependencyVulnsByPackage
	}

	values := make([]dependencyVulnsByPackage, 0, len(res))
	for _, v := range res {
		// calculate the max and average risk
		maxRisk := 0.
		totalRisk := 0.
		maxCvss := 0.

		for _, f := range v.DependencyVulns {
			totalRisk += utils.OrDefault(f.RiskAssessment, 0)
			if utils.OrDefault(f.RiskAssessment, 0) > maxRisk {
				maxRisk = *f.RiskAssessment
			}

			if float64(f.GetCVE().CVSS) > maxCvss {
				maxCvss = float64(f.GetCVE().CVSS)
			}
		}
		v.AvgRisk = totalRisk / float64(len(v.DependencyVulns))
		v.MaxRisk = maxRisk
		v.MaxCVSS = maxCvss

		v.TotalRisk = totalRisk
		// we need to unique those counts by component_purl + cve_id
		// we don't want to count the same vulnerability multiple times for the same package if it only differs in paths

		uniqueVulnMap := make(map[string]struct{})
		for _, dv := range v.DependencyVulns {
			uniqueVulnMap[dv.CVEID] = struct{}{}
		}

		v.DependencyVulnCount = len(uniqueVulnMap)
		values = append(values, v)
	}

	// sort the value based on the index map
	slices.SortFunc(values, func(a, b dependencyVulnsByPackage) int {
		return packageNameIndexMap[a.PackageName] - packageNameIndexMap[b.PackageName]
	})

	return ctx.JSON(200, shared.NewPaged(shared.GetPageInfo(ctx), pagedResp.Total, values))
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

	if len(status.VulnIDs) == 0 {
		return echo.NewHTTPError(400, "vulnIds must not be empty")
	}

	err = models.CheckStatusType(status.StatusType)
	if err != nil {
		return echo.NewHTTPError(400, "invalid status type")
	}

	eventType := dtos.VulnEventType(status.StatusType)
	updatedVulns := make([]dtos.DetailedDependencyVuln, 0, len(status.VulnIDs))

	for _, vulnID := range status.VulnIDs {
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

// @Summary Get recommended fixed version for a package
// @Tags Vulnerabilities
// @Param packageName query string true "Package name"
// @Param currentValue query string true "Current version value"
// @Success 200 {object} dtos.Recommendation
// @Router /renovate/recommendation [get]
func (controller *DependencyVulnController) GetRecommendation(ctx echo.Context) error {
	packageName := ctx.QueryParam("packageName")

	if packageName == "" {
		return echo.NewHTTPError(400, "missing packageName or depName")
	}

	currentValue := ctx.QueryParam("currentValue")

	if currentValue == "" {
		return echo.NewHTTPError(400, "missing packageValue or currentValue")
	}

	recommendedVersion, err := controller.dependencyVulnRepository.GetDirectDependencyFixedVersionByPackageName(ctx.Request().Context(), nil, packageName)
	if err != nil {
		return echo.NewHTTPError(500, "could not get recommendation").WithInternal(err)
	}
	if recommendedVersion == nil || *recommendedVersion == "" {
		return ctx.JSON(200, dtos.Recommendation{RecommendedVersion: ""})
	}

	version, err := extractVersionFromPURL(*recommendedVersion)
	if err != nil {
		slog.Error("could not extract version from purl", "err", err, "recommendedVersion", *recommendedVersion)
		return echo.NewHTTPError(500, "could not get recommendation").WithInternal(err)
	}

	return ctx.JSON(200, dtos.Recommendation{RecommendedVersion: version})
}

func extractVersionFromPURL(input string) (string, error) {
	parsed, err := packageurl.FromString(input)
	if err != nil {
		return "", err
	}

	return parsed.Version, nil
}
