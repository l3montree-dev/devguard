package controllers

import (
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/licenses"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/labstack/echo/v4"
)

type ComponentController struct {
	componentRepository    shared.ComponentRepository
	assetVersionRepository shared.AssetVersionRepository
	licenseRiskRepository  shared.LicenseRiskRepository
	artifactRepository     shared.ArtifactRepository
	assetVersionService    shared.AssetVersionService
}

func NewComponentController(componentRepository shared.ComponentRepository, assetVersionRepository shared.AssetVersionRepository, licenseOverwriteRepository shared.LicenseRiskRepository, artifactRepository shared.ArtifactRepository, assetVersionService shared.AssetVersionService) *ComponentController {
	return &ComponentController{
		componentRepository:    componentRepository,
		assetVersionRepository: assetVersionRepository,
		licenseRiskRepository:  licenseOverwriteRepository,
		artifactRepository:     artifactRepository,
		assetVersionService:    assetVersionService,
	}
}

type licenseResponse struct {
	License licenses.License `json:"license"`
	Count   int              `json:"count"`
}

// @Summary Get license distribution for an asset
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param artifact query string false "Artifact name"
// @Success 200 {array} licenseResponse
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/components/licenses [get]
func (componentController *ComponentController) AssetLicenseDistribution(ctx shared.Context) error {
	return componentController.LicenseDistribution(ctx)
}

// @Summary Get license distribution for an asset version
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param artifact query string false "Artifact name"
// @Success 200 {array} licenseResponse
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/components/licenses [get]
func (componentController *ComponentController) AssetVersionLicenseDistribution(ctx shared.Context) error {
	return componentController.LicenseDistribution(ctx)
}

func (componentController *ComponentController) LicenseDistribution(ctx shared.Context) error {
	asset := shared.GetAsset(ctx)
	assetVersion, err := shared.MaybeGetAssetVersion(ctx)

	// check if there is an artifact name as query param
	artifactName := ctx.QueryParam("artifact")

	if err != nil {
		// we need to get the default asset version
		assetVersion, err = componentController.assetVersionRepository.GetDefaultAssetVersion(ctx.Request().Context(), nil, asset.ID)
		if err != nil {
			return ctx.JSON(404, nil)
		}
	}

	// Load the SBOM(s), scoped to the artifact if one was requested
	var forest normalize.MerkleForest
	if artifactName != "" {
		forest, err = componentController.assetVersionService.LoadArtifactSBOMs(ctx.Request().Context(), nil, assetVersion, artifactName)
		if err != nil {
			return ctx.JSON(200, []licenseResponse{})
		}
	} else {
		forest, err = componentController.assetVersionService.LoadAssetVersionSBOMs(ctx.Request().Context(), nil, assetVersion)
		if err != nil {
			return echo.NewHTTPError(500, "could not load sbom").WithInternal(err)
		}
	}

	componentMetadata, err := componentController.assetVersionService.LoadComponentMetadata(ctx.Request().Context(), nil, assetVersion, forest)
	if err != nil {
		return echo.NewHTTPError(500, "could not load component metadata").WithInternal(err)
	}

	// Get license distribution from the SBOM
	fetchedLicenses := transformer.LicenseDistribution(componentMetadata, forest.ComponentIDs())

	var res = make([]licenseResponse, 0, len(fetchedLicenses))
	for id, count := range fetchedLicenses {
		// get the license from the license repository
		l, ok := licenses.LicenseMap[strings.ToLower(id)]
		if !ok {
			l = licenses.License{
				LicenseID: id,
				Name:      id,
			}
		}
		res = append(res, licenseResponse{
			License: l,
			Count:   count,
		})
	}

	// sort the array by count descending
	slices.SortFunc(res, func(a, b licenseResponse) int {
		return b.Count - a.Count
	})

	return ctx.JSON(200, res)
}

// @Summary List components paged
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Success 200 {object} shared.Paged[dtos.ComponentDependency]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/components [get]
func (componentController *ComponentController) ListPaged(ctx shared.Context) error {
	assetVersion := shared.GetAssetVersion(ctx)

	filter := shared.GetFilterQuery(ctx)

	pageInfo := shared.GetPageInfo(ctx)

	search := ctx.QueryParam("search")
	sort := shared.GetSortQuery(ctx)

	artifactName := ctx.QueryParam("artifactName")
	// unescape artifact name
	artifactName, _ = url.PathUnescape(artifactName)

	overwrittenLicense, err := componentController.licenseRiskRepository.GetAllOverwrittenLicensesForAssetVersion(ctx.Request().Context(), nil, assetVersion.ID)
	if err != nil {
		return err
	}

	// make sure to only load valid purls
	filter = append(filter, shared.FilterQuery{
		Field:      "component_dependencies.dependency_id",
		FieldValue: "pkg:%",
		Operator:   "like",
	})

	// If artifact is specified, we need to filter using the SBOM
	if artifactName != "" {
		var forest normalize.MerkleForest
		origin := ctx.QueryParam("origin")
		if origin != "" {
			origin, _ = url.PathUnescape(origin)
			forest, err = componentController.assetVersionService.LoadSBOM(ctx.Request().Context(), nil, assetVersion, artifactName, origin)
			if err != nil {
				return echo.NewHTTPError(500, "could not scope sbom to origin").WithInternal(err)
			}
		} else {
			forest, err = componentController.assetVersionService.LoadArtifactSBOMs(ctx.Request().Context(), nil, assetVersion, artifactName)
			if err != nil {
				return ctx.JSON(200, shared.NewPaged(pageInfo, 0, []dtos.ComponentDependency{}))
			}
		}

		// Get all component IDs in this artifact
		componentIDs := forest.ComponentIDs()

		if len(componentIDs) == 0 {
			return ctx.JSON(200, shared.NewPaged(pageInfo, 0, []dtos.ComponentDependency{}))
		}

		// Add filter for these component IDs
		filter = append(filter, shared.FilterQuery{
			Field:      "component_dependencies.dependency_id",
			FieldValue: componentIDs,
			Operator:   "in",
		})
	}

	components, err := componentController.componentRepository.LoadComponentsWithProject(ctx.Request().Context(), nil,
		overwrittenLicense,
		assetVersion,
		pageInfo,
		search,
		filter,
		sort,
	)

	if err != nil {
		return err
	}

	var componentsDTO = make([]dtos.ComponentDependency, 0, len(components.Data))

	for _, component := range components.Data {
		componentsDTO = append(componentsDTO, transformer.ComponentDependencyToDTO(component))
	}

	return ctx.JSON(200, shared.NewPaged(pageInfo, components.Total, componentsDTO))
}

// @Summary Search component occurrences within a project
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param package query string false "Only the occurrences of this purl"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Search term"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[contact]=asc, sortable: dependencyPurl, artifactName, contact"
// @Success 200 {object} shared.Paged[dtos.ComponentOccurrence]
// @Router /organizations/{organization}/projects/{projectSlug}/components [get]
func (componentController *ComponentController) SearchComponentOccurrences(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return componentController.searchComponentOccurrences(ctx, &project.ID, nil)
}

// @Summary Search component occurrences within an asset
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param package query string false "Only the occurrences of this purl"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Search term"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[contact]=asc, sortable: dependencyPurl, artifactName, contact"
// @Success 200 {object} shared.Paged[dtos.ComponentOccurrence]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/components [get]
func (componentController *ComponentController) SearchComponentOccurrencesByAsset(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return componentController.searchComponentOccurrences(ctx, &project.ID, &asset.ID)
}

// @Summary Search component occurrences within an organization
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param package query string false "Only the occurrences of this purl"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Search term"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[contact]=asc, sortable: dependencyPurl, artifactName, contact"
// @Success 200 {object} shared.Paged[dtos.ComponentOccurrence]
// @Router /organizations/{organization}/components [get]
func (componentController *ComponentController) SearchComponentOccurrencesByOrganization(ctx shared.Context) error {
	return componentController.searchComponentOccurrences(ctx, nil, nil)
}

// @Summary Search the packages of the labeled artifacts in a project
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Search term"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[total]=desc, sortable: key, total"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/components/packages [get]
func (componentController *ComponentController) SearchComponentPackages(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return componentController.searchComponentPackages(ctx, &project.ID, nil)
}

// @Summary Search the packages of the labeled artifacts in an asset
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Search term"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[total]=desc, sortable: key, total"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/components/packages [get]
func (componentController *ComponentController) SearchComponentPackagesByAsset(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return componentController.searchComponentPackages(ctx, &project.ID, &asset.ID)
}

// @Summary Search the packages of the labeled artifacts in an organization
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "Search term"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[total]=desc, sortable: key, total"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/components/packages [get]
func (componentController *ComponentController) SearchComponentPackagesByOrganization(ctx shared.Context) error {
	return componentController.searchComponentPackages(ctx, nil, nil)
}

func (componentController *ComponentController) searchComponentPackages(ctx shared.Context, projectID, assetID *uuid.UUID) error {
	pageInfo := shared.GetPageInfo(ctx)
	artifactIDs, err := componentController.artifactRepository.GetArtifactIDsByLabels(ctx.Request().Context(), nil, shared.GetOrg(ctx).ID, projectID, assetID, shared.GetLabelsQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get artifacts by labels").WithInternal(err)
	}
	if len(artifactIDs) == 0 {
		return ctx.JSON(200, shared.NewPaged(pageInfo, 0, []dtos.Group{}))
	}

	packages, err := componentController.componentRepository.SearchComponentPackagesByArtifacts(ctx.Request().Context(), nil, artifactIDs, pageInfo, ctx.QueryParam("search"), shared.GetSortQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not search packages").WithInternal(err)
	}
	return ctx.JSON(200, packages)
}

func (componentController *ComponentController) searchComponentOccurrences(ctx shared.Context, projectID, assetID *uuid.UUID) error {
	org := shared.GetOrg(ctx)
	pageInfo := shared.GetPageInfo(ctx)
	search := strings.TrimSpace(ctx.QueryParam("search"))

	artifactIDs, err := componentController.artifactRepository.GetArtifactIDsByLabels(ctx.Request().Context(), nil, org.ID, projectID, assetID, shared.GetLabelsQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get artifacts by labels").WithInternal(err)
	}
	if len(artifactIDs) == 0 {
		return ctx.JSON(200, shared.NewPaged(pageInfo, 0, []dtos.ComponentOccurrence{}))
	}

	pagedResp, err := componentController.componentRepository.SearchComponentOccurrencesByArtifacts(
		ctx.Request().Context(), nil,
		artifactIDs,
		ctx.QueryParam("package"),
		pageInfo,
		search,
		shared.GetSortQuery(ctx),
	)
	if err != nil {
		return echo.NewHTTPError(500, "could not search components").WithInternal(err)
	}

	return ctx.JSON(200, pagedResp.Map(func(occurrence models.ComponentOccurrence) any {
		return transformer.ComponentOccurrenceToDTO(occurrence)
	}))
}
