package controllers

import (
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"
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

// @Summary Search CVEs and packages in the labeled artifacts of a project
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id, an alias of it or a package purl"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: key, maxRisk, maxCvss"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/impact/ [get]
func (componentController *ComponentController) SearchImpact(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return componentController.searchImpact(ctx, &project.ID, nil)
}

// @Summary Search CVEs and packages in the labeled artifacts of an asset
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id, an alias of it or a package purl"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: key, maxRisk, maxCvss"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/impact/ [get]
func (componentController *ComponentController) SearchImpactByAsset(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return componentController.searchImpact(ctx, &project.ID, &asset.ID)
}

// @Summary Search CVEs and packages in the labeled artifacts of an organization
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param search query string false "CVE id, an alias of it or a package purl"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: key, maxRisk, maxCvss"
// @Success 200 {object} shared.Paged[dtos.Group]
// @Router /organizations/{organization}/impact/ [get]
func (componentController *ComponentController) SearchImpactByOrganization(ctx shared.Context) error {
	return componentController.searchImpact(ctx, nil, nil)
}

// @Summary List one level of the project tree containing the labeled artifacts of a project in which a CVE or package occurs
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param key query string true "CVE id or package purl"
// @Param parentId query string false "Project whose direct sub projects and assets are listed, defaults to the requested scope"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: maxRisk"
// @Success 200 {object} shared.Paged[dtos.ImpactTreeNode]
// @Router /organizations/{organization}/projects/{projectSlug}/impact/tree/ [get]
func (componentController *ComponentController) GetImpactTree(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return componentController.listImpactTreeLevel(ctx, &project.ID, nil)
}

// @Summary List one level of the project tree containing the labeled artifacts of an asset in which a CVE or package occurs
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param key query string true "CVE id or package purl"
// @Param parentId query string false "Project whose direct sub projects and assets are listed, defaults to the requested scope"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: maxRisk"
// @Success 200 {object} shared.Paged[dtos.ImpactTreeNode]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/impact/tree/ [get]
func (componentController *ComponentController) GetImpactTreeByAsset(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return componentController.listImpactTreeLevel(ctx, &project.ID, &asset.ID)
}

// @Summary List one level of the project tree containing the labeled artifacts of an organization in which a CVE or package occurs
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param key query string true "CVE id or package purl"
// @Param parentId query string false "Project whose direct sub projects and assets are listed, defaults to the requested scope"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: maxRisk"
// @Success 200 {object} shared.Paged[dtos.ImpactTreeNode]
// @Router /organizations/{organization}/impact/tree/ [get]
func (componentController *ComponentController) GetImpactTreeByOrganization(ctx shared.Context) error {
	return componentController.listImpactTreeLevel(ctx, nil, nil)
}

// @Summary List the labeled artifacts of a project in which a CVE or package occurs, grouped by asset version
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param key query string true "CVE id or package purl"
// @Param asset query string true "Asset path, projectSlug/assetSlug"
// @Param page query int false "Page number of the asset versions"
// @Param pageSize query int false "Asset versions per page"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: maxRisk"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.ImpactOccurrence]]
// @Router /organizations/{organization}/projects/{projectSlug}/impact/asset-versions/ [get]
func (componentController *ComponentController) GetImpactAssetVersions(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	return componentController.listImpactAssetVersions(ctx, &project.ID, nil)
}

// @Summary List the labeled artifacts of an asset in which a CVE or package occurs, grouped by asset version
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param key query string true "CVE id or package purl"
// @Param asset query string true "Asset path, projectSlug/assetSlug"
// @Param page query int false "Page number of the asset versions"
// @Param pageSize query int false "Asset versions per page"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: maxRisk"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.ImpactOccurrence]]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/impact/asset-versions/ [get]
func (componentController *ComponentController) GetImpactAssetVersionsByAsset(ctx shared.Context) error {
	project := shared.GetProject(ctx)
	asset := shared.GetAsset(ctx)
	return componentController.listImpactAssetVersions(ctx, &project.ID, &asset.ID)
}

// @Summary List the labeled artifacts of an organization in which a CVE or package occurs, grouped by asset version
// @Tags Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param key query string true "CVE id or package purl"
// @Param asset query string true "Asset path, projectSlug/assetSlug"
// @Param page query int false "Page number of the asset versions"
// @Param pageSize query int false "Asset versions per page"
// @Param labels query []string false "Label texts, only artifacts which have all of them are searched, without labels all artifacts" collectionFormat(multi)
// @Param sort query string false "Sort query, e.g. sort[maxRisk]=desc, sortable: maxRisk"
// @Success 200 {object} shared.Paged[dtos.GroupWithItems[dtos.ImpactOccurrence]]
// @Router /organizations/{organization}/impact/asset-versions/ [get]
func (componentController *ComponentController) GetImpactAssetVersionsByOrganization(ctx shared.Context) error {
	return componentController.listImpactAssetVersions(ctx, nil, nil)
}

func (componentController *ComponentController) searchImpact(ctx shared.Context, projectID, assetID *uuid.UUID) error {
	artifactIDs, err := componentController.artifactRepository.GetArtifactIDsByLabels(ctx.Request().Context(), nil, shared.GetOrg(ctx).ID, projectID, assetID, shared.GetLabelsQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get artifacts by labels").WithInternal(err)
	}
	groups, err := componentController.componentRepository.SearchImpact(ctx.Request().Context(), nil, artifactIDs, shared.GetPageInfo(ctx), strings.TrimSpace(ctx.QueryParam("search")), shared.GetSortQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not search the impact").WithInternal(err)
	}
	return ctx.JSON(200, groups)
}

func (componentController *ComponentController) listImpactTreeLevel(ctx shared.Context, projectID, assetID *uuid.UUID) error {
	parentID, err := treeParentID(ctx, projectID)
	if err != nil {
		return err
	}
	return listImpact(componentController, ctx, projectID, assetID, func(artifactIDs []uuid.UUID, key string) (shared.Paged[dtos.ImpactTreeNode], error) {
		return componentController.componentRepository.GetImpactTreeLevel(ctx.Request().Context(), nil, artifactIDs, key, parentID, shared.GetPageInfo(ctx), shared.GetSortQuery(ctx))
	})
}

func (componentController *ComponentController) listImpactAssetVersions(ctx shared.Context, projectID, assetID *uuid.UUID) error {
	return listImpact(componentController, ctx, projectID, assetID, func(artifactIDs []uuid.UUID, key string) (shared.Paged[dtos.GroupWithItems[dtos.ImpactOccurrence]], error) {
		return componentController.componentRepository.GetImpactAssetVersions(ctx.Request().Context(), nil, artifactIDs, key, ctx.QueryParam("asset"), shared.GetPageInfo(ctx), shared.GetSortQuery(ctx))
	})
}

func listImpact[T any](componentController *ComponentController, ctx shared.Context, projectID, assetID *uuid.UUID, list func(artifactIDs []uuid.UUID, key string) (shared.Paged[T], error)) error {
	key := ctx.QueryParam("key")
	if key == "" {
		return echo.NewHTTPError(400, "key is required")
	}
	artifactIDs, err := componentController.artifactRepository.GetArtifactIDsByLabels(ctx.Request().Context(), nil, shared.GetOrg(ctx).ID, projectID, assetID, shared.GetLabelsQuery(ctx))
	if err != nil {
		return echo.NewHTTPError(500, "could not get artifacts by labels").WithInternal(err)
	}
	paged, err := list(artifactIDs, key)
	if err != nil {
		return echo.NewHTTPError(500, "could not list the impact occurrences").WithInternal(err)
	}
	return ctx.JSON(200, paged)
}
