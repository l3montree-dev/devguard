// Copyright (C) 2024 Tim Bastin, l3montree GmbH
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
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package router

import (
	"github.com/l3montree-dev/devguard/controllers"
	"github.com/l3montree-dev/devguard/controllers/dependencyfirewall"
	"github.com/l3montree-dev/devguard/integrations/gitlabint"
	"github.com/l3montree-dev/devguard/middlewares"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
)

type ProjectRouter struct {
	*echo.Group
}

func NewProjectRouter(
	organizationGroup OrgRouter,
	projectController *controllers.ProjectController,
	assetController *controllers.AssetController,
	dependencyProxyController *dependencyfirewall.DependencyProxyController,
	dependencyVulnController *controllers.DependencyVulnController,
	compliancePostureController *controllers.CompliancePostureController,
	complianceComponentController *controllers.ComplianceComponentController,
	complianceCatalogController *controllers.ComplianceCatalogController,
	complianceController *controllers.ComplianceController,
	policyController *controllers.PolicyController,
	releaseController *controllers.ReleaseController,
	statisticsController *controllers.StatisticsController,
	webhookIntegration *controllers.WebhookController,
	secretController *controllers.SecretController,
	projectRepository shared.ProjectRepository,
	componentController *controllers.ComponentController,
	gitlabIntegrations map[string]*gitlabint.GitlabOauth2Config,
	patController *controllers.PatController,
	logController *controllers.LogController,
	labelController *controllers.LabelController,
) ProjectRouter {
	/**
	Project scoped router
	All routes below this line are scoped to a specific project.
	*/

	projectRouter := organizationGroup.Group.Group("/projects/:projectSlug", middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionRead))
	projectRouter.GET("/", projectController.Read)
	projectRouter.GET("/resources/", projectController.ListSubProjectsAndAssets)
	projectRouter.GET("/policies/", policyController.GetProjectPolicies)
	projectRouter.GET("/dependency-vulns/", dependencyVulnController.ListByProjectPaged, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionUpdate))
	projectRouter.GET("/logs/", logController.ListPagedForProject, middlewares.NeededScope([]string{"scan"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionRead))
	projectRouter.GET("/compliance/", complianceController.ProjectCompliance)
	projectRouter.GET("/compliance-postures/", compliancePostureController.ProjectListPaged)
	projectRouter.GET("/compliance-postures/oscal/", compliancePostureController.ProjectGetOSCAL)
	projectRouter.GET("/compliance-postures/stats/", compliancePostureController.ProjectStats)
	projectRouter.GET("/compliance-postures/catalogs/", complianceCatalogController.ProjectListCatalogs)
	projectRouter.POST("/compliance-postures/catalogs/", complianceCatalogController.ProjectSaveCatalog, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	projectRouter.DELETE("/compliance-postures/catalogs/:name/", complianceCatalogController.ProjectDeleteCatalog, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	projectRouter.POST("/compliance-components/definitions/", complianceComponentController.ProjectSaveComponentDefinition, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	projectRouter.DELETE("/compliance-components/definitions/:name/", complianceComponentController.ProjectDeleteComponentDefinition, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	projectRouter.GET("/compliance-components/", complianceComponentController.ProjectList)
	projectRouter.GET("/compliance-components/:complianceComponentID/", complianceComponentController.ProjectDetails)
	projectRouter.GET("/compliance-postures/:controlHash/", compliancePostureController.ProjectRead)
	projectRouter.POST("/compliance-postures/:controlHash/", compliancePostureController.ProjectCreateEvent, middlewares.NeededScope([]string{"manage"}), middlewares.DisallowPublicRequests)
	projectRouter.POST("/compliance-postures/:controlHash/components/:complianceComponentID/", complianceComponentController.ProjectCreateStatement, middlewares.NeededScope([]string{"manage"}), middlewares.DisallowPublicRequests)
	projectRouter.PUT("/compliance-postures/components/:statementID/", complianceComponentController.ProjectUpdateStatement, middlewares.NeededScope([]string{"manage"}), middlewares.DisallowPublicRequests)
	projectRouter.DELETE("/compliance-postures/components/:statementID/", complianceComponentController.ProjectDeleteStatement, middlewares.NeededScope([]string{"manage"}), middlewares.DisallowPublicRequests)
	projectRouter.GET("/stats/label-statistics/", statisticsController.GetProjectLabelStatistics, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionUpdate))
	projectRouter.GET("/stats/labels/", labelController.ListUniqueLabelsOnProjectLevel, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionUpdate))
	projectRouter.GET("/compliance-postures/:frameworkControlID/", compliancePostureController.ProjectRead)
	projectRouter.GET("/assets/", assetController.List)
	projectRouter.GET("/members/", projectController.Members)
	projectRouter.GET("/config-files/:config-file/", projectController.GetConfigFile)
	projectRouter.GET("/dependency-proxy-urls/", dependencyProxyController.GetProjectDependencyProxyURLs)
	projectRouter.GET("/dependency-proxy/cache-stats/", dependencyProxyController.GetSecretCacheStats, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionUpdate))
	projectRouter.GET("/releases/:releaseID/sbom.json/", releaseController.SBOMJSON)
	projectRouter.GET("/releases/:releaseID/sbom.xml/", releaseController.SBOMXML)
	projectRouter.GET("/releases/:releaseID/vex.json/", releaseController.CycloneDXVexJSON)
	projectRouter.GET("/releases/:releaseID/vex.xml/", releaseController.CycloneDXVexXML)
	projectRouter.GET("/releases/:releaseID/csaf.json/", releaseController.CSAFJSON)
	projectRouter.GET("/releases/:releaseID/openvex.json/", releaseController.OpenCycloneDXVexJSON)
	projectRouter.GET("/releases/:releaseID/candidates/", releaseController.ListCandidates)
	projectRouter.GET("/releases/candidates/", releaseController.ListCandidates)
	projectRouter.GET("/releases/:releaseID/", releaseController.Read)
	projectRouter.GET("/releases/", releaseController.List)
	projectRouter.GET("/components/", componentController.SearchComponentOccurrences, middlewares.ProjectAccessControl(shared.ObjectAsset, shared.ActionCreate))
	projectRouter.GET("/labels/", labelController.ListOnProjectLevel)
	projectRouter.GET("/external/:providerID/", projectController.ListExternalSubprojects, middlewares.ProviderIDMiddleware(gitlabIntegrations), middlewares.NeededScope([]string{"manage"}))

	projectRouter.POST("/external/:providerID/", projectController.HandleExternalSubprojectRequest, middlewares.ProviderIDMiddleware(gitlabIntegrations), middlewares.NeededScope([]string{"manage"}))
	projectRouter.POST("/assets/", assetController.Create, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectAsset, shared.ActionCreate))
	projectRouter.POST("/releases/", releaseController.Create, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionCreate))
	projectRouter.POST("/compliance-postures/:frameworkControlID/", compliancePostureController.ProjectCreateEvent, middlewares.NeededScope([]string{"manage"}), middlewares.DisallowPublicRequests)
	projectRouter.POST("/compliance-postures/:frameworkControlID/components/:complianceComponentID/", complianceComponentController.ProjectCreateStatement, middlewares.NeededScope([]string{"manage"}), middlewares.DisallowPublicRequests)

	projectRouter.PUT("/config-files/:config-file/", projectController.UpdateConfigFile, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionUpdate))
	projectRouter.PUT("/compliance-postures/components/:statementID/", complianceComponentController.ProjectUpdateStatement, middlewares.NeededScope([]string{"manage"}), middlewares.DisallowPublicRequests)

	projectRouter.DELETE("/compliance-postures/components/:statementID/", complianceComponentController.ProjectDeleteStatement, middlewares.NeededScope([]string{"manage"}), middlewares.DisallowPublicRequests)

	// only project admins are allowed to export a project
	projectRouter.GET("/export/", projectController.ExportProject, middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionDelete))

	projectUpdateAccessControlRequired := projectRouter.Group("", middlewares.NeededScope([]string{"manage"}), middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionUpdate))

	projectUpdateAccessControlRequired.GET("/stats/label-statistics/artifacts/", statisticsController.GetProjectLabelArtifacts)
	projectUpdateAccessControlRequired.GET("/stats/label-statistics/known-exploited-vulns/", statisticsController.GetProjectLabelKnownExploitedVulns)
	projectUpdateAccessControlRequired.GET("/stats/label-statistics/malicious-packages/", statisticsController.GetProjectLabelMaliciousPackages)
	projectUpdateAccessControlRequired.GET("/stats/label-statistics/outdated-artifacts/", statisticsController.GetProjectLabelOutdatedArtifacts)
	projectUpdateAccessControlRequired.GET("/devguard-secrets/", secretController.ProjectList)
	projectUpdateAccessControlRequired.POST("/devguard-secrets/", secretController.ProjectCreate)
	projectUpdateAccessControlRequired.DELETE("/devguard-secrets/:id/", secretController.ProjectDelete)
	projectUpdateAccessControlRequired.POST("/integrations/webhook/test-and-save/", webhookIntegration.ProjectSave)
	projectUpdateAccessControlRequired.POST("/integrations/webhook/test/", webhookIntegration.ProjectTest)
	projectUpdateAccessControlRequired.POST("/members/", projectController.InviteMembers)
	projectUpdateAccessControlRequired.POST("/releases/:releaseID/items/", releaseController.AddItem)
	projectUpdateAccessControlRequired.POST("/pats/", patController.CreateForProject)
	projectUpdateAccessControlRequired.POST("/labels/", labelController.Create)
	projectUpdateAccessControlRequired.GET("/pats/", patController.ListByProject)

	projectUpdateAccessControlRequired.DELETE("/integrations/webhook/:id/", webhookIntegration.ProjectDelete)
	projectUpdateAccessControlRequired.DELETE("/policies/:policyID/", policyController.DisablePolicyForProject)
	projectUpdateAccessControlRequired.DELETE("/", projectController.Delete)
	projectUpdateAccessControlRequired.DELETE("/members/:userID/", projectController.RemoveMember)
	projectUpdateAccessControlRequired.DELETE("/releases/:releaseID/", releaseController.Delete)
	projectUpdateAccessControlRequired.DELETE("/releases/:releaseID/items/:itemID/", releaseController.RemoveItem)
	projectUpdateAccessControlRequired.DELETE("/pats/:tokenID/", patController.DeleteByProject)
	projectUpdateAccessControlRequired.DELETE("/labels/:labelID/", labelController.Delete)

	projectUpdateAccessControlRequired.PUT("/integrations/webhook/:id/", webhookIntegration.ProjectUpdate)
	projectUpdateAccessControlRequired.PUT("/labels/:labelID/", labelController.Update)
	projectUpdateAccessControlRequired.PUT("/policies/:policyID/", policyController.EnablePolicyForProject)
	projectUpdateAccessControlRequired.PATCH("/", projectController.Update)
	projectUpdateAccessControlRequired.PUT("/members/:userID/", projectController.ChangeRole)
	projectUpdateAccessControlRequired.PATCH("/releases/:releaseID/", releaseController.Update)

	return ProjectRouter{Group: projectRouter}
}
