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

type OrgRouter struct {
	*echo.Group
}

func NewOrgRouter(
	sessionGroup SessionRouter,
	configService shared.ConfigService,
	orgController *controllers.OrgController,
	projectController *controllers.ProjectController,
	dependencyProxyController *dependencyfirewall.DependencyProxyController,
	dependencyVulnController *controllers.DependencyVulnController,
	firstPartyVulnController *controllers.FirstPartyVulnController,
	compliancePostureController *controllers.CompliancePostureController,
	complianceComponentController *controllers.ComplianceComponentController,
	complianceCatalogController *controllers.ComplianceCatalogController,
	policyController *controllers.PolicyController,
	componentController *controllers.ComponentController,
	integrationController *controllers.IntegrationController,
	webhookIntegration *controllers.WebhookController,
	secretController *controllers.SecretController,
	externalEntityProviderService shared.ExternalEntityProviderService,
	externalEntityProviderController *controllers.ExternalEntityProviderController,
	logController *controllers.LogController,
	orgService shared.OrgService,
	gitlabOauth2Integrations map[string]*gitlabint.GitlabOauth2Config,
	casbinRBACProvider shared.RBACProvider,
	statisticsController *controllers.StatisticsController,
	patController *controllers.PatController,
	projectRepository shared.ProjectRepository,
	assetRepository shared.AssetRepository,
	labelController *controllers.LabelController,
) OrgRouter {
	/**
	Organization router
	*/
	orgRouter := sessionGroup.Group.Group("/organizations")
	orgRouter.GET("/", orgController.List)
	orgRouter.POST("/", orgController.Create, middlewares.InstanceSettings(configService, func(s shared.InstanceSettings) bool { return s.SingleOrganizationMode }), middlewares.NeededScope([]string{"manage"}))

	/**
	Organization scoped router
	All routes below this line are scoped to a specific organization.
	*/
	organizationRouter := orgRouter.Group("/:organization",
		middlewares.ResourceFetchMiddleware(casbinRBACProvider, orgService, projectRepository, assetRepository),
		middlewares.MultiOrganizationMiddlewareRBAC(),
		middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionRead),
		middlewares.ExternalEntityProviderRefreshMiddleware(externalEntityProviderService))

	// only owner are allowed to export an organization
	organizationRouter.GET("/export/", orgController.ExportOrg, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionDelete))

	organizationRouter.GET("/stats/label-statistics/", statisticsController.GetOrgLabelStatistics, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.GET("/stats/labels/", labelController.ListUniqueLabelsOnOrgLevel, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))

	organizationRouter.GET("/logs/", logController.ListPagedForOrganization, middlewares.NeededScope([]string{"scan"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionRead))
	organizationRouter.GET("/config-files/:config-file/", orgController.GetConfigFile)
	organizationRouter.GET("/dependency-proxy-urls/", dependencyProxyController.GetOrgDependencyProxyURLs)
	organizationRouter.GET("/dependency-proxy/cache-stats/", dependencyProxyController.GetSecretCacheStats, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.GET("/trigger-sync/", externalEntityProviderController.TriggerSync)
	organizationRouter.GET("/settings/", orgController.AdminSettings, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.GET("/", orgController.Read)
	organizationRouter.GET("/metrics/", orgController.Metrics)
	organizationRouter.GET("/content-tree/", orgController.ContentTree)
	organizationRouter.GET("/dependency-vulns/", dependencyVulnController.ListByOrgPaged, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.GET("/first-party-vulns/", firstPartyVulnController.ListByOrgPaged)
	organizationRouter.GET("/components/", componentController.SearchComponentOccurrencesByOrganization, middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.GET("/compliance-postures/", compliancePostureController.OrgListPaged)
	organizationRouter.GET("/compliance-postures/oscal/", compliancePostureController.OrgGetOSCAL)
	organizationRouter.GET("/compliance-postures/stats/", compliancePostureController.OrgStats)

	organizationRouter.GET("/compliance-postures/catalogs/", complianceCatalogController.OrgListCatalogs)
	organizationRouter.POST("/compliance-postures/catalogs/", complianceCatalogController.OrgSaveCatalog, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	organizationRouter.DELETE("/compliance-postures/catalogs/:name/", complianceCatalogController.OrgDeleteCatalog, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)

	organizationRouter.POST("/compliance-components/definitions/", complianceComponentController.OrgSaveComponentDefinition, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	organizationRouter.DELETE("/compliance-components/definitions/:name/", complianceComponentController.OrgDeleteComponentDefinition, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)

	organizationRouter.GET("/compliance-components/", complianceComponentController.OrgList)
	organizationRouter.GET("/compliance-components/:complianceComponentID/", complianceComponentController.OrgDetails)

	organizationRouter.GET("/compliance-postures/:controlHash/", compliancePostureController.OrgRead)
	organizationRouter.POST("/compliance-postures/:controlHash/", compliancePostureController.OrgCreateEvent, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)

	organizationRouter.POST("/compliance-postures/:controlHash/components/:complianceComponentID/", complianceComponentController.OrgCreateStatement, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)

	organizationRouter.PUT("/compliance-postures/components/:statementID/", complianceComponentController.OrgUpdateStatement, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	organizationRouter.DELETE("/compliance-postures/components/:statementID/", complianceComponentController.OrgDeleteStatement, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	organizationRouter.GET("/compliance-postures/:frameworkControlID/", compliancePostureController.OrgRead)
	organizationRouter.GET("/policies/", policyController.GetOrganizationPolicies)
	organizationRouter.GET("/policies/:policyID/", policyController.GetPolicy)
	organizationRouter.GET("/members/", orgController.Members)
	organizationRouter.GET("/integrations/finish-installation/", integrationController.FinishInstallation)
	organizationRouter.GET("/projects/", projectController.List)
	organizationRouter.GET("/projects/search/", projectController.SearchProjectsWithSubProjectsAndAssets)
	organizationRouter.GET("/integrations/repositories/", integrationController.OrgListRepositories)
	organizationRouter.GET("/labels/", labelController.ListOnOrgLevel)

	organizationRouter.POST("/projects/", projectController.Create, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectProject, shared.ActionCreate))
	organizationRouter.POST("/compliance-postures/:frameworkControlID/", compliancePostureController.OrgCreateEvent, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	organizationRouter.POST("/compliance-postures/:frameworkControlID/components/:complianceComponentID/", complianceComponentController.OrgCreateStatement, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)

	organizationRouter.PUT("/compliance-postures/components/:statementID/", complianceComponentController.OrgUpdateStatement, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	organizationRouter.PUT("/config-files/:config-file/", orgController.UpdateConfigFile, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))

	organizationRouter.DELETE("/compliance-postures/components/:statementID/", complianceComponentController.OrgDeleteStatement, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate), middlewares.DisallowPublicRequests)
	organizationRouter.DELETE("/", orgController.Delete, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionDelete))

	organizationUpdateAccessControlRequired := organizationRouter.Group("", middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))

	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/artifacts/", statisticsController.GetOrgLabelArtifacts)
	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/known-exploited-vulns/", statisticsController.GetOrgLabelKnownExploitedVulns)
	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/malicious-packages/", statisticsController.GetOrgLabelMaliciousPackages)
	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/outdated-artifacts/", statisticsController.GetOrgLabelOutdatedArtifacts)
	organizationUpdateAccessControlRequired.GET("/devguard-secrets/", secretController.OrgList)
	organizationUpdateAccessControlRequired.POST("/devguard-secrets/", secretController.OrgCreate)
	organizationUpdateAccessControlRequired.DELETE("/devguard-secrets/:id/", secretController.OrgDelete)
	organizationUpdateAccessControlRequired.GET("/pats/", patController.ListByOrg)
	organizationUpdateAccessControlRequired.POST("/members/", orgController.InviteMember)
	organizationUpdateAccessControlRequired.POST("/integrations/jira/test-and-save/", integrationController.TestAndSaveJiraIntegration)
	organizationUpdateAccessControlRequired.POST("/integrations/redmine/test-and-save/", integrationController.TestAndSaveRedmineIntegration)
	organizationUpdateAccessControlRequired.GET("/integrations/redmine/:redmine_integration_id/properties/", integrationController.GetRedmineIntegrationProperties)
	organizationUpdateAccessControlRequired.PUT("/integrations/redmine/:redmine_integration_id/settings/", integrationController.UpdateRedmineIntegrationSettings)
	organizationUpdateAccessControlRequired.POST("/integrations/webhook/test-and-save/", webhookIntegration.OrgSave)
	organizationUpdateAccessControlRequired.POST("/integrations/webhook/test/", webhookIntegration.OrgTest)
	organizationUpdateAccessControlRequired.POST("/policies/", policyController.CreatePolicy)
	organizationUpdateAccessControlRequired.POST("/integrations/gitlab/test-and-save/", integrationController.TestAndSaveGitlabIntegration)
	organizationUpdateAccessControlRequired.POST("/pats/", patController.CreateForOrg)
	organizationUpdateAccessControlRequired.POST("/labels/", labelController.Create)

	organizationUpdateAccessControlRequired.DELETE("/policies/:policyID/", policyController.DeletePolicy)
	organizationUpdateAccessControlRequired.DELETE("/integrations/gitlab/:gitlab_integration_id/", integrationController.DeleteGitLabAccessToken)
	organizationUpdateAccessControlRequired.DELETE("/members/:userID/", orgController.RemoveMember)
	organizationUpdateAccessControlRequired.DELETE("/invitation/:ID/", orgController.RevokeInvitation)
	organizationUpdateAccessControlRequired.DELETE("/integrations/jira/:jira_integration_id/", integrationController.DeleteJiraAccessToken)
	organizationUpdateAccessControlRequired.DELETE("/integrations/redmine/:redmine_integration_id/", integrationController.DeleteRedmineAccessToken)
	organizationUpdateAccessControlRequired.DELETE("/integrations/webhook/:id/", webhookIntegration.OrgDelete)
	organizationUpdateAccessControlRequired.DELETE("/pats/:tokenID/", patController.DeleteByOrg)
	organizationUpdateAccessControlRequired.DELETE("/labels/:labelID/", labelController.Delete)

	organizationUpdateAccessControlRequired.PATCH("/", orgController.Update)
	organizationUpdateAccessControlRequired.PUT("/policies/:policyID/", policyController.UpdatePolicy)
	organizationUpdateAccessControlRequired.PUT("/members/:userID/", orgController.ChangeRole)
	organizationUpdateAccessControlRequired.PUT("/integrations/webhook/:id/", webhookIntegration.OrgUpdate)
	organizationUpdateAccessControlRequired.PUT("/labels/:labelID/", labelController.Update)

	return OrgRouter{Group: organizationRouter}
}
