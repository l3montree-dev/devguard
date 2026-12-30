// Copyright (C) 2026 Tim Bastin, l3montree GmbH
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
	firstPartyVulnController *controllers.FirstPartyVulnController,
	compliancePostureController *controllers.CompliancePostureController,
	complianceComponentController *controllers.ComplianceComponentController,
	complianceCatalogController *controllers.ComplianceCatalogController,
	componentController *controllers.ComponentController,
	integrationController *controllers.IntegrationController,
	webhookIntegration *controllers.WebhookController,
	secretController *controllers.SecretController,
	externalEntityProviderService shared.ExternalEntityProviderService,
	externalEntityProviderController *controllers.ExternalEntityProviderController,
	logController *controllers.LogController,
	orgService shared.OrgService,
	casbinRBACProvider shared.RBACProvider,
	statisticsController *controllers.StatisticsController,
	patController *controllers.PatController,
	projectRepository shared.ProjectRepository,
	assetRepository shared.AssetRepository,
	labelController *controllers.LabelController,
	teamController *controllers.TeamController,
	scanController *controllers.ScanController,
	vexRuleController *controllers.VEXRuleController,
	externalReferenceController *controllers.ExternalReferenceController,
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

	organizationRouter.GET("/logs/", logController.ListPagedForOrganization, middlewares.NeededScope([]string{"scan"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.GET("/config-files/:config-file/", orgController.GetConfigFile)
	organizationRouter.GET("/dependency-proxy-urls/", dependencyProxyController.GetOrgDependencyProxyURLs, middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionWrite))
	organizationRouter.GET("/dependency-proxy/cache-stats/", dependencyProxyController.GetSecretCacheStats, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.GET("/trigger-sync/", externalEntityProviderController.TriggerSync)
	organizationRouter.GET("/settings/", orgController.AdminSettings, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.GET("/", orgController.Read)
	organizationRouter.GET("/metrics/", orgController.Metrics)
	organizationRouter.GET("/content-tree/", orgController.ContentTree)
	organizationRouter.GET("/first-party-vulns/", firstPartyVulnController.ListByOrgPaged, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.GET("/compliance-postures/", compliancePostureController.OrgListPaged)
	organizationRouter.GET("/compliance-postures/oscal/", compliancePostureController.OrgGetOSCAL)
	organizationRouter.GET("/compliance-postures/stats/", compliancePostureController.OrgStats)

	organizationRouter.GET("/compliance-postures/catalogs/", complianceCatalogController.OrgListCatalogs)
	organizationRouter.POST("/compliance-postures/catalogs/", complianceCatalogController.OrgSaveCatalog, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.DELETE("/compliance-postures/catalogs/:name/", complianceCatalogController.OrgDeleteCatalog, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))

	organizationRouter.POST("/compliance-components/", complianceComponentController.OrgUpload, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationRouter.DELETE("/compliance-components/:complianceComponentID/", complianceComponentController.OrgDelete, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))

	organizationRouter.GET("/compliance-components/", complianceComponentController.OrgList)
	organizationRouter.GET("/compliance-components/:complianceComponentID/", complianceComponentController.OrgDetails)

	organizationRouter.GET("/compliance-postures/:controlHash/", compliancePostureController.OrgRead)
	organizationRouter.POST("/compliance-postures/:controlHash/", compliancePostureController.OrgCreateEvent, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionWrite))

	organizationRouter.POST("/compliance-postures/:controlHash/components/:complianceComponentID/", complianceComponentController.OrgCreateStatement, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionWrite))

	organizationRouter.PUT("/compliance-postures/components/:statementID/", complianceComponentController.OrgUpdateStatement, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionWrite))
	organizationRouter.DELETE("/compliance-postures/components/:statementID/", complianceComponentController.OrgDeleteStatement, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionWrite))

	organizationRouter.GET("/members/", orgController.Members)
	organizationRouter.GET("/projects/", projectController.List)
	organizationRouter.GET("/projects/search/", projectController.SearchProjectsWithSubProjectsAndAssets)
	organizationRouter.GET("/integrations/repositories/", integrationController.OrgListRepositories)
	organizationRouter.GET("/labels/", labelController.ListOnOrgLevel)
	organizationRouter.GET("/teams/", teamController.List)
	organizationRouter.GET("/teams/:teamID/", teamController.Read)
	organizationRouter.GET("/teams/:teamID/members/", teamController.ListMembers)

	organizationRouter.POST("/projects/", projectController.Create, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectProject, shared.ActionCreate))

	organizationRouter.PUT("/config-files/:config-file/", orgController.UpdateConfigFile, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))

	organizationRouter.DELETE("/", orgController.Delete, middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionDelete))

	organizationUpdateAccessControlRequired := organizationRouter.Group("", middlewares.NeededScope([]string{"manage"}), middlewares.OrganizationAccessControlMiddleware(shared.ObjectOrganization, shared.ActionUpdate))
	organizationUpdateAccessControlRequired.GET("/impact/", componentController.SearchImpactByOrganization)
	organizationUpdateAccessControlRequired.GET("/impact/tree/", componentController.GetImpactTreeByOrganization)
	organizationUpdateAccessControlRequired.GET("/impact/asset-versions/", componentController.GetImpactAssetVersionsByOrganization)

	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/tree/", statisticsController.GetOrgLabelArtifactTree)
	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/asset-versions/", statisticsController.GetOrgLabelAssetVersions)
	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/known-exploited-vulns/cves/", statisticsController.GetOrgLabelKnownExploitedCVEs)
	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/known-exploited-vulns/cves/tree/", statisticsController.GetOrgLabelKnownExploitedCVETree)
	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/known-exploited-vulns/cves/asset-versions/", statisticsController.GetOrgLabelKnownExploitedCVEAssetVersions)
	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/malicious-packages/", statisticsController.GetOrgLabelMaliciousPackages)
	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/malicious-packages/tree/", statisticsController.GetOrgLabelMaliciousPackageTree)
	organizationUpdateAccessControlRequired.GET("/stats/label-statistics/malicious-packages/asset-versions/", statisticsController.GetOrgLabelMaliciousPackageAssetVersions)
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
	organizationUpdateAccessControlRequired.POST("/integrations/finish-installation/", integrationController.FinishInstallation)
	organizationUpdateAccessControlRequired.POST("/integrations/gitlab/test-and-save/", integrationController.TestAndSaveGitlabIntegration)
	organizationUpdateAccessControlRequired.POST("/pats/", patController.CreateForOrg)
	organizationUpdateAccessControlRequired.POST("/labels/", labelController.Create)
	organizationUpdateAccessControlRequired.POST("/vex/", scanController.UploadVEX)
	organizationUpdateAccessControlRequired.GET("/vex-rules/datasets/", vexRuleController.ListDatasets)
	organizationUpdateAccessControlRequired.GET("/vex-rules/datasets/:datasetID/packages/", vexRuleController.ListDatasetPackages)
	organizationUpdateAccessControlRequired.GET("/vex-rules/datasets/:datasetID/packages/vulns/", vexRuleController.ListDatasetRulesByPackage)
	organizationUpdateAccessControlRequired.DELETE("/vex-rules/datasets/:datasetID/", vexRuleController.DeleteUploadedDataset)
	organizationUpdateAccessControlRequired.GET("/external-references/", externalReferenceController.List)
	organizationUpdateAccessControlRequired.POST("/external-references/", externalReferenceController.Create)
	organizationUpdateAccessControlRequired.POST("/external-references/sync/", externalReferenceController.Sync)
	organizationUpdateAccessControlRequired.DELETE("/external-references/:url/", externalReferenceController.Delete)
	organizationUpdateAccessControlRequired.POST("/teams/", teamController.Create)
	organizationUpdateAccessControlRequired.POST("/teams/:teamID/members/", teamController.AddMembers)

	organizationUpdateAccessControlRequired.DELETE("/integrations/gitlab/:gitlab_integration_id/", integrationController.DeleteGitLabAccessToken)
	organizationUpdateAccessControlRequired.DELETE("/members/:userID/", orgController.RemoveMember)
	organizationUpdateAccessControlRequired.DELETE("/invitation/:ID/", orgController.RevokeInvitation)
	organizationUpdateAccessControlRequired.DELETE("/integrations/github/:github_installation_id/", integrationController.DeleteGithubInstallation)
	organizationUpdateAccessControlRequired.DELETE("/integrations/jira/:jira_integration_id/", integrationController.DeleteJiraAccessToken)
	organizationUpdateAccessControlRequired.DELETE("/integrations/redmine/:redmine_integration_id/", integrationController.DeleteRedmineAccessToken)
	organizationUpdateAccessControlRequired.DELETE("/integrations/webhook/:id/", webhookIntegration.OrgDelete)
	organizationUpdateAccessControlRequired.DELETE("/pats/:tokenID/", patController.DeleteByOrg)
	organizationUpdateAccessControlRequired.DELETE("/labels/:labelID/", labelController.Delete)
	organizationUpdateAccessControlRequired.DELETE("/teams/:teamID/", teamController.Delete)
	organizationUpdateAccessControlRequired.DELETE("/teams/:teamID/members/:userID/", teamController.RemoveMember)
	organizationUpdateAccessControlRequired.DELETE("/teams/:teamID/members/invitations/:invitationID/", teamController.RemoveInvitation)

	organizationUpdateAccessControlRequired.PATCH("/", orgController.Update)
	organizationUpdateAccessControlRequired.PUT("/members/:userID/", orgController.ChangeRole)
	organizationUpdateAccessControlRequired.PUT("/integrations/webhook/:id/", webhookIntegration.OrgUpdate)
	organizationUpdateAccessControlRequired.PUT("/labels/:labelID/", labelController.Update)
	organizationUpdateAccessControlRequired.PUT("/teams/:teamID/", teamController.Update)

	return OrgRouter{Group: organizationRouter}
}
