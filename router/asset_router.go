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
	"github.com/l3montree-dev/devguard/middlewares"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
)

type AssetRouter struct {
	*echo.Group
}

func NewAssetRouter(
	projectGroup ProjectRouter,
	assetController *controllers.AssetController,
	dependencyProxyController *dependencyfirewall.DependencyProxyController,
	assetVersionController *controllers.AssetVersionController,
	statisticsController *controllers.StatisticsController,
	componentController *controllers.ComponentController,
	intotoController *controllers.InToToController,
	integrationController *controllers.IntegrationController,
	scanController *controllers.ScanController,
	patController *controllers.PatController,
	logController *controllers.LogController,
	complianceComponentController *controllers.ComplianceComponentController,
	complianceCatalogController *controllers.ComplianceCatalogController,
	labelController *controllers.LabelController,
	secretController *controllers.SecretController,
	webhookIntegration *controllers.WebhookController,
	teamController *controllers.TeamController,
	artifactController *controllers.ArtifactController,
) AssetRouter {
	/**
	Asset scoped router
	All routes below this line are scoped to a specific asset.
	*/

	assetRouter := projectGroup.Group.Group("/assets/:assetSlug", middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionRead))
	assetRouter.GET("/", assetController.Read)

	assetRouter.GET("/number-of-exploits/", statisticsController.GetCVESWithKnownExploits)
	assetRouter.GET("/components/licenses/", componentController.AssetLicenseDistribution)
	assetRouter.GET("/config-files/:config-file/", assetController.GetConfigFile)
	assetRouter.GET("/dependency-proxy-urls/", dependencyProxyController.GetAssetDependencyProxyURLs, middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite))
	assetRouter.GET("/dependency-proxy/cache-stats/", dependencyProxyController.GetSecretCacheStats, middlewares.NeededScope([]string{"manage"}), middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionUpdate))
	assetRouter.GET("/refs/", assetVersionController.GetAssetVersionsByAssetID)
	assetRouter.GET("/stats/risk-history/", statisticsController.GetAssetRiskHistory)
	assetRouter.GET("/stats/labels/", labelController.ListUniqueLabelsOnAssetLevel)
	assetRouter.GET("/stats/label-statistics/", statisticsController.GetAssetLabelStatistics)
	assetRouter.GET("/stats/label-statistics/tree/", statisticsController.GetAssetLabelArtifactTree)
	assetRouter.GET("/stats/label-statistics/asset-versions/", statisticsController.GetAssetLabelAssetVersions)
	assetRouter.GET("/stats/label-statistics/known-exploited-vulns/cves/", statisticsController.GetAssetLabelKnownExploitedCVEs)
	assetRouter.GET("/stats/label-statistics/known-exploited-vulns/cves/tree/", statisticsController.GetAssetLabelKnownExploitedCVETree)
	assetRouter.GET("/stats/label-statistics/known-exploited-vulns/cves/asset-versions/", statisticsController.GetAssetLabelKnownExploitedCVEAssetVersions)
	assetRouter.GET("/stats/label-statistics/malicious-packages/", statisticsController.GetAssetLabelMaliciousPackages)
	assetRouter.GET("/stats/label-statistics/malicious-packages/tree/", statisticsController.GetAssetLabelMaliciousPackageTree)
	assetRouter.GET("/stats/label-statistics/malicious-packages/asset-versions/", statisticsController.GetAssetLabelMaliciousPackageAssetVersions)
	assetRouter.GET("/stats/label-statistics/outdated-artifacts/", statisticsController.GetAssetLabelOutdatedArtifacts)
	assetRouter.GET("/impact/", componentController.SearchImpactByAsset)
	assetRouter.GET("/impact/tree/", componentController.GetImpactTreeByAsset)
	assetRouter.GET("/impact/asset-versions/", componentController.GetImpactAssetVersionsByAsset)
	assetRouter.GET("/in-toto/root.layout.json/", intotoController.RootLayout)
	assetRouter.GET("/members/", assetController.Members)
	assetRouter.GET("/pipeline/", assetController.PipelineStatus)
	assetRouter.GET("/badges/:badge/", assetController.GetBadges)
	assetRouter.GET("/csaf.json/", artifactController.AssetCSAFJSON)
	assetRouter.GET("/logs/", logController.ListPagedForAsset, middlewares.NeededScope([]string{"scan"}), middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionUpdate))
	assetRouter.GET("/compliance-postures/catalogs/", complianceCatalogController.AssetListCatalogs)
	assetRouter.GET("/compliance-components/", complianceComponentController.AssetList)
	assetRouter.GET("/compliance-components/:complianceComponentID/", complianceComponentController.AssetDetails)

	assetRouter.DELETE("/", assetController.Delete, middlewares.NeededScope([]string{"manage"}), middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionDelete))
	// only asset admins are allowed to export an asset
	assetRouter.GET("/export/", assetController.ExportAsset, middlewares.NeededScope([]string{"manage"}), middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionDelete))
	assetRouter.GET("/secrets/", assetController.GetSecrets, middlewares.NeededScope([]string{"manage"}), middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionUpdate))
	assetRouter.GET("/labels/", labelController.ListOnAssetLevel)
	assetRouter.GET("/teams/", teamController.ListOfAsset)

	assetRouter.POST("/signing-key/", assetController.AttachSigningKey, middlewares.NeededScope([]string{"scan"}), middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite))
	assetRouter.POST("/in-toto/", intotoController.Create, middlewares.NeededScope([]string{"scan"}), middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite))

	assetRouter.PUT("/config-files/:config-file/", assetController.UpdateConfigFile, middlewares.NeededScope([]string{"manage"}), middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionUpdate))

	assetRouter.DELETE("/", assetController.Delete, middlewares.NeededScope([]string{"manage"}), middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionDelete))

	assetUpdateAccessControlRequired := assetRouter.Group("", middlewares.NeededScope([]string{"manage"}), middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionUpdate))

	assetUpdateAccessControlRequired.GET("/pats/", patController.ListByAsset)
	assetUpdateAccessControlRequired.GET("/devguard-secrets/", secretController.AssetList)

	assetUpdateAccessControlRequired.POST("/devguard-secrets/", secretController.AssetCreate)
	assetUpdateAccessControlRequired.POST("/sbom-file/", scanController.ScanSbomFile)
	assetUpdateAccessControlRequired.POST("/integrations/gitlab/autosetup/", integrationController.AutoSetup)
	assetUpdateAccessControlRequired.POST("/members/", assetController.InviteMembers)
	assetUpdateAccessControlRequired.POST("/retention-policy/test/", assetController.TestAssetVersionRetentionPolicy)
	assetUpdateAccessControlRequired.POST("/refs/", assetVersionController.Create)
	assetUpdateAccessControlRequired.POST("/pats/", patController.CreateForAsset)
	assetUpdateAccessControlRequired.POST("/pipeline-trigger/", assetController.RunDaemonPipeline)
	assetUpdateAccessControlRequired.POST("/labels/", labelController.Create)
	assetUpdateAccessControlRequired.POST("/integrations/webhook/test-and-save/", webhookIntegration.AssetSave)
	assetUpdateAccessControlRequired.POST("/integrations/webhook/test/", webhookIntegration.AssetTest)

	assetUpdateAccessControlRequired.PUT("/members/:userID/", assetController.ChangeRole)
	assetUpdateAccessControlRequired.PUT("/members/invitations/:invitationID/", assetController.ChangeInvitationRole)
	assetUpdateAccessControlRequired.PUT("/labels/:labelID/", labelController.Update)
	assetUpdateAccessControlRequired.PUT("/integrations/webhook/:id/", webhookIntegration.AssetUpdate)
	assetUpdateAccessControlRequired.PUT("/teams/:teamID/", teamController.SetRoleInAsset)
	assetUpdateAccessControlRequired.PATCH("/", assetController.Update)

	assetUpdateAccessControlRequired.DELETE("/members/:userID/", assetController.RemoveMember)
	assetUpdateAccessControlRequired.DELETE("/members/invitations/:invitationID/", assetController.RemoveInvitation)
	assetUpdateAccessControlRequired.DELETE("/pats/:tokenID/", patController.DeleteByAsset)
	assetUpdateAccessControlRequired.POST("/compliance-postures/catalogs/", complianceCatalogController.AssetSaveCatalog)
	assetUpdateAccessControlRequired.DELETE("/compliance-postures/catalogs/:name/", complianceCatalogController.AssetDeleteCatalog)
	assetUpdateAccessControlRequired.POST("/compliance-components/", complianceComponentController.AssetUpload)
	assetUpdateAccessControlRequired.DELETE("/compliance-components/:complianceComponentID/", complianceComponentController.AssetDelete)
	assetUpdateAccessControlRequired.DELETE("/labels/:labelID/", labelController.Delete)
	assetUpdateAccessControlRequired.DELETE("/teams/:teamID/", teamController.RemoveFromAsset)
	assetUpdateAccessControlRequired.DELETE("/devguard-secrets/:id/", secretController.AssetDelete)
	assetUpdateAccessControlRequired.DELETE("/integrations/webhook/:id/", webhookIntegration.AssetDelete)

	return AssetRouter{Group: assetRouter}
}
