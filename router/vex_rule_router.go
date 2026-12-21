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

package router

import (
	"github.com/l3montree-dev/devguard/controllers"
	"github.com/l3montree-dev/devguard/middlewares"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
)

type VEXRuleRouter struct {
	*echo.Group
}

func NewVEXRuleRouter(
	assetRouter AssetRouter,
	assetVersionRouter AssetVersionRouter,
	vexRuleController *controllers.VEXRuleController,
	vexRecommendationController *controllers.VexRuleRecommendationController,
) VEXRuleRouter {
	// VEX rules are scoped to asset versions
	// Read access - anyone who can read the asset version can list and get rules
	ruleGroup := assetRouter.Group.Group("/vex-rules")
	ruleGroup.GET("/", vexRuleController.List)                                                                                       // List all rules for asset version
	ruleGroup.GET("/:ruleId/", vexRuleController.Get)                                                                                // Get single rule by ID
	ruleGroup.POST("/test/", vexRuleController.TestVexRules, middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite)) // Test VEX rules against a given vulnerability

	ruleGroup.GET("/packages/", vexRuleController.ListPackages)
	ruleGroup.GET("/packages/vulns/", vexRuleController.ListByPackage)
	ruleGroup.GET("/recommendations/:dependencyVulnID/", vexRecommendationController.Recommend)
	ruleGroup.GET("/recommendations/", vexRecommendationController.RecommendForAsset)
	ruleGroup.GET("/recommendations/packages/", vexRecommendationController.RecommendationPackagesForAsset)
	ruleGroup.GET("/recommendations/packages/vulns/", vexRecommendationController.RecommendForAssetByPackage)
	ruleGroup.GET("/sources/", vexRuleController.ListSources)
	ruleGroup.GET("/datasets/", vexRuleController.ListDatasets, middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite))
	ruleGroup.GET("/datasets/:dataset/packages/", vexRuleController.ListDatasetPackages, middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite))
	ruleGroup.GET("/datasets/:dataset/packages/vulns/", vexRuleController.ListDatasetRulesByPackage, middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite))
	// Write access - requires asset update permission
	ruleWriteGroup := ruleGroup.Group("", middlewares.NeededScope([]string{"manage"}))
	ruleWriteGroup.POST("/", vexRuleController.Create, middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite))           // Create rule
	ruleWriteGroup.DELETE("/:ruleId/", vexRuleController.Delete, middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite)) // Delete rule by ID
	ruleWriteGroup.DELETE("/datasets/:dataset/", vexRuleController.DeleteUploadedDataset, middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite))
	ruleWriteGroup.POST("/recommendations/accept/", vexRecommendationController.AcceptRecommendations, middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite))
	ruleWriteGroup.POST("/recommendations/:recommendationId/accept/", vexRuleController.AcceptRecommendation, middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionWrite))

	assetVersionRuleGroup := assetVersionRouter.Group.Group("/vex-rules")
	assetVersionRuleGroup.GET("/recommendations/", vexRecommendationController.RecommendForAsset)

	return VEXRuleRouter{Group: ruleGroup}
}
