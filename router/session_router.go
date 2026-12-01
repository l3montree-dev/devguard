// Copyright (C) 2025 l3montree GmbH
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

type SessionRouter struct {
	*echo.Group
}

func NewSessionRouter(
	apiV1Router APIV1Router,
	adminClient shared.PublicClient,
	configService shared.ConfigService,
	patService shared.PersonalAccessTokenService,
	externalEntityProviderService shared.ExternalEntityProviderService,
	externalEntityProviderController *controllers.ExternalEntityProviderController,
	integrationController *controllers.IntegrationController,
	orgController *controllers.OrgController,
	scanController *controllers.ScanController,
	attestationController *controllers.AttestationController,
	patController *controllers.PatController,
	slsaController *controllers.SLSAController,
	assetRepository shared.AssetRepository,
	projectRepository shared.ProjectRepository,
	organizationRepository shared.OrganizationRepository,
	casbinRBACProvider shared.RBACProvider,
	orgService shared.OrgService,
	assetVersionRepository shared.AssetVersionRepository,
	patVerifier shared.PersonalAccessTokenService,
) SessionRouter {
	sessionRouter := apiV1Router.Group.Group("",
		middlewares.SessionMiddleware(adminClient, configService, patVerifier),
		middlewares.ExternalEntityProviderOrgSyncMiddleware(externalEntityProviderService),
	)

	sessionRouter.GET("/trigger-sync/", externalEntityProviderController.TriggerOrgSync, middlewares.NeededScope([]string{"manage"}))
	sessionRouter.GET("/oauth2/gitlab/:integrationName/", integrationController.GitLabOauth2Login)
	sessionRouter.GET("/oauth2/gitlab/callback/:integrationName/", integrationController.GitLabOauth2Callback)
	sessionRouter.GET("/whoami/", controllers.Whoami)
	sessionRouter.GET("/integrations/repositories/", integrationController.SessionListRepositories)
	sessionRouter.POST("/accept-invitation/", orgController.AcceptInvitation, middlewares.NeededScope([]string{"manage"}))

	sessionRouter.GET("/resolve/", orgController.ResolvePermalink)

	/**
	Following routes are asset routes which are registered on sessionRouter because of fast access.
	They do ALL need to have an assetScopedRBAC middleware applied to them.
	*/
	middlewareStack := []echo.MiddlewareFunc{
		middlewares.NeededScope([]string{"scan"}),
		middlewares.AssetNameMiddleware(),
		middlewares.ResourceFetchMiddleware(casbinRBACProvider, orgService, projectRepository, assetRepository),
		middlewares.MultiOrganizationMiddlewareRBAC(),
		middlewares.ProjectAccessControl(shared.ObjectProject, shared.ActionRead),
		middlewares.AssetAccessControl(shared.ObjectAsset, shared.ActionRead),
		middlewares.DisallowPublicRequests,
	}

	fastAccessRoutes := sessionRouter.Group("",
		append(middlewareStack, middlewares.ScanMiddleware(assetVersionRepository))...,
	)

	vexFastAccessRoutes := sessionRouter.Group("", middlewareStack...)

	fastAccessRoutes.POST("/scan/", scanController.ScanDependencyVulnFromProject)
	vexFastAccessRoutes.POST("/vex/", scanController.UploadVEX)
	fastAccessRoutes.POST("/sarif-scan/", scanController.FirstPartyVulnScan)
	fastAccessRoutes.POST("/attestations/", attestationController.Create)

	/**
	Personal access token router
	This does not happen in a org or anything.
	We only need to make sure, that the user is logged in (sessionRouter)
	*/
	patRouter := sessionRouter.Group("/pats", middlewares.NeededScope([]string{"manage"}))
	patRouter.GET("/", patController.List)
	patRouter.POST("/", patController.Create)
	patRouter.POST("/revoke-by-private-key/", patController.RevokeByPrivateKey)
	patRouter.DELETE("/:tokenID/", patController.Delete)

	return SessionRouter{
		Group: sessionRouter,
	}
}

// Note: external entity provider middlewares live in the `middlewares` package.
