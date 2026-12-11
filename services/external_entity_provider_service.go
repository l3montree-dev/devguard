package services

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/transformer"

	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type externalEntityProviderService struct {
	projectService         shared.ProjectService
	assetRepository        shared.AssetRepository
	projectRepository      shared.ProjectRepository
	rbacProvider           shared.RBACProvider
	singleFlightGroup      *singleflight.Group
	organizationRepository shared.OrganizationRepository
	assetService           shared.AssetService
}

var _ shared.ExternalEntityProviderService = (*externalEntityProviderService)(nil) // Ensure externalEntityProviderService implements shared.ExternalEntityProviderService interface

func NewExternalEntityProviderService(
	projectService shared.ProjectService,
	assetService shared.AssetService,
	assetRepository shared.AssetRepository,
	projectRepository shared.ProjectRepository,
	rbacProvider shared.RBACProvider,
	organizationRepository shared.OrganizationRepository,

) externalEntityProviderService {
	return externalEntityProviderService{
		projectService:         projectService,
		assetRepository:        assetRepository,
		projectRepository:      projectRepository,
		rbacProvider:           rbacProvider,
		singleFlightGroup:      &singleflight.Group{},
		organizationRepository: organizationRepository,
		assetService:           assetService,
	}
}

func (s externalEntityProviderService) TriggerSync(ctx shared.Context) error {
	org := shared.GetOrg(ctx)
	if org.IsExternalEntity() {
		// Trigger the sync for the external entity provider projects
		err := s.RefreshExternalEntityProviderProjects(ctx, org, shared.GetSession(ctx))
		if err != nil {
			return echo.NewHTTPError(500, "could not trigger sync").WithInternal(err)
		}
		return ctx.NoContent(204)
	}
	return echo.NewHTTPError(400, "organization is not an external entity provider")
}

func (s externalEntityProviderService) TriggerOrgSync(ctx shared.Context) error {
	if shared.GetSession(ctx).GetSessionActorType() != shared.SessionActorUser {
		return echo.NewHTTPError(403, "only users can trigger a sync for external entity provider organizations").WithInternal(shared.ErrAccessDenied)
	}
	orgs, err := s.SyncOrgs(ctx)
	if err != nil {
		return echo.NewHTTPError(500, "could not sync organizations").WithInternal(err)
	}

	return ctx.JSON(200, utils.Map(orgs, func(o *models.Org) dtos.Org {
		return transformer.OrgDTOFromModel(*o)
	}))
}

func (s externalEntityProviderService) SyncOrgs(ctx shared.Context) ([]*models.Org, error) {
	// return the enabled git providers as well
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	ownerID := shared.GetSession(ctx).GetActorID()
	ownerType := shared.GetSession(ctx).GetSessionActorType()
	if ownerType != shared.SessionActorUser {
		return nil, fmt.Errorf("only users can trigger a sync for external entity provider organizations")
	}

	orgs, err, _ := s.singleFlightGroup.Do("syncOrgs/"+ownerID, func() (any, error) {
		orgs, err := thirdPartyIntegration.ListOrgs(ctx)
		if err != nil {
			return nil, fmt.Errorf("could not list organizations: %w", err)
		}

		orgsPtr := utils.Map(orgs, utils.Ptr)

		// make sure, that the third party organizations exists inside the database
		if err := s.organizationRepository.Upsert(ctx.Request().Context(), nil, &orgsPtr, []clause.Column{
			{Name: "external_entity_provider_id"},
		}, nil); err != nil {
			return nil, fmt.Errorf("could not upsert organizations: %w", err)
		}

		// make sure the user is a member of the organizations
		for _, org := range orgsPtr {
			if err := shared.BootstrapOrg(ctx.Request().Context(), s.rbacProvider.GetDomainRBAC(org.GetID().String()), ownerID, shared.RoleMember); err != nil {
				slog.Warn("could not bootstrap organization", "orgID", org.GetID(), "err", err)
			}
		}

		return orgsPtr, nil
	})

	if err != nil {
		return nil, fmt.Errorf("could not sync organizations: %w", err)
	}

	return orgs.([]*models.Org), nil
}

func (s externalEntityProviderService) RefreshExternalEntityProviderProjects(ctx shared.Context, org models.Org, session shared.AuthSession) error {
	ownerID, ownerType := session.GetActorID(), session.GetSessionActorType()
	if ownerType != shared.SessionActorUser {
		return fmt.Errorf("only users can trigger a sync for external entity provider projects")
	}
	_, err, shared := s.singleFlightGroup.Do(org.ID.String()+"/"+ownerID, func() (any, error) {
		if org.ExternalEntityProviderID == nil {
			return nil, fmt.Errorf("organization %s does not have an external entity provider configured", org.GetID())
		}

		domainRBAC := s.rbacProvider.GetDomainRBAC(org.GetID().String())
		allowedProjects, err := domainRBAC.GetAllProjectsForSession(ctx.Request().Context(), session)
		if err != nil {
			return nil, fmt.Errorf("could not get allowed projects for user %s: %w", ownerID, err)
		}

		allowedAssets, err := domainRBAC.GetAllAssetsForSession(ctx.Request().Context(), session)
		if err != nil {
			return nil, fmt.Errorf("could not get allowed assets for user %s: %w", ownerID, err)
		}

		projects, roles, err := s.fetchExternalProjects(ctx, ownerID, *org.ExternalEntityProviderID)
		if err != nil {
			return nil, err
		}

		created, updated, err := s.upsertProjects(ctx.Request().Context(), org, projects, *org.ExternalEntityProviderID)
		if err != nil {
			return nil, err
		}

		if err := s.enableCommunityPoliciesForNewProjects(ctx.Request().Context(), created); err != nil {
			return nil, err
		}

		projectsMap := s.createProjectsMap(ctx.Request().Context(), created, updated)

		assets, err := s.syncProjectsAndAssets(ctx, domainRBAC, ownerID, projects, roles, append(created, updated...))
		if err != nil {
			return nil, err
		}

		assetsMap := make(map[string]struct{}, len(assets))
		for _, asset := range assets {
			assetsMap[asset.ID.String()] = struct{}{}
		}

		s.revokeAccessForRemovedProjects(ctx.Request().Context(), domainRBAC, ownerID, allowedProjects, projectsMap)
		s.revokeAccessForRemovedAssets(ctx.Request().Context(), domainRBAC, ownerID, allowedAssets, assetsMap)

		return nil, nil
	})

	slog.Info("external entity provider projects sync completed", "orgID", org.GetID(), "user", ownerID, "shared", shared)
	return err
}

func (s externalEntityProviderService) fetchExternalProjects(ctx shared.Context, user, providerID string) ([]models.Project, []shared.Role, error) {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	projects, roles, err := thirdPartyIntegration.ListGroups(ctx.Request().Context(), user, providerID)
	if err != nil {
		return nil, nil, fmt.Errorf("could not list projects for user %s: %w", user, err)
	}
	return projects, roles, nil
}

func (s externalEntityProviderService) upsertProjects(ctx context.Context, org models.Org, projects []models.Project, providerID string) ([]models.Project, []models.Project, error) {
	// make sure the projects exist inside the database
	toUpsert := make([]*models.Project, 0, len(projects))
	for i := range projects {
		toUpsert = append(toUpsert, &projects[i])
		projects[i].OrganizationID = org.GetID() // ensure the organization ID is set
	}

	createdPtrs, updatedPtrs, err := s.projectRepository.UpsertSplit(ctx, nil, providerID, toUpsert)
	if err != nil {
		return nil, nil, fmt.Errorf("could not upsert projects: %w", err)
	}

	// Convert pointers to values
	created := make([]models.Project, len(createdPtrs))
	for i, ptr := range createdPtrs {
		created[i] = *ptr
	}

	updated := make([]models.Project, len(updatedPtrs))
	for i, ptr := range updatedPtrs {
		updated[i] = *ptr
	}

	slog.Info("upserted projects from external entity provider", "created", len(created), "updated", len(updated))
	return created, updated, nil
}

func (s externalEntityProviderService) enableCommunityPoliciesForNewProjects(ctx context.Context, created []models.Project) error {
	for _, project := range created {
		if err := s.projectRepository.EnableCommunityManagedPolicies(ctx, nil, project.ID); err != nil {
			return fmt.Errorf("could not enable community managed policies for project %s: %w", project.Slug, err)
		}
		slog.Info("enabled community managed policies for project", "projectSlug", project.Slug, "projectID", project.ID)
	}
	return nil
}

func (s externalEntityProviderService) createProjectsMap(ctx context.Context, created, updated []models.Project) map[string]struct{} {
	projectsMap := make(map[string]struct{}, len(created)+len(updated))
	for _, project := range append(created, updated...) {
		projectsMap[project.ID.String()] = struct{}{}
	}
	return projectsMap
}

func (s externalEntityProviderService) syncProjectsAndAssets(ctx shared.Context, domainRBAC shared.AccessControl, user string, originalProjects []models.Project, roles []shared.Role, projects []models.Project) ([]*models.Asset, error) {
	wg := utils.ErrGroup[[]*models.Asset](10)
	for i, project := range projects {
		wg.Go(func() ([]*models.Asset, error) {
			assets, err := s.syncSingleProject(ctx, domainRBAC, user, &originalProjects[i], roles[i], &project)
			if err != nil {
				slog.Error("could not sync project", "projectSlug", project.Slug, "projectID", project.ID, "err", err)
				// swallow the error right here
				return nil, nil
			}
			return assets, nil
		})

	}
	assets, err := wg.WaitAndCollect()
	if err != nil {
		return nil, err
	}

	// flatten the assets slice
	return utils.Flat(assets), nil
}

func (s externalEntityProviderService) syncSingleProject(ctx shared.Context, domainRBAC shared.AccessControl, user string, originalProject *models.Project, userRole shared.Role, project *models.Project) ([]*models.Asset, error) {
	if err := s.projectService.BootstrapProject(ctx.Request().Context(), domainRBAC, originalProject); err != nil {
		return nil, fmt.Errorf("could not bootstrap project: %w", err)
	}

	if err := s.updateUserRole(ctx.Request().Context(), domainRBAC, user, userRole, project.ID.String()); err != nil {
		return nil, err
	}

	return s.syncProjectAssets(ctx, user, project)
}

func (s externalEntityProviderService) updateUserRole(ctx context.Context, domainRBAC shared.AccessControl, user string, userRole shared.Role, projectID string) error {
	currentRole, _ := domainRBAC.GetProjectRole(user, projectID) // swallow the error here - if an error happens means the user is not part of the project

	if currentRole == userRole || userRole == "" {
		return nil // user already has the correct role
	}

	if err := domainRBAC.RevokeRoleInProject(ctx, shared.NewSession(user, shared.SessionActorUser, nil, false), currentRole, projectID); err != nil {
		slog.Warn("could not revoke role for user", "user", user, "role", currentRole, "projectID", projectID, "err", err)
		// we don't care if the user does not have the role
	}

	if err := domainRBAC.GrantRoleInProject(ctx, shared.NewSession(user, shared.SessionActorUser, nil, false), userRole, projectID); err != nil {
		slog.Warn("could not grant role for user", "user", user, "role", userRole, "projectID", projectID, "err", err)
		// we don't care if the user already has the role
	}

	return nil
}

func (s externalEntityProviderService) updateUserRoleInAsset(ctx context.Context, domainRBAC shared.AccessControl, user string, userRole shared.Role, assetID string) error {
	currentRole, _ := domainRBAC.GetAssetRole(user, assetID) // swallow the error here - if an error happens means the user is not part of the asset

	if currentRole == userRole || userRole == "" {
		return nil // user already has the correct role
	}
	if err := domainRBAC.RevokeRoleInAsset(ctx, shared.NewSession(user, shared.SessionActorUser, nil, false), currentRole, assetID); err != nil {
		slog.Warn("could not revoke role for user", "user", user, "role", currentRole, "assetID", assetID, "err", err)
		// we don't care if the user does not have the role
	}

	if err := domainRBAC.GrantRoleInAsset(ctx, shared.NewSession(user, shared.SessionActorUser, nil, false), userRole, assetID); err != nil {
		slog.Warn("could not grant role for user", "user", user, "role", userRole, "assetID", assetID, "err", err)
		// we don't care if the user already has the role
	}

	return nil
}

func (s externalEntityProviderService) syncProjectAssets(ctx shared.Context, user string, project *models.Project) ([]*models.Asset, error) {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	domainRBAC := shared.GetRBAC(ctx)

	assets, roles, err := thirdPartyIntegration.ListProjects(ctx.Request().Context(), user, *project.ExternalEntityProviderID, *project.ExternalEntityID)
	if err != nil {
		return nil, fmt.Errorf("could not list assets for project %s: %w", project.Slug, err)
	}

	// ensure the assets exist in the database
	toUpsert := make([]*models.Asset, 0, len(assets))
	for i := range assets {
		assets[i].ProjectID = project.ID
		toUpsert = append(toUpsert, &assets[i])
	}

	if err := s.assetRepository.Upsert(ctx.Request().Context(), nil, &toUpsert, []clause.Column{
		{Name: "external_entity_provider_id"},
		{Name: "external_entity_id"},
	}, []string{"project_id", "slug", "description", "name", "avatar"}); err != nil {
		return nil, fmt.Errorf("could not upsert assets for project %s: %w", project.Slug, err)
	}

	for i, asset := range toUpsert {
		if err := s.assetService.BootstrapAsset(ctx.Request().Context(), domainRBAC, asset); err != nil {
			slog.Error("could not bootstrap asset", "slug", asset.Slug, "err", err)
			continue
		}

		// make sure to update the role for the user on the asset
		if err := s.updateUserRoleInAsset(ctx.Request().Context(), domainRBAC, user, roles[i], asset.ID.String()); err != nil {
			slog.Error("could not update user role", "user", user, "assetID", asset.ID, "err", err)
			continue
		}
	}

	return toUpsert, nil
}

func (s externalEntityProviderService) revokeAccessForRemovedProjects(ctx context.Context, domainRBAC shared.AccessControl, user string, allowedProjects []string, projectsMap map[string]struct{}) {
	// maybe we need to revoke some access for projects that no longer exist
	for _, project := range allowedProjects {
		if _, ok := projectsMap[project]; !ok {
			// project no longer exists, revoke access
			if err := domainRBAC.RevokeAllRolesInProjectForUser(ctx, user, project); err != nil {
				slog.Warn("could not revoke all roles for user", "user", user, "projectID", project, "err", err)
			}
		}
	}
}

func (s externalEntityProviderService) revokeAccessForRemovedAssets(ctx context.Context, domainRBAC shared.AccessControl, user string, allowedAssets []string, assetsMap map[string]struct{}) {
	// maybe we need to revoke some access for assets that no longer exist
	for _, asset := range allowedAssets {
		if _, ok := assetsMap[asset]; !ok {
			// asset no longer exists, revoke access
			if err := domainRBAC.RevokeAllRolesInAssetForUser(ctx, user, asset); err != nil {
				slog.Warn("could not revoke all roles for user", "user", user, "assetID", asset, "err", err)
			}
		}
	}
}

func (s externalEntityProviderService) CollectGarbage(ctx context.Context) error {
	// we need to inspect which project and which asset does not have any members anymore - if its part of an external entity provider
	return s.assetRepository.GetDB(ctx, nil).Transaction(func(tx *gorm.DB) error {
		// WHERE c.reached NOT IN ('role::owner', 'role::admin', 'role::member')
		// those are org scoped roles - project roles have the format project::<project_id>|role::<role_name> and asset roles have the format asset::<asset_id>|role::<role_name>
		// thus if we find an org admin or an org owner, those won't keep the project or asset alive
		// only collect entities of providers which also manage the membership of the org (e.g. gitlab orgs).
		// providers like the k8s image inventory only push content into a regular org and clean up on their own

		assetsDeleted := tx.Exec(`
WITH RECURSIVE closure AS (
    SELECT v0 AS start_user, v2 AS domain, v1 AS reached
    FROM casbin_rule
    WHERE ptype = 'g' AND v0 LIKE 'user::%'
    UNION
    SELECT c.start_user, c.domain, cr.v1
    FROM closure c
    JOIN casbin_rule cr ON cr.ptype = 'g' AND cr.v0 = c.reached AND cr.v2 = c.domain
    WHERE c.reached NOT IN ('role::owner', 'role::admin', 'role::member')
),
reachable_assets AS (
    SELECT DISTINCT domain, (regexp_match(reached, '^asset::(.+)\|role::(member|admin)$'))[1] AS asset_id
    FROM closure
    WHERE reached LIKE 'asset::%|role::member' OR reached LIKE 'asset::%|role::admin'
)
DELETE FROM assets a
USING projects p, organizations o
WHERE p.id = a.project_id
AND o.id = p.organization_id
AND a.external_entity_provider_id IS NOT NULL
AND a.external_entity_provider_id = o.external_entity_provider_id
AND NOT EXISTS (
    SELECT 1 FROM reachable_assets ra
    WHERE ra.domain = 'domain::' || p.organization_id
      AND ra.asset_id = a.id::text
);
		`)
		if assetsDeleted.Error != nil {
			return assetsDeleted.Error
		}

		projectsDeleted := tx.Exec(`
WITH RECURSIVE closure AS (
    SELECT v0 AS start_user, v2 AS domain, v1 AS reached
    FROM casbin_rule
    WHERE ptype = 'g' AND v0 LIKE 'user::%'
    UNION
    SELECT c.start_user, c.domain, cr.v1
    FROM closure c
    JOIN casbin_rule cr ON cr.ptype = 'g' AND cr.v0 = c.reached AND cr.v2 = c.domain
    WHERE c.reached NOT IN ('role::owner', 'role::admin', 'role::member')
),
reachable_projects AS (
    SELECT DISTINCT domain, (regexp_match(reached, '^project::(.+)\|role::(member|admin)$'))[1] AS project_id
    FROM closure
    WHERE reached LIKE 'project::%|role::member' OR reached LIKE 'project::%|role::admin'
)
DELETE FROM projects p
USING organizations o
WHERE o.id = p.organization_id
AND p.external_entity_provider_id IS NOT NULL
AND p.external_entity_provider_id = o.external_entity_provider_id
AND NOT EXISTS (
    SELECT 1 FROM reachable_projects rp
    WHERE rp.domain = 'domain::' || p.organization_id
      AND rp.project_id = p.id::text
);
		`)
		if projectsDeleted.Error != nil {
			return projectsDeleted.Error
		}

		slog.Info("collected garbage", "assetsDeleted", assetsDeleted.RowsAffected, "projectsDeleted", projectsDeleted.RowsAffected)

		return nil
	})
}
