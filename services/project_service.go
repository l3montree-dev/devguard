package services

import (
	"context"
	"log/slog"

	"github.com/google/uuid"
	"github.com/gosimple/slug"
	"github.com/l3montree-dev/devguard/database"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
)

type projectService struct {
	projectRepository shared.ProjectRepository
	assetRepository   shared.AssetRepository
	labelRepository   shared.LabelRepository
}

var _ shared.ProjectService = (*projectService)(nil) // Ensure projectService implements shared.ProjectService interface

func NewProjectService(projectRepository shared.ProjectRepository, assetRepository shared.AssetRepository, labelRepository shared.LabelRepository) *projectService {
	return &projectService{
		projectRepository: projectRepository,
		assetRepository:   assetRepository,
		labelRepository:   labelRepository,
	}
}

var defaultProjectLabels = []models.Label{
	{
		Label:           "latest",
		Description:     "The artifacts of the most recently created tag",
		BackgroundColor: "#2563eb",
		CelExpression:   utils.Ptr("ref.isLatestByCreatedAt"),
	},
	{
		Label:           "default-branch",
		Description:     "The artifacts of the default branch",
		BackgroundColor: "#16a34a",
		CelExpression:   utils.Ptr("ref.defaultBranch"),
	},
}

func createDefaultProjectLabels(ctx context.Context, tx shared.DB, labelRepository shared.LabelRepository, project models.Project) error {
	if (project.ParentID != nil && *project.ParentID != uuid.Nil) || len(defaultProjectLabels) == 0 {
		return nil
	}
	labels := make([]models.Label, len(defaultProjectLabels))
	for i, label := range defaultProjectLabels {
		label.OrganizationID = project.OrganizationID
		label.ProjectID = &project.ID
		labels[i] = label
	}
	return labelRepository.CreateBatch(ctx, tx, labels)
}

func (s *projectService) ReadBySlug(ctx shared.Context, organizationID uuid.UUID, slug string) (models.Project, error) {
	project, err := s.projectRepository.ReadBySlug(ctx.Request().Context(), nil, organizationID, slug)
	if err != nil {
		return models.Project{}, echo.NewHTTPError(404, "project not found").WithInternal(err)
	}

	// check if it is an external entity
	return project, nil
}

func (s *projectService) FindOrCreateProject(ctx shared.Context, providerID string, orgID uuid.UUID, name string, externalEntityID string, parentID uuid.UUID, description string) (*models.Project, error) {

	project := &models.Project{
		Name:                     name,
		Slug:                     slug.Make(name),
		OrganizationID:           orgID,
		ParentID:                 &parentID,
		Type:                     models.ProjectTypeDynamic,
		ExternalEntityID:         &externalEntityID,
		ExternalEntityProviderID: &providerID,
		Description:              description,
	}
	newProjects, _, err := s.projectRepository.UpsertSplit(ctx.Request().Context(), nil, providerID, []*models.Project{project})
	if err != nil {
		return nil, err
	}

	if len(newProjects) > 0 {
		domainRBAC := shared.GetRBAC(ctx)
		if err := s.BootstrapProject(ctx.Request().Context(), domainRBAC, project); err != nil {
			return nil, err
		}
	}

	return project, nil
}

func (s *projectService) CreateProject(ctx shared.Context, project *models.Project) error {

	newProject := project

	err := s.assetRepository.Transaction(ctx.Request().Context(), func(tx shared.DB) error {
		if err := s.projectRepository.Create(ctx.Request().Context(), tx, newProject); err != nil {
			// check if duplicate key error
			if database.IsDuplicateKeyError(err) {
				// get the project by slug and project id unscoped
				project, err := s.projectRepository.ReadBySlugUnscoped(ctx.Request().Context(), tx, project.OrganizationID, project.Slug)
				if err != nil {
					return echo.NewHTTPError(500, "could not create project").WithInternal(err)
				}

				if err = s.projectRepository.Activate(ctx.Request().Context(), tx, project.GetID()); err != nil {
					return echo.NewHTTPError(500, "could not activate project").WithInternal(err)
				}

				slog.Info("project activated", "projectSlug", project.Slug, "projectID", project.GetID())
				newProject = &project
				// a reactivated project still has its labels
				return nil
			} else {
				return echo.NewHTTPError(500, "could not create project").WithInternal(err)
			}
		}

		return createDefaultProjectLabels(ctx.Request().Context(), tx, s.labelRepository, *newProject)
	})
	if err != nil {
		slog.Error("could not create project", "err", err, "projectSlug", project.Slug, "projectID", project.ID)
		return echo.NewHTTPError(500, "could not create project").WithInternal(err)
	}

	domainRBAC := shared.GetRBAC(ctx)

	if err := s.BootstrapProject(ctx.Request().Context(), domainRBAC, project); err != nil {
		return echo.NewHTTPError(500, "could not bootstrap project").WithInternal(err)
	}

	return nil
}

func (s *projectService) BootstrapProject(ctx context.Context, rbac shared.AccessControl, project *models.Project) error {
	// make sure to keep the organization roles in sync
	// let the organization admin role inherit all permissions from the project admin
	if err := rbac.LinkDomainAndProjectRole(ctx, shared.RoleAdmin, shared.RoleAdmin, project.ID.String()); err != nil {
		return err
	}

	// give the admin of a project all member permissions
	if err := rbac.InheritProjectRole(ctx, shared.RoleAdmin, shared.RoleMember, project.ID.String()); err != nil {
		return err
	}

	if err := rbac.AllowRoleInProject(ctx, project.ID.String(), shared.RoleAdmin, shared.ObjectUser, []shared.Action{
		shared.ActionCreate,
		shared.ActionDelete,
		shared.ActionUpdate,
	}); err != nil {
		return err
	}

	if err := rbac.AllowRoleInProject(ctx, project.ID.String(), shared.RoleAdmin, shared.ObjectAsset, []shared.Action{
		shared.ActionCreate,
		shared.ActionDelete,
		shared.ActionUpdate,
	}); err != nil {
		return err
	}

	if err := rbac.AllowRoleInProject(ctx, project.ID.String(), shared.RoleAdmin, shared.ObjectProject, []shared.Action{
		shared.ActionDelete,
		shared.ActionUpdate,
	}); err != nil {
		return err
	}

	if err := rbac.AllowRoleInProject(ctx, project.ID.String(), shared.RoleMember, shared.ObjectProject, []shared.Action{
		shared.ActionRead,
		shared.ActionWrite,
	}); err != nil {
		return err
	}

	if err := rbac.AllowRoleInProject(ctx, project.ID.String(), shared.RoleMember, shared.ObjectAsset, []shared.Action{
		shared.ActionRead,
	}); err != nil {
		return err
	}

	// check if there is a parent project - if so, we need to further inherit the roles
	if project.ParentID != nil {
		// make a parent project admin an admin of the child project
		if err := rbac.InheritProjectRolesAcrossProjects(ctx, shared.ProjectRole{
			Role:    shared.RoleAdmin,
			Project: (*project.ParentID).String(),
		}, shared.ProjectRole{
			Role:    shared.RoleAdmin,
			Project: project.ID.String(),
		}); err != nil {
			return err
		}
	}

	return nil
}

func (s *projectService) ListProjectsByOrganizationID(ctx context.Context, organizationID uuid.UUID) ([]models.Project, error) {
	return s.projectRepository.GetByOrgID(ctx, nil, organizationID)
}

func (s *projectService) projectsForUser(c shared.Context, projectsIdsStr []string) ([]uuid.UUID, *uuid.UUID, error) {

	// extract the project ids from the roles
	projectIDs := make(map[uuid.UUID]struct{})
	for _, project := range projectsIdsStr {
		projectID := uuid.MustParse(project)

		projectIDs[projectID] = struct{}{}
	}

	// check if parentID is set
	queryParentID := c.QueryParam("parentId")
	var parentID *uuid.UUID = nil
	if queryParentID != "" {
		tmp, err := uuid.Parse(queryParentID)
		if err != nil {
			return nil, nil, err
		}

		parentID = &tmp
	}

	projectIDsSlice := make([]uuid.UUID, 0, len(projectIDs))
	for projectID := range projectIDs {
		projectIDsSlice = append(projectIDsSlice, projectID)
	}

	return projectIDsSlice, parentID, nil
}

func (s *projectService) SearchProjectsWithSubProjectsAndAssetsPaged(c shared.Context) (shared.Paged[dtos.Project], error) {
	rbac := shared.GetRBAC(c)
	parentIDStr := c.QueryParam("parentId")
	var parentID *uuid.UUID
	if parentIDStr != "" {
		tmp, err := uuid.Parse(parentIDStr)
		if err != nil {
			return shared.Paged[dtos.Project]{}, echo.NewHTTPError(400, "invalid parentId").WithInternal(err)
		}
		parentID = &tmp
	}

	allowedAssetIDs, err := rbac.GetAllAssetsForSession(c.Request().Context(), shared.GetSession(c))
	if err != nil {
		return shared.Paged[dtos.Project]{}, echo.NewHTTPError(500, "could not get allowed assets for user").WithInternal(err)
	}
	allowedProjectIDs, err := rbac.GetAllProjectsForSession(c.Request().Context(), shared.GetSession(c))
	if err != nil {
		return shared.Paged[dtos.Project]{}, echo.NewHTTPError(500, "could not get allowed projects for user").WithInternal(err)
	}

	projects, err := s.projectRepository.SearchProjectsWithSubProjectsAndAssetsPaged(c.Request().Context(), nil, allowedAssetIDs, allowedProjectIDs, parentID, shared.GetOrg(c).GetID(), shared.GetPageInfo(c), c.QueryParam("search"), shared.GetFilterQuery(c), shared.GetSortQuery(c))
	if err != nil {
		return shared.Paged[dtos.Project]{}, err
	}

	return projects, nil
}

func (s *projectService) ListAllowedSubProjectsAndAssetsPaged(c shared.Context) (shared.Paged[dtos.ProjectAsset], error) {

	rbac := shared.GetRBAC(c)
	allowedAssetIDs, err := rbac.GetAllAssetsForSession(c.Request().Context(), shared.GetSession(c))
	if err != nil {
		return shared.Paged[dtos.ProjectAsset]{}, echo.NewHTTPError(500, "could not get allowed assets for user").WithInternal(err)
	}
	allowedProjectIDs, err := rbac.GetAllProjectsForSession(c.Request().Context(), shared.GetSession(c))
	if err != nil {
		return shared.Paged[dtos.ProjectAsset]{}, echo.NewHTTPError(500, "could not get allowed projects for user").WithInternal(err)
	}

	projectsIdsStr := allowedProjectIDs
	projectsIdsSlice, parentID, err := s.projectsForUser(c, projectsIdsStr)
	if err != nil {
		return shared.Paged[dtos.ProjectAsset]{}, err
	}

	assetsAndProjects, err := s.projectRepository.ListSubProjectsAndAssets(c.Request().Context(), nil, allowedAssetIDs, projectsIdsSlice, parentID, shared.GetOrg(c).GetID(), shared.GetPageInfo(c), c.QueryParam("search"), shared.GetFilterQuery(c), shared.GetSortQuery(c))
	if err != nil {
		return shared.Paged[dtos.ProjectAsset]{}, err
	}

	return assetsAndProjects, nil
}

func (s *projectService) ListAllowedProjectsPaged(c shared.Context) (shared.Paged[models.Project], error) {

	pageInfo := shared.GetPageInfo(c)
	search := c.QueryParam("search")

	// get all projects the user has at least read access to
	rbac := shared.GetRBAC(c)
	projectIDs, err := rbac.GetAllProjectsForSession(c.Request().Context(), shared.GetSession(c))
	if err != nil {
		return shared.Paged[models.Project]{}, echo.NewHTTPError(500, "could not get projects for user").WithInternal(err)
	}

	projectsIdsStr := projectIDs

	projectIDsSlice, parentID, err := s.projectsForUser(c, projectsIdsStr)
	if err != nil {
		return shared.Paged[models.Project]{}, err
	}

	projects, err := s.projectRepository.ListPaged(c.Request().Context(), nil, projectIDsSlice, parentID, shared.GetOrg(c).GetID(), pageInfo, search, shared.GetFilterQuery(c), shared.GetSortQuery(c))
	if err != nil {
		return shared.Paged[models.Project]{}, err
	}

	return projects, nil
}

func (s *projectService) ListAllowedProjects(c shared.Context) ([]models.Project, error) {
	// get all projects the user has at least read access to
	rbac := shared.GetRBAC(c)
	projectIDs, err := rbac.GetAllProjectsForSession(c.Request().Context(), shared.GetSession(c))
	if err != nil {
		return nil, echo.NewHTTPError(500, "could not get projects for user").WithInternal(err)
	}

	projectIDsSlice, parentID, err := s.projectsForUser(c, projectIDs)
	if err != nil {
		return nil, err
	}

	projects, err := s.projectRepository.List(c.Request().Context(), nil, projectIDsSlice, parentID, shared.GetOrg(c).GetID())

	if err != nil {
		return nil, err
	}

	return projects, nil
}

func (s *projectService) RecursivelyGetChildProjects(ctx context.Context, projectID uuid.UUID) ([]models.Project, error) {
	return s.projectRepository.RecursivelyGetChildProjects(ctx, nil, projectID)
}

func (s *projectService) GetDirectChildProjects(ctx context.Context, projectID uuid.UUID) ([]models.Project, error) {
	return s.projectRepository.GetDirectChildProjects(ctx, nil, projectID)
}
