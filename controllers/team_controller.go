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

package controllers

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
)

type TeamController struct {
	teamRepository  shared.TeamRepository
	teamSyncService shared.TeamSyncService
}

func NewTeamController(teamRepository shared.TeamRepository, teamSyncService shared.TeamSyncService) *TeamController {
	return &TeamController{
		teamRepository:  teamRepository,
		teamSyncService: teamSyncService,
	}
}

func saveTeamError(err error) error {
	if shared.IsUniqueViolation(err) {
		return echo.NewHTTPError(409, "a team with this name already exists").WithInternal(err)
	}
	return echo.NewHTTPError(500, "could not save team").WithInternal(err)
}

func validateTeamRules(rules string) error {
	if _, err := celrules.ParseTeamRules(rules); err != nil {
		return echo.NewHTTPError(400, fmt.Sprintf("invalid team rules: %s", err.Error()))
	}
	return nil
}

func ensureNotManagedByRules(team models.Team) error {
	if team.ManagedByRules {
		return echo.NewHTTPError(400, "members of this team are managed by rules")
	}
	return nil
}

func bindTeamRequest[T any](ctx shared.Context) (T, error) {
	var req T
	if err := ctx.Bind(&req); err != nil {
		return req, echo.NewHTTPError(400, "could not parse request body").WithInternal(err)
	}
	if err := dtos.V.Struct(req); err != nil {
		return req, echo.NewHTTPError(400, fmt.Sprintf("could not validate request: %s", err.Error()))
	}
	return req, nil
}

func (t *TeamController) readTeam(ctx shared.Context) (models.Team, error) {
	return t.readTeamByID(ctx, ctx.Param("teamID"))
}

func (t *TeamController) readTeamByID(ctx shared.Context, id string) (models.Team, error) {
	teamID, err := uuid.Parse(id)
	if err != nil {
		return models.Team{}, echo.NewHTTPError(400, "invalid team id").WithInternal(err)
	}
	team, err := t.teamRepository.Read(ctx.Request().Context(), nil, teamID)
	if err != nil {
		if shared.IsNotFound(err) {
			return models.Team{}, echo.NewHTTPError(404, "team not found")
		}
		return models.Team{}, echo.NewHTTPError(500, "could not read team").WithInternal(err)
	}
	if team.OrganizationID != shared.GetOrg(ctx).ID {
		return models.Team{}, echo.NewHTTPError(404, "team not found")
	}
	return team, nil
}

// @Summary List teams
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Success 200 {array} models.Team
// @Router /organizations/{organization}/teams/ [get]
func (t *TeamController) List(ctx shared.Context) error {
	teams, err := t.teamRepository.GetByOrgID(ctx.Request().Context(), nil, shared.GetOrg(ctx).ID)
	if err != nil {
		return echo.NewHTTPError(500, "could not list teams").WithInternal(err)
	}
	return ctx.JSON(200, teams)
}

// @Summary Get team
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param teamID path string true "Team ID"
// @Success 200 {object} models.Team
// @Router /organizations/{organization}/teams/{teamID}/ [get]
func (t *TeamController) Read(ctx shared.Context) error {
	team, err := t.readTeam(ctx)
	if err != nil {
		return err
	}
	return ctx.JSON(200, team)
}

// @Summary Create team
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param body body dtos.TeamRequest true "Team data"
// @Success 200 {object} models.Team
// @Router /organizations/{organization}/teams/ [post]
func (t *TeamController) Create(ctx shared.Context) error {
	req, err := bindTeamRequest[dtos.TeamRequest](ctx)
	if err != nil {
		return err
	}

	team := models.Team{
		OrganizationID: shared.GetOrg(ctx).ID,
		Name:           req.Name,
		Description:    req.Description,
		ManagedByRules: req.ManagedByRules,
	}
	if err := t.teamRepository.Create(ctx.Request().Context(), nil, &team); err != nil {
		return saveTeamError(err)
	}
	return ctx.JSON(200, team)
}

// @Summary Update team
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param teamID path string true "Team ID"
// @Param body body dtos.TeamRequest true "Team data"
// @Success 200 {object} models.Team
// @Router /organizations/{organization}/teams/{teamID}/ [put]
func (t *TeamController) Update(ctx shared.Context) error {
	team, err := t.readTeam(ctx)
	if err != nil {
		return err
	}
	req, err := bindTeamRequest[dtos.TeamRequest](ctx)
	if err != nil {
		return err
	}

	if !team.ManagedByRules && req.Rules != "" {
		return echo.NewHTTPError(400, "rules can only be set for teams managed by rules")
	}
	if err = validateTeamRules(req.Rules); err != nil {
		return err
	}

	team.Name = req.Name
	team.Description = req.Description
	team.Rules = req.Rules
	if err := t.teamRepository.Save(ctx.Request().Context(), nil, &team); err != nil {
		return saveTeamError(err)
	}

	if team.ManagedByRules {
		go func() {
			if err := t.teamSyncService.SyncTeam(context.Background(), team); err != nil {
				slog.Error("failed to sync team", "teamID", team.ID, "err", err)
			}
		}()
	}

	return ctx.JSON(200, team)
}

// @Summary Delete team
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param teamID path string true "Team ID"
// @Success 200
// @Router /organizations/{organization}/teams/{teamID}/ [delete]
func (t *TeamController) Delete(ctx shared.Context) error {
	team, err := t.readTeam(ctx)
	if err != nil {
		return err
	}
	if err := shared.GetRBAC(ctx).RevokeAllRolesOfTeam(ctx.Request().Context(), team.ID.String()); err != nil {
		return echo.NewHTTPError(500, "could not revoke team roles").WithInternal(err)
	}
	if err := t.teamRepository.Delete(ctx.Request().Context(), nil, team.ID); err != nil {
		return echo.NewHTTPError(500, "could not delete team").WithInternal(err)
	}
	return ctx.NoContent(200)
}

// @Summary List team members
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param teamID path string true "Team ID"
// @Success 200 {array} string
// @Router /organizations/{organization}/teams/{teamID}/members/ [get]
func (t *TeamController) ListMembers(ctx shared.Context) error {
	team, err := t.readTeam(ctx)
	if err != nil {
		return err
	}
	members, err := shared.GetRBAC(ctx).GetTeamMembers(team.ID.String())
	if err != nil {
		return echo.NewHTTPError(500, "could not list team members").WithInternal(err)
	}
	return ctx.JSON(200, members)
}

// @Summary Add members to team
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param teamID path string true "Team ID"
// @Param body body dtos.TeamMemberRequest true "User IDs"
// @Success 200
// @Router /organizations/{organization}/teams/{teamID}/members/ [post]
func (t *TeamController) AddMembers(ctx shared.Context) error {
	team, err := t.readTeam(ctx)
	if err != nil {
		return err
	}
	if err := ensureNotManagedByRules(team); err != nil {
		return err
	}
	req, err := bindTeamRequest[dtos.TeamMemberRequest](ctx)
	if err != nil {
		return err
	}

	rbac := shared.GetRBAC(ctx)
	orgMembers, err := rbac.GetAllMembersOfOrganization()
	if err != nil {
		return echo.NewHTTPError(500, "could not get members of organization").WithInternal(err)
	}
	for _, userID := range req.Ids {
		if !utils.Contains(orgMembers, userID) {
			return echo.NewHTTPError(400, "user is not a member of the organization")
		}
	}
	for _, userID := range req.Ids {
		if err := rbac.AddUserToTeam(ctx.Request().Context(), userID, team.ID.String()); err != nil {
			return echo.NewHTTPError(500, "could not add user to team").WithInternal(err)
		}
	}
	return ctx.NoContent(200)
}

// @Summary Remove member from team
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param teamID path string true "Team ID"
// @Param userID path string true "User ID"
// @Success 200
// @Router /organizations/{organization}/teams/{teamID}/members/{userID}/ [delete]
func (t *TeamController) RemoveMember(ctx shared.Context) error {
	team, err := t.readTeam(ctx)
	if err != nil {
		return err
	}
	if err := ensureNotManagedByRules(team); err != nil {
		return err
	}
	userID := ctx.Param("userID")
	if userID == "" {
		return echo.NewHTTPError(400, "user id is required")
	}
	if err := shared.GetRBAC(ctx).RemoveUserFromTeam(ctx.Request().Context(), userID, team.ID.String()); err != nil {
		return echo.NewHTTPError(500, "could not remove user from team").WithInternal(err)
	}
	return ctx.NoContent(200)
}

func (t *TeamController) revokeAllTeamRolesInProject(ctx shared.Context, team string, project string) error {
	rbac := shared.GetRBAC(ctx)
	for _, role := range []shared.Role{shared.RoleMember, shared.RoleAdmin} {
		if err := rbac.RevokeTeamRoleInProject(ctx.Request().Context(), team, role, project); err != nil {
			return echo.NewHTTPError(500, "could not revoke team role in project").WithInternal(err)
		}
	}
	return nil
}

// @Summary List teams of project
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Success 200 {array} dtos.TeamWithRole
// @Router /organizations/{organization}/projects/{projectSlug}/teams/ [get]
func (t *TeamController) ListOfProject(ctx shared.Context) error {
	roles, err := shared.GetRBAC(ctx).GetTeamsOfProject(shared.GetProject(ctx).ID.String())
	if err != nil {
		return echo.NewHTTPError(500, "could not get teams of project").WithInternal(err)
	}
	return t.respondWithTeamRoles(ctx, roles)
}

func (t *TeamController) respondWithTeamRoles(ctx shared.Context, roles map[string]shared.Role) error {
	ids := make([]uuid.UUID, 0, len(roles))
	for id := range roles {
		parsed, err := uuid.Parse(id)
		if err != nil {
			return echo.NewHTTPError(500, "invalid team id in access control").WithInternal(err)
		}
		ids = append(ids, parsed)
	}

	teams, err := t.teamRepository.List(ctx.Request().Context(), nil, ids)
	if err != nil {
		return echo.NewHTTPError(500, "could not list teams").WithInternal(err)
	}

	return ctx.JSON(200, utils.Map(teams, func(team models.Team) dtos.TeamWithRole {
		return dtos.TeamWithRole{
			ID:          team.ID.String(),
			Name:        team.Name,
			Description: team.Description,
			Role:        string(roles[team.ID.String()]),
		}
	}))
}

// @Summary Set role of team in project
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param teamID path string true "Team ID"
// @Param body body dtos.TeamRoleRequest true "Role"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/teams/{teamID}/ [put]
func (t *TeamController) SetRoleInProject(ctx shared.Context) error {
	team, err := t.readTeam(ctx)
	if err != nil {
		return err
	}
	req, err := bindTeamRequest[dtos.TeamRoleRequest](ctx)
	if err != nil {
		return err
	}

	project := shared.GetProject(ctx).ID.String()
	if err := t.revokeAllTeamRolesInProject(ctx, team.ID.String(), project); err != nil {
		return err
	}
	if err := shared.GetRBAC(ctx).GrantTeamRoleInProject(ctx.Request().Context(), team.ID.String(), shared.Role(req.Role), project); err != nil {
		return echo.NewHTTPError(500, "could not set team role in project").WithInternal(err)
	}
	return ctx.NoContent(200)
}

// @Summary Remove team from project
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param teamID path string true "Team ID"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/teams/{teamID}/ [delete]
func (t *TeamController) RemoveFromProject(ctx shared.Context) error {
	team, err := t.readTeam(ctx)
	if err != nil {
		return err
	}
	if err := t.revokeAllTeamRolesInProject(ctx, team.ID.String(), shared.GetProject(ctx).ID.String()); err != nil {
		return err
	}
	return ctx.NoContent(200)
}

func (t *TeamController) revokeAllTeamRolesInAsset(ctx shared.Context, team string, asset string) error {
	rbac := shared.GetRBAC(ctx)
	for _, role := range []shared.Role{shared.RoleMember, shared.RoleAdmin} {
		if err := rbac.RevokeTeamRoleInAsset(ctx.Request().Context(), team, role, asset); err != nil {
			return echo.NewHTTPError(500, "could not revoke team role in asset").WithInternal(err)
		}
	}
	return nil
}

// @Summary List teams of asset
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200 {array} dtos.TeamWithRole
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/teams/ [get]
func (t *TeamController) ListOfAsset(ctx shared.Context) error {
	roles, err := shared.GetRBAC(ctx).GetTeamsOfAsset(shared.GetAsset(ctx).ID.String())
	if err != nil {
		return echo.NewHTTPError(500, "could not get teams of asset").WithInternal(err)
	}
	return t.respondWithTeamRoles(ctx, roles)
}

// @Summary Set role of team in asset
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param teamID path string true "Team ID"
// @Param body body dtos.TeamRoleRequest true "Role"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/teams/{teamID}/ [put]
func (t *TeamController) SetRoleInAsset(ctx shared.Context) error {
	team, err := t.readTeam(ctx)
	if err != nil {
		return err
	}
	req, err := bindTeamRequest[dtos.TeamRoleRequest](ctx)
	if err != nil {
		return err
	}

	asset := shared.GetAsset(ctx).ID.String()
	if err := t.revokeAllTeamRolesInAsset(ctx, team.ID.String(), asset); err != nil {
		return err
	}
	if err := shared.GetRBAC(ctx).GrantTeamRoleInAsset(ctx.Request().Context(), team.ID.String(), shared.Role(req.Role), asset); err != nil {
		return echo.NewHTTPError(500, "could not set team role in asset").WithInternal(err)
	}
	return ctx.NoContent(200)
}

// @Summary Remove team from asset
// @Tags Teams
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param teamID path string true "Team ID"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/teams/{teamID}/ [delete]
func (t *TeamController) RemoveFromAsset(ctx shared.Context) error {
	team, err := t.readTeam(ctx)
	if err != nil {
		return err
	}
	if err := t.revokeAllTeamRolesInAsset(ctx, team.ID.String(), shared.GetAsset(ctx).ID.String()); err != nil {
		return err
	}
	return ctx.NoContent(200)
}

func ensureNotManagedViaTeamInProject(rbac shared.AccessControl, user string, project string) error {
	managed, err := rbac.IsManagedViaTeamInProject(user, project)
	if err != nil {
		return echo.NewHTTPError(500, "could not check team membership").WithInternal(err)
	}
	if managed {
		return echo.NewHTTPError(400, "user is managed via team")
	}
	return nil
}

func ensureNotManagedViaTeamInAsset(rbac shared.AccessControl, user string, asset string) error {
	managed, err := rbac.IsManagedViaTeamInAsset(user, asset)
	if err != nil {
		return echo.NewHTTPError(500, "could not check team membership").WithInternal(err)
	}
	if managed {
		return echo.NewHTTPError(400, "user is managed via team")
	}
	return nil
}
