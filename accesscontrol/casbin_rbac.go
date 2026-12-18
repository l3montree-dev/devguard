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

package accesscontrol

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/casbin/casbin/v3"
	gormadapter "github.com/casbin/gorm-adapter/v3"
	"github.com/google/uuid"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"gorm.io/gorm"
)

var _ shared.AccessControl = &casbinRBAC{}

// protect against concurrent access on shared rbac structures like maps
// in practical terms this means that whenever we call a function of the casbin context enforcer, we wrap the call inside a mutex lock and unlock
var concurrencyMutex sync.RWMutex

// helper function to wrap an enforcer function into a thread safe block
// by using a lock + defer statement to avoid deadlocks on panics
func withLock[T any](fn func() (T, error)) (T, error) {
	concurrencyMutex.Lock()
	defer concurrencyMutex.Unlock()
	return fn()
}

// withRLock is the read-lock variant for genuinely read-only enforcer calls.
func withRLock[T any](fn func() (T, error)) (T, error) {
	concurrencyMutex.RLock()
	defer concurrencyMutex.RUnlock()
	return fn()
}

type casbinRBAC struct {
	domain            string // scopes this to a specific domain - or organization
	enforcer          *casbin.ContextEnforcer
	projectRepository shared.ProjectRepository
	assetRepository   shared.AssetRepository
}

type casbinRBACProvider struct {
	enforcer          *casbin.ContextEnforcer
	projectRepository shared.ProjectRepository
	assetRepository   shared.AssetRepository
}

func (c casbinRBACProvider) GetDomainRBAC(domain string) shared.AccessControl {
	return &casbinRBAC{
		domain:            domain,
		enforcer:          c.enforcer,
		projectRepository: c.projectRepository,
		assetRepository:   c.assetRepository,
	}
}

func (c *casbinRBAC) GetExternalEntityProviderID() *string {
	return nil
}

func (c *casbinRBAC) GetOwnerOfOrganization() (string, error) {
	listOfUsers, _ := withRLock(func() ([]string, error) {
		return c.enforcer.GetUsersForRoleInDomain("role::owner", "domain::"+c.domain), nil
	})
	if len(listOfUsers) == 0 {
		return "", fmt.Errorf("no owner found for organization")
	}

	sort.Strings(listOfUsers)
	return strings.TrimPrefix(listOfUsers[0], "user::"), nil
}

func (c *casbinRBAC) GetAdminsOfOrganization() ([]string, error) {
	implicitUsers, err := withRLock(func() ([]string, error) {
		return c.enforcer.GetImplicitUsersForRole("role::admin", "domain::"+c.domain)
	})
	if err != nil {
		return nil, err
	}
	userIDs := make([]string, 0, len(implicitUsers))
	for _, user := range implicitUsers {
		if after, ok := strings.CutPrefix(user, "user::"); ok {
			userIDs = append(userIDs, after)
		}
	}
	return userIDs, nil
}

func (c *casbinRBAC) GetAllMembersOfOrganization() ([]string, error) {
	users, err := withRLock(func() ([]string, error) {
		return c.enforcer.GetAllUsersByDomain("domain::" + c.domain)
	})
	if err != nil {
		return nil, err
	}
	return utils.Map(utils.Filter(users, func(u string) bool {
		return strings.HasPrefix(u, "user::")
	}), func(u string) string {
		return strings.TrimPrefix(u, "user::")
	}), nil
}

func (c *casbinRBAC) GetAllInvitationsOfOrganization() ([]string, error) {
	subjects, err := withRLock(func() ([]string, error) {
		return c.enforcer.GetAllUsersByDomain("domain::" + c.domain)
	})
	if err != nil {
		return nil, err
	}
	return utils.Map(utils.Filter(subjects, func(s string) bool {
		return strings.HasPrefix(s, "invitation::")
	}), func(s string) string {
		return strings.TrimPrefix(s, "invitation::")
	}), nil
}

func (c *casbinRBAC) GetAllMembersOfProject(projectID string) ([]string, error) {
	users, err := withRLock(func() ([]string, error) {
		return c.enforcer.GetImplicitUsersForRole("project::"+projectID+"|role::member", "domain::"+c.domain)
	})
	if err != nil {
		return nil, err
	}
	return utils.Map(utils.Filter(users, func(u string) bool {
		return strings.HasPrefix(u, "user::")
	}), func(u string) string {
		return strings.TrimPrefix(u, "user::")
	}), nil
}

func (c *casbinRBAC) GetAllMembersOfAsset(assetID string) ([]string, error) {
	users, err := withRLock(func() ([]string, error) {
		return c.enforcer.GetImplicitUsersForRole("asset::"+assetID+"|role::member", "domain::"+c.domain)
	})
	if err != nil {
		return nil, err
	}
	return utils.Map(utils.Filter(users, func(u string) bool {
		return strings.HasPrefix(u, "user::")
	}), func(u string) string {
		return strings.TrimPrefix(u, "user::")
	}), nil
}

func (c *casbinRBAC) HasAccess(ctx context.Context, session shared.AuthSession, org *models.Org, actorScope shared.ActorScope) (bool, error) {
	if org.IsPublic {
		return true, nil
	}

	ownerID, ownerType := session.GetActorID(), session.GetSessionActorType()
	switch ownerType {
	case shared.SessionActorUser:
		return withRLock(func() (bool, error) {
			roles := c.enforcer.GetRolesForUserInDomain("user::"+ownerID, "domain::"+c.domain)
			return len(roles) > 0, nil
		})
	case shared.SessionActorOrg:
		return ownerID == c.domain, nil
	case shared.SessionActorProject:
		// if the project belongs to the organization, then the session has access
		if actorScope.Project == nil {
			return false, fmt.Errorf("actor scope is missing the project for a project-scoped session")
		}
		return actorScope.Project.OrganizationID.String() == c.domain, nil
	case shared.SessionActorAsset:
		// if the asset belongs to the organization, then the session has access
		if actorScope.Asset == nil {
			return false, fmt.Errorf("actor scope is missing the asset for an asset-scoped session")
		}
		return actorScope.Asset.Project.OrganizationID.String() == c.domain, nil
	default:
		return false, fmt.Errorf("unknown owner type: %s", ownerType)
	}
}

func (c *casbinRBAC) GetAllProjectsForSession(ctx context.Context, session shared.AuthSession) ([]string, error) {
	ownerID := session.GetActorID()
	ownerType := session.GetSessionActorType()
	switch ownerType {
	case shared.SessionActorUser:
		projectIDs := []string{}
		roles, _ := withRLock(func() ([]string, error) {
			return c.enforcer.GetImplicitRolesForUser("user::"+ownerID, "domain::"+c.domain)
		})
		for _, role := range roles {
			if !strings.HasPrefix(role, "project::") || !strings.Contains(role, "role::") {
				continue
			}
			projectIDs = append(projectIDs, strings.Split(strings.TrimPrefix(role, "project::"), "|")[0])
		}
		return projectIDs, nil
	case shared.SessionActorOrg:
		// retrieve ALL projects for the organization, since the session is an org session
		ownerUUID, err := uuid.Parse(ownerID)
		if err != nil {
			return nil, fmt.Errorf("could not parse ownerID as UUID: %w", err)
		}
		projects, err := c.projectRepository.GetByOrgID(ctx, nil, ownerUUID)
		if err != nil {
			return nil, err
		}
		return utils.Map(projects, func(p models.Project) string {
			return p.ID.String()
		}), nil
	case shared.SessionActorProject:
		return []string{ownerID}, nil
	case shared.SessionActorAsset:
		return []string{}, nil
	}
	return []string{}, fmt.Errorf("unknown owner type: %s", ownerType)
}

func (c *casbinRBAC) GetAllAssetsForSession(ctx context.Context, session shared.AuthSession) ([]string, error) {
	ownerID, ownerType := session.GetActorID(), session.GetSessionActorType()
	switch ownerType {
	case shared.SessionActorUser:
		assetIDs := []string{}
		roles, _ := withRLock(func() ([]string, error) {
			return c.enforcer.GetImplicitRolesForUser("user::"+ownerID, "domain::"+c.domain)
		})
		for _, role := range roles {
			if !strings.HasPrefix(role, "asset::") || !strings.Contains(role, "role::") {
				continue
			}
			assetIDs = append(assetIDs, strings.Split(strings.TrimPrefix(role, "asset::"), "|")[0])
		}
		return assetIDs, nil
	case shared.SessionActorOrg:
		// retrieve ALL assets for the organization, since the session is an org session
		ownerUUID, err := uuid.Parse(ownerID)
		if err != nil {
			return nil, fmt.Errorf("could not parse ownerID as UUID: %w", err)
		}
		assets, err := c.assetRepository.GetByOrgID(ctx, nil, ownerUUID)
		if err != nil {
			return nil, err
		}
		return utils.Map(assets, func(a models.Asset) string {
			return a.ID.String()
		}), nil
	case shared.SessionActorProject:
		// retrieve ALL assets for the project, since the session is a project session
		projectUUID, err := uuid.Parse(ownerID)
		if err != nil {
			return nil, fmt.Errorf("could not parse ownerID as UUID: %w", err)
		}
		assets, err := c.assetRepository.GetByProjectID(ctx, nil, projectUUID)
		if err != nil {
			return nil, err
		}
		return utils.Map(assets, func(a models.Asset) string {
			return a.ID.String()
		}), nil
	case shared.SessionActorAsset:
		return []string{ownerID}, nil
	}
	return []string{}, fmt.Errorf("unknown owner type: %s", ownerType)
}

func (c *casbinRBAC) GetAllRoles(user string) []string {
	roles, err := withRLock(func() ([]string, error) {
		return c.enforcer.GetImplicitRolesForUser("user::"+user, "domain::"+c.domain)
	})
	if err != nil {
		slog.Error("GetAllRoles failed", "err", err)
		return []string{}
	}
	return roles
}

func (c *casbinRBAC) GetDomainRole(user string) (shared.Role, error) {
	dbRoles := c.GetAllRoles(user)
	roles := utils.Map(utils.Filter(dbRoles, func(r string) bool {
		return strings.HasPrefix(r, "role::")
	}), func(r string) string {
		return strings.TrimPrefix(r, "role::")
	})
	r := utils.Map(roles, func(r string) shared.Role {
		return shared.Role(r)
	})
	role, err := getMostPowerfulRole(r)
	if err != nil {
		slog.Warn("GetDomainRole: no domain role found for user", "user", user, "roles", roles, "dbRoles", dbRoles, "domain", c.domain)
	}
	return role, err
}

func getMostPowerfulRole(roles []shared.Role) (shared.Role, error) {
	if utils.Contains(roles, shared.RoleOwner) {
		return shared.RoleOwner, nil
	}
	if utils.Contains(roles, shared.RoleAdmin) {
		return shared.RoleAdmin, nil
	}
	if utils.Contains(roles, shared.RoleMember) {
		return shared.RoleMember, nil
	}
	return "", fmt.Errorf("no domain role found for user. Roles from user: %v", roles)
}

func (c *casbinRBAC) GetProjectRole(user string, project string) (shared.Role, error) {
	roles := c.GetAllRoles(user)
	roles = utils.Map(utils.Filter(roles, func(r string) bool {
		return strings.HasPrefix(r, "project::"+project+"|role::")
	}), func(r string) string {
		return strings.TrimPrefix(r, "project::"+project+"|role::")
	})
	r := utils.Map(roles, func(r string) shared.Role {
		return shared.Role(r)
	})
	return getMostPowerfulRole(r)
}

func (c *casbinRBAC) GetAssetRole(user string, asset string) (shared.Role, error) {
	roles := c.GetAllRoles(user)
	roles = utils.Map(utils.Filter(roles, func(r string) bool {
		return strings.HasPrefix(r, "asset::"+asset+"|role::")
	}), func(r string) string {
		return strings.TrimPrefix(r, "asset::"+asset+"|role::")
	})
	r := utils.Map(roles, func(r string) shared.Role {
		return shared.Role(r)
	})
	return getMostPowerfulRole(r)
}

func (c *casbinRBAC) getProjectRoleName(role shared.Role, project string) string {
	return "project::" + project + "|role::" + string(role)
}

func (c *casbinRBAC) getAssetRoleName(role shared.Role, asset string) string {
	return "asset::" + asset + "|role::" + string(role)
}

func userSubject(session shared.AuthSession) (string, error) {
	if session.GetSessionActorType() != shared.SessionActorUser {
		return "", fmt.Errorf("only user sessions can hold roles")
	}
	return "user::" + session.GetActorID(), nil
}

// Invitations live under their own prefix so an invitation ID can never address the roles of a real user.
func invitationSubject(invitation string) string {
	return "invitation::" + invitation
}

func (c *casbinRBAC) addRole(ctx context.Context, subject string, role string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddRoleForUserInDomainCtx(ctx, subject, role, "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) deleteRole(ctx context.Context, subject string, role string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.DeleteRoleForUserInDomainCtx(ctx, subject, role, "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) addUserRole(ctx context.Context, session shared.AuthSession, role string) error {
	subject, err := userSubject(session)
	if err != nil {
		return err
	}
	return c.addRole(ctx, subject, role)
}

func (c *casbinRBAC) deleteUserRole(ctx context.Context, session shared.AuthSession, role string) error {
	subject, err := userSubject(session)
	if err != nil {
		return err
	}
	return c.deleteRole(ctx, subject, role)
}

func (c *casbinRBAC) GrantRole(ctx context.Context, session shared.AuthSession, role shared.Role) error {
	return c.addUserRole(ctx, session, "role::"+string(role))
}

func (c *casbinRBAC) RevokeRole(ctx context.Context, session shared.AuthSession, role shared.Role) error {
	return c.deleteUserRole(ctx, session, "role::"+string(role))
}

func (c *casbinRBAC) GrantRoleInProject(ctx context.Context, session shared.AuthSession, role shared.Role, project string) error {
	return c.addUserRole(ctx, session, c.getProjectRoleName(role, project))
}

func (c *casbinRBAC) GrantRoleInAsset(ctx context.Context, session shared.AuthSession, role shared.Role, asset string) error {
	return c.addUserRole(ctx, session, c.getAssetRoleName(role, asset))
}

func (c *casbinRBAC) GrantRoleToInvitation(ctx context.Context, invitation string, role shared.Role) error {
	return c.addRole(ctx, invitationSubject(invitation), "role::"+string(role))
}

func (c *casbinRBAC) GrantInvitationRoleInProject(ctx context.Context, invitation string, role shared.Role, project string) error {
	return c.addRole(ctx, invitationSubject(invitation), c.getProjectRoleName(role, project))
}

func (c *casbinRBAC) GrantInvitationRoleInAsset(ctx context.Context, invitation string, role shared.Role, asset string) error {
	return c.addRole(ctx, invitationSubject(invitation), c.getAssetRoleName(role, asset))
}

func (c *casbinRBAC) RevokeInvitationRoleInProject(ctx context.Context, invitation string, role shared.Role, project string) error {
	return c.deleteRole(ctx, invitationSubject(invitation), c.getProjectRoleName(role, project))
}

func (c *casbinRBAC) RevokeInvitationRoleInAsset(ctx context.Context, invitation string, role shared.Role, asset string) error {
	return c.deleteRole(ctx, invitationSubject(invitation), c.getAssetRoleName(role, asset))
}

func (c *casbinRBAC) GrantTeamRoleInProject(ctx context.Context, team string, role shared.Role, project string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddRoleForUserInDomainCtx(ctx, "team::"+team, c.getProjectRoleName(role, project), "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) GrantTeamRoleInAsset(ctx context.Context, team string, role shared.Role, asset string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddRoleForUserInDomainCtx(ctx, "team::"+team, c.getAssetRoleName(role, asset), "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) AddUserToTeam(ctx context.Context, user string, team string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddRoleForUserInDomainCtx(ctx, "user::"+user, "team::"+team, "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) RemoveUserFromTeam(ctx context.Context, user string, team string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.DeleteRoleForUserInDomainCtx(ctx, "user::"+user, "team::"+team, "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) RevokeRoleInProject(ctx context.Context, session shared.AuthSession, role shared.Role, project string) error {
	return c.deleteUserRole(ctx, session, c.getProjectRoleName(role, project))
}

func (c *casbinRBAC) RevokeRoleInAsset(ctx context.Context, session shared.AuthSession, role shared.Role, asset string) error {
	return c.deleteUserRole(ctx, session, c.getAssetRoleName(role, asset))
}

func (c *casbinRBAC) RevokeTeamRoleInProject(ctx context.Context, team string, role shared.Role, project string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.DeleteRoleForUserInDomainCtx(ctx, "team::"+team, c.getProjectRoleName(role, project), "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) RevokeTeamRoleInAsset(ctx context.Context, team string, role shared.Role, asset string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.DeleteRoleForUserInDomainCtx(ctx, "team::"+team, c.getAssetRoleName(role, asset), "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) GetTeamMembers(team string) ([]string, error) {
	return c.getTeamSubjects(team, "user::")
}

func (c *casbinRBAC) GetTeamInvitations(team string) ([]string, error) {
	return c.getTeamSubjects(team, "invitation::")
}

func (c *casbinRBAC) getTeamSubjects(team string, prefix string) ([]string, error) {
	subjects, err := withRLock(func() ([]string, error) {
		return c.enforcer.GetUsersForRoleInDomain("team::"+team, "domain::"+c.domain), nil
	})
	if err != nil {
		return nil, err
	}
	return utils.Map(utils.Filter(subjects, func(s string) bool {
		return strings.HasPrefix(s, prefix)
	}), func(s string) string {
		return strings.TrimPrefix(s, prefix)
	}), nil
}

func (c *casbinRBAC) AddInvitationToTeam(ctx context.Context, invitation string, team string) error {
	return c.addRole(ctx, invitationSubject(invitation), "team::"+team)
}

func (c *casbinRBAC) RemoveInvitationFromTeam(ctx context.Context, invitation string, team string) error {
	return c.deleteRole(ctx, invitationSubject(invitation), "team::"+team)
}

func (c *casbinRBAC) GetTeamsOfProject(project string) (map[string]shared.TeamRole, error) {
	return c.getTeamsWithRole(func(role shared.Role) string {
		return c.getProjectRoleName(role, project)
	})
}

func (c *casbinRBAC) GetTeamsOfAsset(asset string) (map[string]shared.TeamRole, error) {
	return c.getTeamsWithRole(func(role shared.Role) string {
		return c.getAssetRoleName(role, asset)
	})
}

func (c *casbinRBAC) GetInvitationsOfProject(project string) (map[string]shared.Role, error) {
	return c.getSubjectsWithRole("invitation::", func(role shared.Role) string {
		return c.getProjectRoleName(role, project)
	})
}

func (c *casbinRBAC) GetInvitationsOfAsset(asset string) (map[string]shared.Role, error) {
	return c.getSubjectsWithRole("invitation::", func(role shared.Role) string {
		return c.getAssetRoleName(role, asset)
	})
}

func (c *casbinRBAC) getSubjectsWithRole(prefix string, roleName func(shared.Role) string) (map[string]shared.Role, error) {
	return withRLock(func() (map[string]shared.Role, error) {
		return c.subjectsWithRole(prefix, roleName), nil
	})
}

// member is checked before admin so that the more powerful role wins
func (c *casbinRBAC) subjectsWithRole(prefix string, roleName func(shared.Role) string) map[string]shared.Role {
	subjects := map[string]shared.Role{}
	for _, role := range []shared.Role{shared.RoleMember, shared.RoleAdmin} {
		for _, subject := range c.enforcer.GetUsersForRoleInDomain(roleName(role), "domain::"+c.domain) {
			if id, ok := strings.CutPrefix(subject, prefix); ok {
				subjects[id] = role
			}
		}
	}
	return subjects
}

func (c *casbinRBAC) getTeamsWithRole(roleName func(shared.Role) string) (map[string]shared.TeamRole, error) {
	return withRLock(func() (map[string]shared.TeamRole, error) {
		teams := map[string]shared.TeamRole{}
		for id, role := range c.subjectsWithRole("team::", roleName) {
			teams[id] = shared.TeamRole{Role: role}
		}
		seen := map[string]bool{}
		for _, role := range []shared.Role{shared.RoleMember, shared.RoleAdmin} {
			implicit, err := c.enforcer.GetImplicitUsersForRole(roleName(role), "domain::"+c.domain)
			if err != nil {
				return nil, err
			}
			for _, subject := range implicit {
				id, ok := strings.CutPrefix(subject, "team::")
				if !ok || seen[id] {
					continue
				}
				seen[id] = true
				inherited, err := c.inheritedRole(subject, roleName)
				if err != nil {
					return nil, err
				}
				if inherited == "" {
					continue
				}
				effective, err := getMostPowerfulRole([]shared.Role{teams[id].Role, inherited})
				if err != nil {
					return nil, err
				}
				teams[id] = shared.TeamRole{Role: effective, InheritedRole: inherited}
			}
		}
		return teams, nil
	})
}

func (c *casbinRBAC) IsManagedViaTeamInProject(user string, project string) (bool, error) {
	return c.isManagedViaTeam(user, func(role shared.Role) string {
		return c.getProjectRoleName(role, project)
	})
}

func (c *casbinRBAC) IsManagedViaTeamInAsset(user string, asset string) (bool, error) {
	return c.isManagedViaTeam(user, func(role shared.Role) string {
		return c.getAssetRoleName(role, asset)
	})
}

func (c *casbinRBAC) isManagedViaTeam(user string, roleName func(shared.Role) string) (bool, error) {
	return withRLock(func() (bool, error) {
		targets := map[string]bool{}
		for _, role := range []shared.Role{shared.RoleOwner, shared.RoleAdmin, shared.RoleMember} {
			targets[roleName(role)] = true
		}
		subject := "user::" + user
		return !c.reaches(subject, targets, true) && c.reaches(subject, targets, false), nil
	})
}

func (c *casbinRBAC) reaches(subject string, targets map[string]bool, skipTeams bool) bool {
	dom := "domain::" + c.domain
	visited := map[string]bool{subject: true}
	queue := []string{subject}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		for _, role := range c.enforcer.GetRolesForUserInDomain(node, dom) {
			if visited[role] || (skipTeams && strings.HasPrefix(role, "team::")) {
				continue
			}
			if targets[role] {
				return true
			}
			visited[role] = true
			queue = append(queue, role)
		}
	}
	return false
}

func (c *casbinRBAC) GetInheritedProjectRole(user string, project string) (shared.Role, error) {
	return c.getInheritedRole(user, func(role shared.Role) string {
		return c.getProjectRoleName(role, project)
	})
}

func (c *casbinRBAC) GetInheritedAssetRole(user string, asset string) (shared.Role, error) {
	return c.getInheritedRole(user, func(role shared.Role) string {
		return c.getAssetRoleName(role, asset)
	})
}

func (c *casbinRBAC) getInheritedRole(user string, roleName func(shared.Role) string) (shared.Role, error) {
	return withRLock(func() (shared.Role, error) {
		return c.inheritedRole("user::"+user, roleName)
	})
}

// callers must hold concurrencyMutex - RWMutex read locks are not reentrant once a writer is waiting
func (c *casbinRBAC) inheritedRole(subject string, roleName func(shared.Role) string) (shared.Role, error) {
	dom := "domain::" + c.domain
	targets := map[string]shared.Role{}
	for _, role := range []shared.Role{shared.RoleOwner, shared.RoleAdmin, shared.RoleMember} {
		targets[roleName(role)] = role
	}

	visited := map[string]bool{subject: true}
	queue := []string{}
	// skip the direct edges to the target roles - only those can be changed by the caller
	for _, role := range c.enforcer.GetRolesForUserInDomain(subject, dom) {
		if _, ok := targets[role]; !ok {
			visited[role] = true
			queue = append(queue, role)
		}
	}

	reached := []shared.Role{}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		for _, role := range c.enforcer.GetRolesForUserInDomain(node, dom) {
			if visited[role] {
				continue
			}
			visited[role] = true
			if r, ok := targets[role]; ok {
				reached = append(reached, r)
			}
			queue = append(queue, role)
		}
	}
	if len(reached) == 0 {
		return "", nil
	}
	return getMostPowerfulRole(reached)
}

func (c *casbinRBAC) RemoveUserFromAllTeams(ctx context.Context, user string) error {
	_, err := withLock(func() (struct{}, error) {
		dom := "domain::" + c.domain
		for _, role := range c.enforcer.GetRolesForUserInDomain("user::"+user, dom) {
			if !strings.HasPrefix(role, "team::") {
				continue
			}
			if _, err := c.enforcer.DeleteRoleForUserInDomainCtx(ctx, "user::"+user, role, dom); err != nil {
				return struct{}{}, err
			}
		}
		return struct{}{}, nil
	})
	return err
}

func (c *casbinRBAC) RevokeAllRolesInProjectForUser(ctx context.Context, user string, project string) error {
	for _, role := range []shared.Role{shared.RoleOwner, shared.RoleAdmin, shared.RoleMember} {
		if err := c.RevokeRoleInProject(ctx, shared.NewSession(user, shared.SessionActorUser, nil, false), role, project); err != nil {
			return fmt.Errorf("could not revoke role %s for user %s in project %s: %w", role, user, project, err)
		}
	}
	return nil
}

func (c *casbinRBAC) RevokeAllRolesInAssetForUser(ctx context.Context, user string, asset string) error {
	for _, role := range []shared.Role{shared.RoleOwner, shared.RoleAdmin, shared.RoleMember} {
		if err := c.RevokeRoleInAsset(ctx, shared.NewSession(user, shared.SessionActorUser, nil, false), role, asset); err != nil {
			return fmt.Errorf("could not revoke role %s for user %s in asset %s: %w", role, user, asset, err)
		}
	}
	return nil
}

func (c *casbinRBAC) RevokeAllRolesOfTeam(ctx context.Context, team string) error {
	return c.revokeAllRolesForPrefix(ctx, "team::"+team)
}

// remove all roles for a domain prefix like an assert or project
func (c *casbinRBAC) revokeAllRolesForPrefix(ctx context.Context, prefix string) error {
	concurrencyMutex.Lock()
	defer concurrencyMutex.Unlock()
	dom := "domain::" + c.domain

	grouping, err := c.enforcer.GetFilteredNamedGroupingPolicy("g", 2, dom)
	if err != nil {
		return err
	}

	// filter only the roles of the given prefix
	groupsToRemove := utils.Filter(grouping, func(r []string) bool {
		return strings.HasPrefix(r[0], prefix) || strings.HasPrefix(r[1], prefix)
	})

	if len(groupsToRemove) > 0 {
		// if found remove any of these groups
		if _, err := c.enforcer.RemoveGroupingPoliciesCtx(ctx, groupsToRemove); err != nil {
			return err
		}
	}

	// then do the same for any policies of the domain containing the prefix
	policies, err := c.enforcer.GetFilteredPolicy(1, dom)
	if err != nil {
		return err
	}
	policiesToRemove := utils.Filter(policies, func(r []string) bool {
		return strings.HasPrefix(r[0], prefix) || strings.HasPrefix(r[2], prefix)
	})
	if len(policiesToRemove) > 0 {
		if _, err := c.enforcer.RemovePoliciesCtx(ctx, policiesToRemove); err != nil {
			return err
		}
	}
	return nil
}

func (c *casbinRBAC) RevokeAllRolesInProject(ctx context.Context, project string) error {
	// add "|" delimiter to match project id exactly and catch all roles
	return c.revokeAllRolesForPrefix(ctx, "project::"+project+"|")
}

func (c *casbinRBAC) RevokeAllRolesInAsset(ctx context.Context, asset string) error {
	// add "|" delimiter to match asset id exactly and catch all roles
	return c.revokeAllRolesForPrefix(ctx, "asset::"+asset+"|")
}

func (c *casbinRBAC) TransferInvitation(ctx context.Context, invitation, user string) error {
	_, err := withLock(func() (struct{}, error) {
		entries, err := c.enforcer.GetFilteredNamedGroupingPolicy("g", 0, invitationSubject(invitation), "", "domain::"+c.domain)
		if err != nil || len(entries) == 0 {
			return struct{}{}, err
		}
		newEntries := utils.Map(entries, func(entry []string) []string {
			newEntry := slices.Clone(entry)
			newEntry[0] = "user::" + user
			return newEntry
		})
		if _, err := c.enforcer.AddGroupingPoliciesExCtx(ctx, newEntries); err != nil {
			return struct{}{}, err
		}
		_, err = c.enforcer.RemoveGroupingPoliciesCtx(ctx, entries)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) RevokeAllRolesOfInvitation(ctx context.Context, invitation string) error {
	return c.revokeAllRolesForPrefix(ctx, invitationSubject(invitation))
}

func (c *casbinRBAC) InheritRole(ctx context.Context, roleWhichGetsPermissions, roleWhichProvidesPermissions shared.Role) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddRoleForUserInDomainCtx(ctx, "role::"+string(roleWhichGetsPermissions), "role::"+string(roleWhichProvidesPermissions), "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) InheritProjectRole(ctx context.Context, roleWhichGetsPermissions, roleWhichProvidesPermissions shared.Role, project string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddRoleForUserInDomainCtx(ctx, c.getProjectRoleName(roleWhichGetsPermissions, project), c.getProjectRoleName(roleWhichProvidesPermissions, project), "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) InheritAssetRole(ctx context.Context, roleWhichGetsPermissions, roleWhichProvidesPermissions shared.Role, asset string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddRoleForUserInDomainCtx(ctx, c.getAssetRoleName(roleWhichGetsPermissions, asset), c.getAssetRoleName(roleWhichProvidesPermissions, asset), "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) InheritProjectRolesAcrossProjects(ctx context.Context, roleWhichGetsPermissions, roleWhichProvidesPermissions shared.ProjectRole) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddRoleForUserInDomainCtx(ctx, c.getProjectRoleName(roleWhichGetsPermissions.Role, roleWhichGetsPermissions.Project), c.getProjectRoleName(roleWhichProvidesPermissions.Role, roleWhichProvidesPermissions.Project), "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) LinkDomainAndProjectRole(ctx context.Context, domainRoleWhichGetsPermission, projectRoleWhichProvidesPermissions shared.Role, project string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddRoleForUserInDomainCtx(ctx, "role::"+string(domainRoleWhichGetsPermission), c.getProjectRoleName(projectRoleWhichProvidesPermissions, project), "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) LinkProjectAndAssetRole(ctx context.Context, projectRoleWhichGetsPermission, assetRoleWhichProvidesPermissions shared.Role, project string, asset string) error {
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddRoleForUserInDomainCtx(ctx, c.getProjectRoleName(projectRoleWhichGetsPermission, project), c.getAssetRoleName(assetRoleWhichProvidesPermissions, asset), "domain::"+c.domain)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) AllowRole(ctx context.Context, role shared.Role, object shared.Object, action []shared.Action) error {
	policies := make([][]string, len(action))
	for i, ac := range action {
		policies[i] = []string{"role::" + string(role), "domain::" + c.domain, "obj::" + string(object), "act::" + string(ac)}
	}
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddPoliciesCtx(ctx, policies)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) AllowRoleInProject(ctx context.Context, project string, role shared.Role, object shared.Object, action []shared.Action) error {
	policies := make([][]string, len(action))
	for i, ac := range action {
		policies[i] = []string{"project::" + project + "|role::" + string(role), "domain::" + c.domain, "project::" + project + "|obj::" + string(object), "act::" + string(ac)}
	}
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddPoliciesCtx(ctx, policies)
		return struct{}{}, err
	})
	return err
}

func (c *casbinRBAC) AllowRoleInAsset(ctx context.Context, asset string, role shared.Role, object shared.Object, action []shared.Action) error {
	policies := make([][]string, len(action))
	for i, ac := range action {
		policies[i] = []string{"asset::" + asset + "|role::" + string(role), "domain::" + c.domain, "asset::" + asset + "|obj::" + string(object), "act::" + string(ac)}
	}
	_, err := withLock(func() (struct{}, error) {
		_, err := c.enforcer.AddPoliciesCtx(ctx, policies)
		return struct{}{}, err
	})
	return err
}

// bulk bootstrap tailored for the RBAC setup after importing a devguard state
func (c *casbinRBAC) BootstrapProjectsAndAssets(ctx context.Context, projects []models.Project, assets []models.Asset) error {
	domain := "domain::" + c.domain
	var groupingPolicies, policies [][]string
	allow := func(role string, object string, actions ...shared.Action) {
		for _, action := range actions {
			policies = append(policies, []string{role, domain, object, "act::" + string(action)})
		}
	}

	for _, project := range projects {
		projectID := project.ID.String()
		admin := c.getProjectRoleName(shared.RoleAdmin, projectID)
		member := c.getProjectRoleName(shared.RoleMember, projectID)
		groupingPolicies = append(groupingPolicies,
			[]string{"role::" + string(shared.RoleAdmin), admin, domain},
			[]string{admin, member, domain},
		)
		if project.ParentID != nil {
			groupingPolicies = append(groupingPolicies, []string{c.getProjectRoleName(shared.RoleAdmin, project.ParentID.String()), admin, domain})
		}
		object := "project::" + projectID + "|obj::"
		allow(admin, object+string(shared.ObjectUser), shared.ActionCreate, shared.ActionDelete, shared.ActionUpdate)
		allow(admin, object+string(shared.ObjectAsset), shared.ActionCreate, shared.ActionDelete, shared.ActionUpdate)
		allow(admin, object+string(shared.ObjectProject), shared.ActionDelete, shared.ActionUpdate)
		allow(member, object+string(shared.ObjectProject), shared.ActionRead, shared.ActionWrite)
		allow(member, object+string(shared.ObjectAsset), shared.ActionRead)
	}

	for _, asset := range assets {
		assetID := asset.ID.String()
		admin := c.getAssetRoleName(shared.RoleAdmin, assetID)
		member := c.getAssetRoleName(shared.RoleMember, assetID)
		groupingPolicies = append(groupingPolicies,
			[]string{c.getProjectRoleName(shared.RoleAdmin, asset.ProjectID.String()), admin, domain},
			[]string{admin, member, domain},
		)
		object := "asset::" + assetID + "|obj::" + string(shared.ObjectAsset)
		allow(member, object, shared.ActionRead, shared.ActionWrite)
		allow(admin, object, shared.ActionRead, shared.ActionUpdate, shared.ActionDelete)
	}

	concurrencyMutex.Lock()
	defer concurrencyMutex.Unlock()
	if len(groupingPolicies) > 0 {
		if _, err := c.enforcer.AddGroupingPoliciesExCtx(ctx, groupingPolicies); err != nil {
			return err
		}
	}
	if len(policies) > 0 {
		if _, err := c.enforcer.AddPoliciesExCtx(ctx, policies); err != nil {
			return err
		}
	}

	return nil
}

func (c *casbinRBAC) IsAllowed(ctx context.Context, session shared.AuthSession, org *models.Org, object shared.Object, action shared.Action, actorScope shared.ActorScope) (bool, error) {
	if org.IsPublic && action == shared.ActionRead {
		return true, nil
	}

	ownerID, ownerType := session.GetActorID(), session.GetSessionActorType()

	switch ownerType {
	case shared.SessionActorUser:
		permissions, err := withRLock(func() ([][]string, error) {
			return c.enforcer.GetImplicitPermissionsForUser("user::"+ownerID, "domain::"+c.domain)
		})
		if err != nil {
			return false, err
		}
		for _, p := range permissions {
			if p[2] == "obj::"+string(object) && p[3] == "act::"+string(action) {
				return true, nil
			}
		}
		return false, nil
	case shared.SessionActorOrg:
		if ownerID != c.domain {
			return false, nil
		}
		// an org token can do anything except delete or update the organization itself
		if object == shared.ObjectOrganization {
			return action != shared.ActionDelete && action != shared.ActionUpdate, nil
		}
		return true, nil
	case shared.SessionActorProject:
		// we allow read, if the project is part of the organization, but we don't allow any other actions
		if actorScope.Project == nil {
			return false, fmt.Errorf("actor scope is missing the project for a project-scoped session")
		}
		if actorScope.Project.OrganizationID.String() != c.domain {
			return false, nil
		}
		if action == shared.ActionRead {
			return true, nil
		}
		return false, nil
	case shared.SessionActorAsset:
		// we allow read, if the asset is part of the organization, but we don't allow any other actions
		if actorScope.Asset == nil {
			return false, fmt.Errorf("actor scope is missing the asset for an asset-scoped session")
		}
		if actorScope.Asset.Project.OrganizationID.String() != c.domain {
			return false, nil
		}
		if action == shared.ActionRead {
			return true, nil
		}
		return false, nil
	default:
		return false, fmt.Errorf("unknown owner type: %s", ownerType)
	}
}

func (c *casbinRBAC) IsAllowedInProject(ctx context.Context, project *models.Project, session shared.AuthSession, object shared.Object, action shared.Action, actorScope shared.ActorScope) (bool, error) {
	if project.IsPublic && action == shared.ActionRead {
		return true, nil
	}

	ownerID, ownerType := session.GetActorID(), session.GetSessionActorType()

	switch ownerType {
	case shared.SessionActorUser:
		permissions, err := withRLock(func() ([][]string, error) {
			return c.enforcer.GetImplicitPermissionsForUser("user::"+ownerID, "domain::"+c.domain)
		})

		if err != nil {
			return false, err
		}

		projectID := project.ID.String()
		for _, p := range permissions {
			if p[2] == "project::"+projectID+"|obj::"+string(object) && p[3] == "act::"+string(action) {
				return true, nil
			}
		}
		return false, nil
	case shared.SessionActorOrg:
		// if the session is an organization session, we just check if the project belongs to the organization, and if so, we allow all actions
		return project.OrganizationID.String() == ownerID, nil
	case shared.SessionActorProject:
		// if the session is a project session, then we allow all actions except deleting or updating the project itself
		isOwnProject := project.ID.String() == ownerID
		if !isOwnProject {
			return false, nil
		}
		if object == shared.ObjectProject {
			return action != shared.ActionDelete && action != shared.ActionUpdate, nil
		}
		return true, nil
	case shared.SessionActorAsset:
		// if asset, we allow read
		if actorScope.Asset == nil {
			return false, fmt.Errorf("actor scope is missing the asset for an asset-scoped session")
		}
		if actorScope.Asset.ProjectID.String() != project.ID.String() {
			return false, nil
		}
		if action == shared.ActionRead {
			return true, nil
		}
		return false, nil
	default:
		return false, fmt.Errorf("unknown owner type: %s", ownerType)
	}
}

func (c *casbinRBAC) IsAllowedInAsset(ctx context.Context, asset *models.Asset, session shared.AuthSession, object shared.Object, action shared.Action) (bool, error) {
	if asset.IsPublic && action == shared.ActionRead {
		return true, nil
	}

	ownerID, ownerType := session.GetActorID(), session.GetSessionActorType()
	switch ownerType {
	case shared.SessionActorUser:
		permissions, err := withRLock(func() ([][]string, error) {
			return c.enforcer.GetImplicitPermissionsForUser("user::"+ownerID, "domain::"+c.domain)
		})
		if err != nil {
			return false, err
		}
		assetID := asset.ID.String()
		for _, p := range permissions {
			if p[2] == "asset::"+assetID+"|obj::"+string(object) && p[3] == "act::"+string(action) {
				return true, nil
			}
		}
		return false, nil
	case shared.SessionActorOrg:
		// if the session is an organization session, we just check if the asset belongs to the organization, and if so, we allow all actions
		return asset.Project.OrganizationID.String() == ownerID, nil
	case shared.SessionActorProject:
		// if the session is a project session, then we allow all actions
		return asset.ProjectID.String() == ownerID, nil
	case shared.SessionActorAsset:
		// if asset, we allow read only READ, WRITE and update
		return asset.ID.String() == ownerID && (action == shared.ActionRead || action == shared.ActionWrite || action == shared.ActionUpdate), nil
	default:
		return false, fmt.Errorf("unknown owner type: %s", ownerType)
	}
}

func (c casbinRBACProvider) DomainsOfSession(session shared.AuthSession) ([]string, error) {
	switch session.GetSessionActorType() {
	case shared.SessionActorUser:
		user := session.GetActorID()
		domains, err := withRLock(func() ([]string, error) {
			return c.enforcer.GetDomainsForUser("user::" + user)
		})
		if err != nil {
			return nil, err
		}
		for i, d := range domains {
			domains[i] = d[8:]
		}

		return domains, nil
	case shared.SessionActorOrg:
		return []string{session.GetActorID()}, nil
	case shared.SessionActorProject:
		projectUUID, err := uuid.Parse(session.GetActorID())
		if err != nil {
			return nil, fmt.Errorf("could not parse ownerID as UUID: %w", err)
		}
		project, err := c.projectRepository.Read(context.Background(), nil, projectUUID)
		if err != nil {
			if err == gorm.ErrRecordNotFound {
				return []string{}, nil
			}
			return nil, err
		}
		return []string{project.OrganizationID.String()}, nil
	case shared.SessionActorAsset:
		assetUUID, err := uuid.Parse(session.GetActorID())
		if err != nil {
			return nil, fmt.Errorf("could not parse ownerID as UUID: %w", err)
		}
		asset, err := c.assetRepository.ReadWithProject(context.Background(), nil, assetUUID)
		if err != nil {
			if err == gorm.ErrRecordNotFound {
				return []string{}, nil
			}
			return nil, err
		}
		return []string{asset.Project.OrganizationID.String()}, nil
	default:
		return nil, fmt.Errorf("unknown owner type: %s", session.GetSessionActorType())
	}
}

// delete all roles associated with an organization
func (c casbinRBACProvider) RevokeAllRolesForDomain(domain uuid.UUID) error {
	concurrencyMutex.Lock()
	defer concurrencyMutex.Unlock()
	_, err := c.enforcer.DeleteDomains("domain::" + domain.String())
	return err
}

func (c casbinRBACProvider) GetAllUsers() ([]string, error) {
	return withRLock(func() ([]string, error) {
		return c.enforcer.GetAllUsers()
	})
}

// get all organizations where the given user has the owner role
func (c casbinRBACProvider) GetOwnerDomainsOfUser(user string) ([]string, error) {
	policies, err := withRLock(func() ([][]string, error) {
		return c.enforcer.GetFilteredGroupingPolicy(0, "user::"+user, "role::"+string(shared.RoleOwner))
	})
	if err != nil {
		return nil, err
	}

	domains := make([]string, 0, len(policies))
	for _, p := range policies {
		if len(p) < 3 {
			// if we have less than 3 columns the output is malformed
			continue
		}
		// the domain is specified in the 3rd column with the domain:: prefix
		domains = append(domains, strings.TrimPrefix(p[2], "domain::"))
	}
	return domains, nil
}

// the provider can be used to create domain specific RBAC instances
func NewCasbinRBACProvider(db *gorm.DB, broker events.Broker, projectRepository shared.ProjectRepository, assetRepository shared.AssetRepository) (casbinRBACProvider, error) {
	enforcer, err := buildEnforcer(db, broker)
	if err != nil {
		return casbinRBACProvider{
			projectRepository: projectRepository,
			assetRepository:   assetRepository,
		}, err
	}
	return casbinRBACProvider{
		enforcer:          enforcer,
		projectRepository: projectRepository,
		assetRepository:   assetRepository,
	}, nil
}

func buildEnforcer(db *gorm.DB, broker events.Broker) (*casbin.ContextEnforcer, error) {
	a, err := gormadapter.NewAdapterByDB(db)
	if err != nil {
		return nil, err
	}
	path := os.Getenv("RBAC_CONFIG_PATH")
	if path == "" {
		path = "config/rbac_model.conf"
	}

	contextEnforcer, err := casbin.NewContextEnforcer(path, a)
	if err != nil {
		return nil, err
	}
	e := contextEnforcer.(*casbin.ContextEnforcer)

	watcher := newCasbinPubSubWatcher(broker)
	err = e.SetWatcher(watcher)
	if err != nil {
		return nil, fmt.Errorf("could not set watcher: %w", err)
	}
	err = watcher.SetUpdateCallback(func(string) {
		concurrencyMutex.Lock()
		defer concurrencyMutex.Unlock()
		err := e.LoadPolicy()
		if err != nil {
			slog.Error("error while loading policy after update", "err", err)
		} else {
			slog.Debug("policy successfully reloaded after update")
		}
	})
	if err != nil {
		return nil, fmt.Errorf("could not set update callback: %w", err)
	}

	if err = e.LoadPolicy(); err != nil {
		log.Println("LoadPolicy failed, err: ", err)
	}

	return e, nil
}
