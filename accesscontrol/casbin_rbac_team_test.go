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
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func bootstrapTestProject(t *testing.T, rbac *casbinRBAC, parent *models.Project) *models.Project {
	t.Helper()
	ctx := context.Background()
	project := &models.Project{Model: models.Model{ID: uuid.New()}}
	id := project.ID.String()
	require.NoError(t, rbac.InheritProjectRole(ctx, shared.RoleAdmin, shared.RoleMember, id))
	require.NoError(t, rbac.AllowRoleInProject(ctx, id, shared.RoleMember, shared.ObjectProject, []shared.Action{shared.ActionRead}))
	require.NoError(t, rbac.AllowRoleInProject(ctx, id, shared.RoleAdmin, shared.ObjectProject, []shared.Action{shared.ActionUpdate}))
	if parent != nil {
		project.ParentID = &parent.ID
		require.NoError(t, rbac.InheritProjectRolesAcrossProjects(ctx,
			shared.ProjectRole{Role: shared.RoleAdmin, Project: parent.ID.String()},
			shared.ProjectRole{Role: shared.RoleAdmin, Project: id},
		))
	}
	return project
}

func bootstrapTestAsset(t *testing.T, rbac *casbinRBAC, project *models.Project) *models.Asset {
	t.Helper()
	ctx := context.Background()
	asset := &models.Asset{Model: models.Model{ID: uuid.New()}, ProjectID: project.ID}
	id := asset.ID.String()
	require.NoError(t, rbac.LinkProjectAndAssetRole(ctx, shared.RoleAdmin, shared.RoleAdmin, project.ID.String(), id))
	require.NoError(t, rbac.InheritAssetRole(ctx, shared.RoleAdmin, shared.RoleMember, id))
	require.NoError(t, rbac.AllowRoleInAsset(ctx, id, shared.RoleMember, shared.ObjectAsset, []shared.Action{shared.ActionRead}))
	require.NoError(t, rbac.AllowRoleInAsset(ctx, id, shared.RoleAdmin, shared.ObjectAsset, []shared.Action{shared.ActionUpdate}))
	return asset
}

func allowedInProject(t *testing.T, rbac *casbinRBAC, user string, project *models.Project, action shared.Action) bool {
	t.Helper()
	allowed, err := rbac.IsAllowedInProject(context.Background(), project, shared.NewSession(user, shared.SessionActorUser, nil, false), shared.ObjectProject, action, shared.ActorScope{})
	require.NoError(t, err)
	return allowed
}

func allowedInAsset(t *testing.T, rbac *casbinRBAC, user string, asset *models.Asset, action shared.Action) bool {
	t.Helper()
	allowed, err := rbac.IsAllowedInAsset(context.Background(), asset, shared.NewSession(user, shared.SessionActorUser, nil, false), shared.ObjectAsset, action)
	require.NoError(t, err)
	return allowed
}

func TestTeamMemberGetsProjectPermissions(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	team := uuid.NewString()

	assert.False(t, allowedInProject(t, rbac, "alice", project, shared.ActionRead))

	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, team, shared.RoleMember, project.ID.String()))

	assert.True(t, allowedInProject(t, rbac, "alice", project, shared.ActionRead))
	assert.False(t, allowedInProject(t, rbac, "alice", project, shared.ActionUpdate))
	assert.False(t, allowedInProject(t, rbac, "bob", project, shared.ActionRead))
}

func TestTeamAdminInheritsAssetAndSubprojectPermissions(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	subproject := bootstrapTestProject(t, rbac, project)
	asset := bootstrapTestAsset(t, rbac, project)
	team := uuid.NewString()

	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, team, shared.RoleAdmin, project.ID.String()))

	assert.True(t, allowedInProject(t, rbac, "alice", project, shared.ActionUpdate))
	assert.True(t, allowedInProject(t, rbac, "alice", subproject, shared.ActionUpdate))
	assert.True(t, allowedInAsset(t, rbac, "alice", asset, shared.ActionRead))
	assert.True(t, allowedInAsset(t, rbac, "alice", asset, shared.ActionUpdate))
}

func TestTeamOnAssetDoesNotGrantProjectAccess(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	asset := bootstrapTestAsset(t, rbac, project)
	team := uuid.NewString()

	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))
	require.NoError(t, rbac.GrantTeamRoleInAsset(ctx, team, shared.RoleMember, asset.ID.String()))

	assert.True(t, allowedInAsset(t, rbac, "alice", asset, shared.ActionRead))
	assert.False(t, allowedInAsset(t, rbac, "alice", asset, shared.ActionUpdate))
	assert.False(t, allowedInProject(t, rbac, "alice", project, shared.ActionRead))
}

func TestRemoveUserFromTeamRevokesAccess(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	team := uuid.NewString()

	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))
	require.NoError(t, rbac.AddUserToTeam(ctx, "bob", team))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, team, shared.RoleMember, project.ID.String()))

	require.NoError(t, rbac.RemoveUserFromTeam(ctx, "alice", team))

	assert.False(t, allowedInProject(t, rbac, "alice", project, shared.ActionRead))
	assert.True(t, allowedInProject(t, rbac, "bob", project, shared.ActionRead))
}

func TestRevokeTeamRoleInProjectRevokesAccess(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	team := uuid.NewString()

	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, team, shared.RoleMember, project.ID.String()))
	require.NoError(t, rbac.RevokeTeamRoleInProject(ctx, team, shared.RoleMember, project.ID.String()))

	assert.False(t, allowedInProject(t, rbac, "alice", project, shared.ActionRead))
	members, err := rbac.GetTeamMembers(team)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice"}, members)
}

func TestRevokeAllRolesOfTeamKeepsOtherTeams(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	asset := bootstrapTestAsset(t, rbac, project)
	team := uuid.NewString()
	otherTeam := uuid.NewString()

	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, team, shared.RoleMember, project.ID.String()))
	require.NoError(t, rbac.GrantTeamRoleInAsset(ctx, team, shared.RoleMember, asset.ID.String()))
	require.NoError(t, rbac.AddUserToTeam(ctx, "bob", otherTeam))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, otherTeam, shared.RoleMember, project.ID.String()))

	require.NoError(t, rbac.RevokeAllRolesOfTeam(ctx, team))

	assert.False(t, allowedInProject(t, rbac, "alice", project, shared.ActionRead))
	assert.False(t, allowedInAsset(t, rbac, "alice", asset, shared.ActionRead))
	members, err := rbac.GetTeamMembers(team)
	require.NoError(t, err)
	assert.Empty(t, members)

	assert.True(t, allowedInProject(t, rbac, "bob", project, shared.ActionRead))
	teams, err := rbac.GetTeamsOfProject(project.ID.String())
	require.NoError(t, err)
	assert.Equal(t, map[string]shared.TeamRole{otherTeam: {Role: shared.RoleMember}}, teams)
}

func TestGetTeamMembersReturnsOnlyDirectUsers(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	team := uuid.NewString()

	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))
	require.NoError(t, rbac.AddUserToTeam(ctx, "bob", team))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, team, shared.RoleAdmin, project.ID.String()))
	require.NoError(t, rbac.GrantRoleInProject(ctx, shared.NewSession("carol", shared.SessionActorUser, nil, false), shared.RoleAdmin, project.ID.String()))

	members, err := rbac.GetTeamMembers(team)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"alice", "bob"}, members)
}

func TestGetTeamsOfProjectAndAssetReturnRoles(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	asset := bootstrapTestAsset(t, rbac, project)
	developers := uuid.NewString()
	backend := uuid.NewString()
	both := uuid.NewString()

	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, developers, shared.RoleMember, project.ID.String()))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, backend, shared.RoleAdmin, project.ID.String()))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, both, shared.RoleMember, project.ID.String()))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, both, shared.RoleAdmin, project.ID.String()))
	require.NoError(t, rbac.GrantTeamRoleInAsset(ctx, developers, shared.RoleAdmin, asset.ID.String()))

	teams, err := rbac.GetTeamsOfProject(project.ID.String())
	require.NoError(t, err)
	assert.Equal(t, map[string]shared.TeamRole{
		developers: {Role: shared.RoleMember},
		backend:    {Role: shared.RoleAdmin},
		both:       {Role: shared.RoleAdmin},
	}, teams)

	assetTeams, err := rbac.GetTeamsOfAsset(asset.ID.String())
	require.NoError(t, err)
	assert.Equal(t, map[string]shared.TeamRole{
		developers: {Role: shared.RoleAdmin},
		backend:    {Role: shared.RoleAdmin, InheritedRole: shared.RoleAdmin},
		both:       {Role: shared.RoleAdmin, InheritedRole: shared.RoleAdmin},
	}, assetTeams)
}

func TestGetTeamsIncludeInheritedRoles(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	parent := bootstrapTestProject(t, rbac, nil)
	child := bootstrapTestProject(t, rbac, parent)
	asset := bootstrapTestAsset(t, rbac, child)
	parentAdmins := uuid.NewString()
	parentMembers := uuid.NewString()
	childMembers := uuid.NewString()
	assetMembers := uuid.NewString()

	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", parentAdmins))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, parentAdmins, shared.RoleAdmin, parent.ID.String()))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, parentAdmins, shared.RoleMember, child.ID.String()))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, parentMembers, shared.RoleMember, parent.ID.String()))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, childMembers, shared.RoleMember, child.ID.String()))
	require.NoError(t, rbac.GrantTeamRoleInAsset(ctx, assetMembers, shared.RoleMember, asset.ID.String()))

	// only admin roles are inherited across projects and from project to asset
	childTeams, err := rbac.GetTeamsOfProject(child.ID.String())
	require.NoError(t, err)
	assert.Equal(t, map[string]shared.TeamRole{
		parentAdmins: {Role: shared.RoleAdmin, InheritedRole: shared.RoleAdmin},
		childMembers: {Role: shared.RoleMember},
	}, childTeams)

	assetTeams, err := rbac.GetTeamsOfAsset(asset.ID.String())
	require.NoError(t, err)
	assert.Equal(t, map[string]shared.TeamRole{
		parentAdmins: {Role: shared.RoleAdmin, InheritedRole: shared.RoleAdmin},
		assetMembers: {Role: shared.RoleMember},
	}, assetTeams)
}

func TestGetInheritedRoleIgnoresDirectRoles(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	parent := bootstrapTestProject(t, rbac, nil)
	child := bootstrapTestProject(t, rbac, parent)
	asset := bootstrapTestAsset(t, rbac, child)
	require.NoError(t, rbac.LinkDomainAndProjectRole(ctx, shared.RoleAdmin, shared.RoleAdmin, parent.ID.String()))
	require.NoError(t, rbac.LinkDomainAndProjectRole(ctx, shared.RoleAdmin, shared.RoleAdmin, child.ID.String()))
	session := func(user string) shared.AuthSession {
		return shared.NewSession(user, shared.SessionActorUser, nil, false)
	}

	// org admin
	require.NoError(t, rbac.GrantRole(ctx, session("alice"), shared.RoleAdmin))
	// direct admin of the child project only
	require.NoError(t, rbac.GrantRole(ctx, session("bob"), shared.RoleMember))
	require.NoError(t, rbac.GrantRoleInProject(ctx, session("bob"), shared.RoleAdmin, child.ID.String()))
	// admin of the parent project
	require.NoError(t, rbac.GrantRole(ctx, session("carol"), shared.RoleMember))
	require.NoError(t, rbac.GrantRoleInProject(ctx, session("carol"), shared.RoleAdmin, parent.ID.String()))
	// direct admin of the child project and member through a team
	team := uuid.NewString()
	require.NoError(t, rbac.GrantRole(ctx, session("dave"), shared.RoleMember))
	require.NoError(t, rbac.GrantRoleInProject(ctx, session("dave"), shared.RoleAdmin, child.ID.String()))
	require.NoError(t, rbac.AddUserToTeam(ctx, "dave", team))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, team, shared.RoleMember, child.ID.String()))

	for user, expected := range map[string]shared.Role{
		"alice": shared.RoleAdmin,
		"bob":   "",
		"carol": shared.RoleAdmin,
		"dave":  shared.RoleMember,
	} {
		role, err := rbac.GetInheritedProjectRole(user, child.ID.String())
		require.NoError(t, err)
		assert.Equal(t, expected, role, user)
	}

	// every admin of the project is an inherited admin of the asset
	role, err := rbac.GetInheritedAssetRole("bob", asset.ID.String())
	require.NoError(t, err)
	assert.Equal(t, shared.RoleAdmin, role)

	require.NoError(t, rbac.GrantRole(ctx, session("erin"), shared.RoleMember))
	require.NoError(t, rbac.GrantRoleInAsset(ctx, session("erin"), shared.RoleAdmin, asset.ID.String()))
	role, err = rbac.GetInheritedAssetRole("erin", asset.ID.String())
	require.NoError(t, err)
	assert.Equal(t, shared.Role(""), role)
}

func TestRemoveUserFromAllTeamsKeepsDirectRoles(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	otherProject := bootstrapTestProject(t, rbac, nil)
	team := uuid.NewString()
	otherTeam := uuid.NewString()

	require.NoError(t, rbac.GrantRole(ctx, shared.NewSession("alice", shared.SessionActorUser, nil, false), shared.RoleMember))
	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))
	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", otherTeam))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, team, shared.RoleMember, project.ID.String()))
	require.NoError(t, rbac.GrantRoleInProject(ctx, shared.NewSession("alice", shared.SessionActorUser, nil, false), shared.RoleMember, otherProject.ID.String()))

	require.NoError(t, rbac.RemoveUserFromAllTeams(ctx, "alice"))

	assert.False(t, allowedInProject(t, rbac, "alice", project, shared.ActionRead))
	assert.True(t, allowedInProject(t, rbac, "alice", otherProject, shared.ActionRead))
	role, err := rbac.GetDomainRole("alice")
	require.NoError(t, err)
	assert.Equal(t, shared.RoleMember, role)
	for _, tm := range []string{team, otherTeam} {
		members, err := rbac.GetTeamMembers(tm)
		require.NoError(t, err)
		assert.Empty(t, members)
	}
}

func TestRemovedOrgMemberLosesAccessOnlyAfterLeavingTeams(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	org := &models.Org{}
	alice := shared.NewSession("alice", shared.SessionActorUser, nil, false)
	team := uuid.NewString()

	require.NoError(t, rbac.GrantRole(ctx, alice, shared.RoleMember))
	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))

	require.NoError(t, rbac.RevokeRole(ctx, alice, shared.RoleMember))
	hasAccess, err := rbac.HasAccess(ctx, alice, org, shared.ActorScope{})
	require.NoError(t, err)
	assert.True(t, hasAccess)

	require.NoError(t, rbac.RemoveUserFromAllTeams(ctx, "alice"))
	hasAccess, err = rbac.HasAccess(ctx, alice, org, shared.ActorScope{})
	require.NoError(t, err)
	assert.False(t, hasAccess)
	members, err := rbac.GetAllMembersOfOrganization()
	require.NoError(t, err)
	assert.NotContains(t, members, "alice")
}

func TestIsManagedViaTeamInProject(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	projectID := project.ID.String()
	team := uuid.NewString()

	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, team, shared.RoleMember, projectID))
	require.NoError(t, rbac.AddUserToTeam(ctx, "teamOnly", team))
	require.NoError(t, rbac.AddUserToTeam(ctx, "both", team))
	require.NoError(t, rbac.GrantRoleInProject(ctx, shared.NewSession("both", shared.SessionActorUser, nil, false), shared.RoleAdmin, projectID))
	require.NoError(t, rbac.GrantRoleInProject(ctx, shared.NewSession("direct", shared.SessionActorUser, nil, false), shared.RoleMember, projectID))
	require.NoError(t, rbac.AddUserToTeam(ctx, "otherTeam", uuid.NewString()))

	cases := map[string]bool{
		"teamOnly":  true,
		"both":      false,
		"direct":    false,
		"otherTeam": false,
		"stranger":  false,
	}
	for user, expected := range cases {
		managed, err := rbac.IsManagedViaTeamInProject(user, projectID)
		require.NoError(t, err)
		assert.Equal(t, expected, managed, user)
	}
}

func TestIsManagedViaTeamInAsset(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	asset := bootstrapTestAsset(t, rbac, project)
	assetID := asset.ID.String()
	team := uuid.NewString()

	require.NoError(t, rbac.GrantTeamRoleInAsset(ctx, team, shared.RoleAdmin, assetID))
	require.NoError(t, rbac.AddUserToTeam(ctx, "teamOnly", team))
	require.NoError(t, rbac.GrantRoleInAsset(ctx, shared.NewSession("direct", shared.SessionActorUser, nil, false), shared.RoleMember, assetID))

	managed, err := rbac.IsManagedViaTeamInAsset("teamOnly", assetID)
	require.NoError(t, err)
	assert.True(t, managed)

	managed, err = rbac.IsManagedViaTeamInAsset("direct", assetID)
	require.NoError(t, err)
	assert.False(t, managed)

	managed, err = rbac.IsManagedViaTeamInProject("teamOnly", project.ID.String())
	require.NoError(t, err)
	assert.False(t, managed)
}

func TestIsManagedViaTeamIgnoresUsersWithOtherAccess(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	projectID := project.ID.String()
	asset := bootstrapTestAsset(t, rbac, project)
	team := uuid.NewString()
	require.NoError(t, rbac.LinkDomainAndProjectRole(ctx, shared.RoleAdmin, shared.RoleAdmin, projectID))
	require.NoError(t, rbac.GrantTeamRoleInProject(ctx, team, shared.RoleMember, projectID))
	require.NoError(t, rbac.GrantTeamRoleInAsset(ctx, team, shared.RoleMember, asset.ID.String()))

	require.NoError(t, rbac.GrantRole(ctx, shared.NewSession("orgAdmin", shared.SessionActorUser, nil, false), shared.RoleAdmin))
	require.NoError(t, rbac.AddUserToTeam(ctx, "orgAdmin", team))
	require.NoError(t, rbac.GrantRoleInProject(ctx, shared.NewSession("projectAdmin", shared.SessionActorUser, nil, false), shared.RoleAdmin, projectID))
	require.NoError(t, rbac.AddUserToTeam(ctx, "projectAdmin", team))
	require.NoError(t, rbac.GrantRole(ctx, shared.NewSession("teamOnly", shared.SessionActorUser, nil, false), shared.RoleMember))
	require.NoError(t, rbac.AddUserToTeam(ctx, "teamOnly", team))

	for user, expected := range map[string]bool{"orgAdmin": false, "projectAdmin": false, "teamOnly": true} {
		managed, err := rbac.IsManagedViaTeamInProject(user, projectID)
		require.NoError(t, err)
		assert.Equal(t, expected, managed, "project: "+user)

		managed, err = rbac.IsManagedViaTeamInAsset(user, asset.ID.String())
		require.NoError(t, err)
		assert.Equal(t, expected, managed, "asset: "+user)
	}
}
