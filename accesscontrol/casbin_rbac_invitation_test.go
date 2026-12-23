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
	"github.com/l3montree-dev/devguard/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransferInvitationMovesAllRolesToRealUser(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	asset := bootstrapTestAsset(t, rbac, bootstrapTestProject(t, rbac, nil))
	invitation := uuid.NewString()
	team := uuid.NewString()

	require.NoError(t, rbac.GrantRoleToInvitation(ctx, invitation, shared.RoleMember))
	require.NoError(t, rbac.AddInvitationToTeam(ctx, invitation, team))
	require.NoError(t, rbac.GrantInvitationRoleInProject(ctx, invitation, shared.RoleAdmin, project.ID.String()))
	require.NoError(t, rbac.GrantInvitationRoleInAsset(ctx, invitation, shared.RoleMember, asset.ID.String()))

	require.NoError(t, rbac.TransferInvitation(ctx, invitation, "alice"))

	role, err := rbac.GetDomainRole("alice")
	require.NoError(t, err)
	assert.Equal(t, shared.RoleMember, role)
	members, err := rbac.GetTeamMembers(team)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice"}, members)
	teamInvitations, err := rbac.GetTeamInvitations(team)
	require.NoError(t, err)
	assert.Empty(t, teamInvitations)
	assert.True(t, allowedInProject(t, rbac, "alice", project, shared.ActionUpdate))
	assert.True(t, allowedInAsset(t, rbac, "alice", asset, shared.ActionRead))

	invitations, err := rbac.GetAllInvitationsOfOrganization()
	require.NoError(t, err)
	assert.NotContains(t, invitations, invitation)
	projectInvitations, err := rbac.GetInvitationsOfProject(project.ID.String())
	require.NoError(t, err)
	assert.Empty(t, projectInvitations)
}

func TestTransferInvitationKeepsExistingRolesOfTarget(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	invitation := uuid.NewString()
	team := uuid.NewString()

	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))
	require.NoError(t, rbac.GrantRoleInProject(ctx, shared.NewSession("alice", shared.SessionActorUser, nil, false), shared.RoleMember, project.ID.String()))
	require.NoError(t, rbac.GrantRoleToInvitation(ctx, invitation, shared.RoleMember))
	require.NoError(t, rbac.AddInvitationToTeam(ctx, invitation, team))

	require.NoError(t, rbac.TransferInvitation(ctx, invitation, "alice"))

	members, err := rbac.GetTeamMembers(team)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice"}, members)
	assert.True(t, allowedInProject(t, rbac, "alice", project, shared.ActionRead))
}

func TestTransferInvitationWithoutRolesIsNoop(t *testing.T) {
	rbac := newTestCasbinRBAC(t, "org-1")

	require.NoError(t, rbac.TransferInvitation(context.Background(), uuid.NewString(), "alice"))
	assert.Empty(t, rbac.GetAllRoles("alice"))
}

func TestRevokeAllRolesOfInvitationRemovesInvitationOnly(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	invitation := uuid.NewString()

	team := uuid.NewString()

	require.NoError(t, rbac.GrantRoleToInvitation(ctx, invitation, shared.RoleMember))
	require.NoError(t, rbac.AddInvitationToTeam(ctx, invitation, team))
	require.NoError(t, rbac.GrantInvitationRoleInProject(ctx, invitation, shared.RoleMember, project.ID.String()))
	require.NoError(t, rbac.GrantRoleInProject(ctx, shared.NewSession("alice", shared.SessionActorUser, nil, false), shared.RoleMember, project.ID.String()))
	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))

	require.NoError(t, rbac.RevokeAllRolesOfInvitation(ctx, invitation))

	teamInvitations, err := rbac.GetTeamInvitations(team)
	require.NoError(t, err)
	assert.Empty(t, teamInvitations)
	members, err := rbac.GetTeamMembers(team)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice"}, members)

	invitations, err := rbac.GetAllInvitationsOfOrganization()
	require.NoError(t, err)
	assert.NotContains(t, invitations, invitation)
	projectInvitations, err := rbac.GetInvitationsOfProject(project.ID.String())
	require.NoError(t, err)
	assert.Empty(t, projectInvitations)
	assert.True(t, allowedInProject(t, rbac, "alice", project, shared.ActionRead))
}

func TestInvitationIDCannotAddressRolesOfRealUser(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	id := uuid.NewString()
	user := shared.NewSession(id, shared.SessionActorUser, nil, false)

	require.NoError(t, rbac.GrantRole(ctx, user, shared.RoleOwner))
	require.NoError(t, rbac.GrantRoleInProject(ctx, user, shared.RoleAdmin, project.ID.String()))

	require.NoError(t, rbac.RevokeAllRolesOfInvitation(ctx, id))
	require.NoError(t, rbac.RevokeInvitationRoleInProject(ctx, id, shared.RoleAdmin, project.ID.String()))

	role, err := rbac.GetDomainRole(id)
	require.NoError(t, err)
	assert.Equal(t, shared.RoleOwner, role)
	projectRole, err := rbac.GetProjectRole(id, project.ID.String())
	require.NoError(t, err)
	assert.Equal(t, shared.RoleAdmin, projectRole)
}

func TestInvitationsAreNotListedAsMembers(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	invitation := uuid.NewString()

	require.NoError(t, rbac.GrantRoleToInvitation(ctx, invitation, shared.RoleMember))
	require.NoError(t, rbac.GrantInvitationRoleInProject(ctx, invitation, shared.RoleAdmin, project.ID.String()))

	orgMembers, err := rbac.GetAllMembersOfOrganization()
	require.NoError(t, err)
	assert.NotContains(t, orgMembers, invitation)
	projectMembers, err := rbac.GetAllMembersOfProject(project.ID.String())
	require.NoError(t, err)
	assert.NotContains(t, projectMembers, invitation)

	invitations, err := rbac.GetAllInvitationsOfOrganization()
	require.NoError(t, err)
	assert.Equal(t, []string{invitation}, invitations)
	projectInvitations, err := rbac.GetInvitationsOfProject(project.ID.String())
	require.NoError(t, err)
	assert.Equal(t, map[string]shared.Role{invitation: shared.RoleAdmin}, projectInvitations)
}

func TestInvitationTeamMembershipIsSeparateFromUsers(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	team := uuid.NewString()
	id := uuid.NewString()

	require.NoError(t, rbac.AddUserToTeam(ctx, id, team))
	require.NoError(t, rbac.AddInvitationToTeam(ctx, id, team))

	require.NoError(t, rbac.RemoveInvitationFromTeam(ctx, id, team))

	members, err := rbac.GetTeamMembers(team)
	require.NoError(t, err)
	assert.Equal(t, []string{id}, members)
	teamInvitations, err := rbac.GetTeamInvitations(team)
	require.NoError(t, err)
	assert.Empty(t, teamInvitations)
}
