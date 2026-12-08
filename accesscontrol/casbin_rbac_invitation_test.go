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

func TestTransferUserMovesAllRolesToRealUser(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	asset := bootstrapTestAsset(t, rbac, bootstrapTestProject(t, rbac, nil))
	invitation := uuid.NewString()
	invitationSession := shared.NewSession(invitation, shared.SessionActorUser, nil, false)
	team := uuid.NewString()

	require.NoError(t, rbac.GrantRole(ctx, invitationSession, shared.RoleMember))
	require.NoError(t, rbac.AddUserToTeam(ctx, invitation, team))
	require.NoError(t, rbac.GrantRoleInProject(ctx, invitationSession, shared.RoleAdmin, project.ID.String()))
	require.NoError(t, rbac.GrantRoleInAsset(ctx, invitationSession, shared.RoleMember, asset.ID.String()))

	require.NoError(t, rbac.TransferUser(ctx, invitation, "alice"))

	role, err := rbac.GetDomainRole("alice")
	require.NoError(t, err)
	assert.Equal(t, shared.RoleMember, role)
	members, err := rbac.GetTeamMembers(team)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice"}, members)
	assert.True(t, allowedInProject(t, rbac, "alice", project, shared.ActionUpdate))
	assert.True(t, allowedInAsset(t, rbac, "alice", asset, shared.ActionRead))

	assert.Empty(t, rbac.GetAllRoles(invitation))
	orgMembers, err := rbac.GetAllMembersOfOrganization()
	require.NoError(t, err)
	assert.NotContains(t, orgMembers, invitation)
}

func TestTransferUserKeepsExistingRolesOfTarget(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	invitation := uuid.NewString()
	team := uuid.NewString()

	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))
	require.NoError(t, rbac.GrantRoleInProject(ctx, shared.NewSession("alice", shared.SessionActorUser, nil, false), shared.RoleMember, project.ID.String()))
	require.NoError(t, rbac.AddUserToTeam(ctx, invitation, team))

	require.NoError(t, rbac.TransferUser(ctx, invitation, "alice"))

	members, err := rbac.GetTeamMembers(team)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice"}, members)
	assert.True(t, allowedInProject(t, rbac, "alice", project, shared.ActionRead))
	assert.Empty(t, rbac.GetAllRoles(invitation))
}

func TestTransferUserWithoutRolesIsNoop(t *testing.T) {
	rbac := newTestCasbinRBAC(t, "org-1")

	require.NoError(t, rbac.TransferUser(context.Background(), uuid.NewString(), "alice"))
	assert.Empty(t, rbac.GetAllRoles("alice"))
}

func TestRevokeAllRolesOfUserRemovesPlaceholderOnly(t *testing.T) {
	ctx := context.Background()
	rbac := newTestCasbinRBAC(t, "org-1")
	project := bootstrapTestProject(t, rbac, nil)
	invitation := uuid.NewString()
	invitationSession := shared.NewSession(invitation, shared.SessionActorUser, nil, false)
	team := uuid.NewString()

	require.NoError(t, rbac.GrantRole(ctx, invitationSession, shared.RoleMember))
	require.NoError(t, rbac.AddUserToTeam(ctx, invitation, team))
	require.NoError(t, rbac.GrantRoleInProject(ctx, invitationSession, shared.RoleMember, project.ID.String()))
	require.NoError(t, rbac.AddUserToTeam(ctx, "alice", team))

	require.NoError(t, rbac.RevokeAllRolesOfUser(ctx, invitation))

	assert.Empty(t, rbac.GetAllRoles(invitation))
	assert.False(t, allowedInProject(t, rbac, invitation, project, shared.ActionRead))
	members, err := rbac.GetTeamMembers(team)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice"}, members)
}
