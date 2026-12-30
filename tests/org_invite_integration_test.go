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

package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/ory/client-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// ── helpers ──────────────────────────────────────────────────────────────────

// rolesFromMembers converts a member list into a userID→role map.
func rolesFromMembers(members []dtos.User) map[string]string {
	m := make(map[string]string, len(members))
	for _, u := range members {
		m[u.ID] = u.Role
	}
	return m
}

// CreateOrgWithOwner creates an org via the controller on behalf of ownerUserID,
// which also bootstraps RBAC (owner role, role hierarchy, permissions).
func (f *TestFixture) CreateOrgWithOwner(t testing.TB, e *echo.Echo, ownerUserID string, name string) models.Org {
	t.Helper()

	body, err := json.Marshal(dtos.OrgCreateRequest{Name: name})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/organizations", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)

	session := NewUserSession(t, ownerUserID)
	shared.SetSession(ctx, session)

	require.NoError(t, f.App.OrgController.Create(ctx))
	require.Equal(t, 200, rec.Code)

	var org models.Org
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &org))
	return org
}

// InviteMember sends an invitation for the given email to the org on behalf of inviterUserID.
// Returns the created Invitation (including the Code).
func (f *TestFixture) InviteMember(t testing.TB, e *echo.Echo, org models.Org, inviterUserID string, email string) models.Invitation {
	t.Helper()

	body, err := json.Marshal(dtos.InviteRequest{Email: email})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)

	session := NewUserSession(t, inviterUserID)
	shared.SetSession(ctx, session)
	shared.SetOrg(ctx, org)
	shared.SetRBAC(ctx, f.App.RBACProvider.GetDomainRBAC(org.ID.String()))

	adminClient := &mocks.AdminClient{}
	adminClient.On("ListUsers", mock.Anything).Return([]client.Identity{}, nil)
	shared.SetAuthAdminClient(ctx, adminClient)
	integration := &mocks.IntegrationAggregate{}
	integration.On("GetUsers", mock.Anything).Return([]dtos.User{})
	shared.SetThirdPartyIntegration(ctx, integration)

	require.NoError(t, f.App.OrgController.InviteMember(ctx))
	require.Equal(t, 200, rec.Code)

	var invitation models.Invitation
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &invitation))
	require.NotEmpty(t, invitation.Code)

	return invitation
}

// AcceptInvitation lets the user identified by userID + email accept the invitation with the given code.
// Returns the org that is returned by the handler.
func (f *TestFixture) AcceptInvitation(t testing.TB, e *echo.Echo, code string, userID string, email string) models.Org {
	t.Helper()

	body, err := json.Marshal(dtos.AcceptInvitationRequest{Code: code})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/accept-invitation", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)

	session := NewUserSession(t, userID)
	shared.SetSession(ctx, session)

	adminClient := mocks.NewAdminClient(t)
	adminClient.On("GetIdentity", req.Context(), userID).Return(
		client.Identity{Id: userID, Traits: map[string]any{"email": email}},
		nil,
	)
	shared.SetAuthAdminClient(ctx, adminClient)

	require.NoError(t, f.App.OrgController.AcceptInvitation(ctx))
	require.Equal(t, 200, rec.Code)

	var org models.Org
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &org))
	return org
}

// GetOrgMembers calls the Members endpoint and returns the list of members with their roles.
func (f *TestFixture) GetOrgMembers(t testing.TB, e *echo.Echo, org models.Org, identities []client.Identity) []dtos.User {
	t.Helper()

	byID := make(map[string]client.Identity, len(identities))
	for _, id := range identities {
		byID[id.Id] = id
	}

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)

	shared.SetOrg(ctx, org)
	shared.SetRBAC(ctx, f.App.RBACProvider.GetDomainRBAC(org.ID.String()))

	rbacMembers, err := f.App.RBACProvider.GetDomainRBAC(org.ID.String()).GetAllMembersOfOrganization()
	require.NoError(t, err)
	var filteredIdentities []client.Identity
	for _, memberID := range rbacMembers {
		if identity, ok := byID[memberID]; ok {
			filteredIdentities = append(filteredIdentities, identity)
		}
	}

	adminClient := mocks.NewAdminClient(t)
	adminClient.On("ListUsers", mock.Anything).Return(filteredIdentities, nil)
	shared.SetAuthAdminClient(ctx, adminClient)

	integration := mocks.NewIntegrationAggregate(t)
	integration.On("GetUsers", mock.Anything).Return([]dtos.User{})
	shared.SetThirdPartyIntegration(ctx, integration)

	require.NoError(t, f.App.OrgController.Members(ctx))
	require.Equal(t, 200, rec.Code)

	var members []dtos.User
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &members))
	return members
}

// ChangeRole calls the ChangeRole endpoint as callerUserID to set targetUserID's role.
// Returns the HTTP error if the handler fails, nil on success (HTTP 200).
func (f *TestFixture) ChangeRole(t testing.TB, e *echo.Echo, org models.Org, callerUserID string, targetUserID string, newRole string) error {
	t.Helper()

	body, err := json.Marshal(dtos.OrgChangeRoleRequest{Role: newRole})
	require.NoError(t, err)

	req := httptest.NewRequest("PUT", "/", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)
	ctx.SetParamNames("userID")
	ctx.SetParamValues(targetUserID)

	session := NewUserSession(t, callerUserID)
	shared.SetSession(ctx, session)
	shared.SetOrg(ctx, org)
	shared.SetRBAC(ctx, f.App.RBACProvider.GetDomainRBAC(org.ID.String()))

	return f.App.OrgController.ChangeRole(ctx)
}

// RemoveMember calls the RemoveMember endpoint as callerUserID to remove targetUserID from the org.
// It first checks whether the caller has ActionUpdate permission on the org (as the middleware would),
// returning HTTP 403 if not. Returns nil on success (HTTP 200).
func (f *TestFixture) RemoveMember(t testing.TB, e *echo.Echo, org models.Org, callerUserID string, targetUserID string) error {
	t.Helper()

	rbac := f.App.RBACProvider.GetDomainRBAC(org.ID.String())

	callerSession := NewUserSession(t, callerUserID)

	allowed, err := rbac.IsAllowed(context.Background(), callerSession, &org, shared.ObjectOrganization, shared.ActionUpdate, shared.ActorScope{})
	require.NoError(t, err)
	if !allowed {
		return echo.NewHTTPError(403, "forbidden")
	}

	req := httptest.NewRequest("DELETE", "/", nil)
	rec := httptest.NewRecorder()
	ctx := e.NewContext(req, rec)
	ctx.SetParamNames("userID")
	ctx.SetParamValues(targetUserID)

	shared.SetOrg(ctx, org)
	shared.SetRBAC(ctx, rbac)

	if err := f.App.OrgController.RemoveMember(ctx); err != nil {
		return err
	}
	require.Equal(t, 200, rec.Code)
	return nil
}

// ── tests ─────────────────────────────────────────────────────────────────────

// TestOrgInviteWorkflow covers the core invitation flow end-to-end.
func TestOrgInviteWorkflow(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		const (
			userAID    = "user-a-id"
			userBID    = "user-b-id"
			userBEmail = "user-b@example.com"
		)

		e := echo.New()
		org := f.CreateOrgWithOwner(t, e, userAID, "test-invite-org")

		t.Run("invited user joins as member", func(t *testing.T) {
			invitation := f.InviteMember(t, e, org, userAID, userBEmail)
			f.AcceptInvitation(t, e, invitation.Code, userBID, userBEmail)

			roles := rolesFromMembers(f.GetOrgMembers(t, e, org, []client.Identity{
				{Id: userAID, Traits: map[string]any{"email": "user-a@example.com"}},
				{Id: userBID, Traits: map[string]any{"email": userBEmail}},
			}))

			assert.Equal(t, string(shared.RoleMember), roles[userBID])
			assert.Equal(t, string(shared.RoleOwner), roles[userAID])
		})

		t.Run("owner can promote member to admin", func(t *testing.T) {
			require.NoError(t, f.ChangeRole(t, e, org, userAID, userBID, "admin"))

			roles := rolesFromMembers(f.GetOrgMembers(t, e, org, []client.Identity{
				{Id: userAID, Traits: map[string]any{"email": "user-a@example.com"}},
				{Id: userBID, Traits: map[string]any{"email": userBEmail}},
			}))

			assert.Equal(t, string(shared.RoleAdmin), roles[userBID])
			assert.Equal(t, string(shared.RoleOwner), roles[userAID])
		})

		t.Run("invitation code cannot be reused", func(t *testing.T) {
			invitation := f.InviteMember(t, e, org, userAID, "once@example.com")
			f.AcceptInvitation(t, e, invitation.Code, "once-user-id", "once@example.com")

			body, _ := json.Marshal(dtos.AcceptInvitationRequest{Code: invitation.Code})
			req := httptest.NewRequest("POST", "/accept-invitation", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			ctx := e.NewContext(req, httptest.NewRecorder())

			session := NewUserSession(t, "once-user-id")
			shared.SetSession(ctx, session)
			shared.SetAuthAdminClient(ctx, mocks.NewAdminClient(t))

			err := f.App.OrgController.AcceptInvitation(ctx)
			require.Error(t, err)
			assert.Equal(t, 404, err.(*echo.HTTPError).Code)
		})

		t.Run("roles of a pending invitation are transferred on accept", func(t *testing.T) {
			ctx := context.Background()
			rbac := f.App.RBACProvider.GetDomainRBAC(org.ID.String())
			invitation := f.InviteMember(t, e, org, userAID, "pending@example.com")
			invitationID := invitation.ID.String()
			project := uuid.NewString()
			team := uuid.NewString()

			invitations, err := rbac.GetAllInvitationsOfOrganization()
			require.NoError(t, err)
			assert.Contains(t, invitations, invitationID)
			orgMembers, err := rbac.GetAllMembersOfOrganization()
			require.NoError(t, err)
			assert.NotContains(t, orgMembers, invitationID)

			require.NoError(t, rbac.AddInvitationToTeam(ctx, invitationID, team))
			require.NoError(t, rbac.GrantInvitationRoleInProject(ctx, invitationID, shared.RoleAdmin, project))

			f.AcceptInvitation(t, e, invitation.Code, "pending-user-id", "pending@example.com")

			teamMembers, err := rbac.GetTeamMembers(team)
			require.NoError(t, err)
			assert.Equal(t, []string{"pending-user-id"}, teamMembers)

			role, err := rbac.GetProjectRole("pending-user-id", project)
			require.NoError(t, err)
			assert.Equal(t, shared.RoleAdmin, role)
			orgMembers, err = rbac.GetAllMembersOfOrganization()
			require.NoError(t, err)
			assert.Contains(t, orgMembers, "pending-user-id")
			invitations, err = rbac.GetAllInvitationsOfOrganization()
			require.NoError(t, err)
			assert.NotContains(t, invitations, invitationID)
		})

		revokeInvitation := func(id string) error {
			req := httptest.NewRequest("DELETE", "/", nil)
			ctx := e.NewContext(req, httptest.NewRecorder())
			ctx.SetParamNames("ID")
			ctx.SetParamValues(id)
			shared.SetOrg(ctx, org)
			shared.SetRBAC(ctx, f.App.RBACProvider.GetDomainRBAC(org.ID.String()))
			return f.App.OrgController.RevokeInvitation(ctx)
		}

		t.Run("revoking an invitation removes its roles", func(t *testing.T) {
			rbac := f.App.RBACProvider.GetDomainRBAC(org.ID.String())
			invitation := f.InviteMember(t, e, org, userAID, "revoked@example.com")
			invitationID := invitation.ID.String()
			project := uuid.NewString()
			team := uuid.NewString()
			require.NoError(t, rbac.GrantInvitationRoleInProject(context.Background(), invitationID, shared.RoleMember, project))
			require.NoError(t, rbac.AddInvitationToTeam(context.Background(), invitationID, team))

			require.NoError(t, revokeInvitation(invitationID))

			teamInvitations, err := rbac.GetTeamInvitations(team)
			require.NoError(t, err)
			assert.Empty(t, teamInvitations)

			invitations, err := rbac.GetAllInvitationsOfOrganization()
			require.NoError(t, err)
			assert.NotContains(t, invitations, invitationID)
			projectInvitations, err := rbac.GetInvitationsOfProject(project)
			require.NoError(t, err)
			assert.Empty(t, projectInvitations)
		})

		t.Run("revoking an invitation with the id of a real user keeps the roles of that user", func(t *testing.T) {
			rbac := f.App.RBACProvider.GetDomainRBAC(org.ID.String())
			userID := uuid.NewString()
			require.NoError(t, rbac.GrantRole(context.Background(), shared.NewSession(userID, shared.SessionActorUser, nil, false), shared.RoleAdmin))

			err := revokeInvitation(userID)
			require.Error(t, err)
			assert.Equal(t, 404, err.(*echo.HTTPError).Code)

			role, err := rbac.GetDomainRole(userID)
			require.NoError(t, err)
			assert.Equal(t, shared.RoleAdmin, role)
		})

		t.Run("expired invitations lose their roles but stay listed", func(t *testing.T) {
			ctx := context.Background()
			rbac := f.App.RBACProvider.GetDomainRBAC(org.ID.String())
			expired := f.InviteMember(t, e, org, userAID, "expired@example.com")
			fresh := f.InviteMember(t, e, org, userAID, "fresh@example.com")
			project := uuid.NewString()
			team := uuid.NewString()
			for _, inv := range []models.Invitation{expired, fresh} {
				require.NoError(t, rbac.GrantInvitationRoleInProject(ctx, inv.ID.String(), shared.RoleMember, project))
				require.NoError(t, rbac.AddInvitationToTeam(ctx, inv.ID.String(), team))
			}
			require.NoError(t, f.DB.Model(&models.Invitation{}).Where("id = ?", expired.ID).Update("created_at", time.Now().Add(-models.InvitationExpiryDuration-time.Hour)).Error)

			require.NoError(t, f.CreateDaemonRunner().RevokeExpiredInvitations(ctx))

			invitations, err := rbac.GetAllInvitationsOfOrganization()
			require.NoError(t, err)
			assert.NotContains(t, invitations, expired.ID.String())
			assert.Contains(t, invitations, fresh.ID.String())
			projectInvitations, err := rbac.GetInvitationsOfProject(project)
			require.NoError(t, err)
			assert.Equal(t, map[string]shared.Role{fresh.ID.String(): shared.RoleMember}, projectInvitations)
			teamInvitations, err := rbac.GetTeamInvitations(team)
			require.NoError(t, err)
			assert.Equal(t, []string{fresh.ID.String()}, teamInvitations)

			rows, err := f.App.InvitationRepository.FindByOrgID(ctx, nil, org.ID.String())
			require.NoError(t, err)
			assert.True(t, slices.ContainsFunc(rows, func(inv models.Invitation) bool { return inv.ID == expired.ID }))
		})

		t.Run("org still exists after all operations", func(t *testing.T) {
			_, err := f.App.OrgRepository.Read(context.Background(), nil, org.ID)
			assert.NoError(t, err)
		})
	})
}

// TestChangeRoleRejectsNonMember verifies GHSA-m62h-gqp7-9jrw: an admin cannot use ChangeRole to
// grant a role to an arbitrary user who was never invited to, or a member of, the organization.
func TestChangeRoleRejectsNonMember(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		const (
			userAID    = "user-a-id"
			outsiderID = "outsider-id"
		)

		e := echo.New()
		org := f.CreateOrgWithOwner(t, e, userAID, "test-changerole-non-member")

		err := f.ChangeRole(t, e, org, userAID, outsiderID, "admin")
		require.Error(t, err)
		assert.Equal(t, 400, err.(*echo.HTTPError).Code)

		roles := rolesFromMembers(f.GetOrgMembers(t, e, org, []client.Identity{
			{Id: userAID, Traits: map[string]any{"email": "user-a@example.com"}},
			{Id: outsiderID, Traits: map[string]any{"email": "outsider@example.com"}},
		}))

		_, isMember := roles[outsiderID]
		assert.False(t, isMember, "outsider must not have been granted any role in the organization")
	})
}

// TestAdminCannotChangeOwnerRole verifies that an admin cannot change the owner's role.
func TestAdminCannotChangeOwnerRole(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		const (
			userAID    = "user-a-id"
			userBID    = "user-b-id"
			userBEmail = "user-b@example.com"
		)

		e := echo.New()
		org := f.CreateOrgWithOwner(t, e, userAID, "test-role-protection")

		f.AcceptInvitation(t, e, f.InviteMember(t, e, org, userAID, userBEmail).Code, userBID, userBEmail)
		require.NoError(t, f.ChangeRole(t, e, org, userAID, userBID, "admin"))

		// User B (admin) tries to change User A's (owner) role to member
		// TODO: the handler currently allows the call (returns 200) but the owner role
		// is preserved in RBAC because it is never revoked — this should be an explicit 403.
		_ = f.ChangeRole(t, e, org, userBID, userAID, "member")

		roles := rolesFromMembers(f.GetOrgMembers(t, e, org, []client.Identity{
			{Id: userAID, Traits: map[string]any{"email": "user-a@example.com"}},
			{Id: userBID, Traits: map[string]any{"email": userBEmail}},
		}))

		assert.Equal(t, string(shared.RoleOwner), roles[userAID], "owner role must be unchanged")
		assert.Equal(t, string(shared.RoleAdmin), roles[userBID], "admin role must be unchanged")
	})
}

// TestAdminCanDemoteAnotherAdmin verifies that an admin can demote another admin to member.
func TestAdminCanDemoteAnotherAdmin(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		const (
			userAID    = "user-a-id"
			userBID    = "user-b-id"
			userCID    = "user-c-id"
			userBEmail = "user-b@example.com"
			userCEmail = "user-c@example.com"
		)

		e := echo.New()
		org := f.CreateOrgWithOwner(t, e, userAID, "test-admin-demote")

		f.AcceptInvitation(t, e, f.InviteMember(t, e, org, userAID, userBEmail).Code, userBID, userBEmail)
		f.AcceptInvitation(t, e, f.InviteMember(t, e, org, userAID, userCEmail).Code, userCID, userCEmail)
		require.NoError(t, f.ChangeRole(t, e, org, userAID, userBID, "admin"))
		require.NoError(t, f.ChangeRole(t, e, org, userAID, userCID, "admin"))

		// User B (admin) demotes User C (admin) to member
		require.NoError(t, f.ChangeRole(t, e, org, userBID, userCID, "member"))

		roles := rolesFromMembers(f.GetOrgMembers(t, e, org, []client.Identity{
			{Id: userAID, Traits: map[string]any{"email": "user-a@example.com"}},
			{Id: userBID, Traits: map[string]any{"email": userBEmail}},
			{Id: userCID, Traits: map[string]any{"email": userCEmail}},
		}))

		assert.Equal(t, string(shared.RoleOwner), roles[userAID])
		assert.Equal(t, string(shared.RoleAdmin), roles[userBID])
		assert.Equal(t, string(shared.RoleMember), roles[userCID])
	})
}

// TestMemberCannotRemoveAdmin verifies that a member cannot remove an admin from the org.
func TestMemberCannotRemoveAdmin(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		const (
			userAID    = "user-a-id"
			userBID    = "user-b-id"
			userCID    = "user-c-id"
			userBEmail = "user-b@example.com"
			userCEmail = "user-c@example.com"
		)

		e := echo.New()
		org := f.CreateOrgWithOwner(t, e, userAID, "test-member-cannot-remove")

		f.AcceptInvitation(t, e, f.InviteMember(t, e, org, userAID, userBEmail).Code, userBID, userBEmail)
		f.AcceptInvitation(t, e, f.InviteMember(t, e, org, userAID, userCEmail).Code, userCID, userCEmail)
		require.NoError(t, f.ChangeRole(t, e, org, userAID, userBID, "admin"))

		// User C (member) tries to remove User B (admin) — must be rejected
		err := f.RemoveMember(t, e, org, userCID, userBID)
		require.Error(t, err)
		assert.Equal(t, 403, err.(*echo.HTTPError).Code)

		roles := rolesFromMembers(f.GetOrgMembers(t, e, org, []client.Identity{
			{Id: userAID, Traits: map[string]any{"email": "user-a@example.com"}},
			{Id: userBID, Traits: map[string]any{"email": userBEmail}},
			{Id: userCID, Traits: map[string]any{"email": userCEmail}},
		}))

		assert.Equal(t, string(shared.RoleAdmin), roles[userBID], "User B should still be admin")
		assert.Equal(t, string(shared.RoleMember), roles[userCID], "User C should still be member")
	})
}

// TestAdminCanRemoveMember verifies that an admin can remove a member from the org.
func TestAdminCanRemoveMember(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		const (
			userAID    = "user-a-id"
			userBID    = "user-b-id"
			userCID    = "user-c-id"
			userBEmail = "user-b@example.com"
			userCEmail = "user-c@example.com"
		)

		e := echo.New()
		org := f.CreateOrgWithOwner(t, e, userAID, "test-admin-removes-member")

		f.AcceptInvitation(t, e, f.InviteMember(t, e, org, userAID, userBEmail).Code, userBID, userBEmail)
		f.AcceptInvitation(t, e, f.InviteMember(t, e, org, userAID, userCEmail).Code, userCID, userCEmail)
		require.NoError(t, f.ChangeRole(t, e, org, userAID, userBID, "admin"))

		// User B (admin) removes User C (member)
		require.NoError(t, f.RemoveMember(t, e, org, userBID, userCID))

		members := f.GetOrgMembers(t, e, org, []client.Identity{
			{Id: userAID, Traits: map[string]any{"email": "user-a@example.com"}},
			{Id: userBID, Traits: map[string]any{"email": userBEmail}},
		})

		memberIDs := make(map[string]struct{}, len(members))
		for _, m := range members {
			memberIDs[m.ID] = struct{}{}
		}

		assert.NotContains(t, memberIDs, userCID, "User C should have been removed")
		assert.Contains(t, memberIDs, userBID, "User B should still be in the org")
		assert.Contains(t, memberIDs, userAID, "User A should still be in the org")
	})
}
