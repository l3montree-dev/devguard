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

package services

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/mocks"
	client "github.com/ory/client-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func fakeIDToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	return "x." + base64.RawURLEncoding.EncodeToString(payload) + ".x"
}

func identityWithIDToken(idToken string) client.Identity {
	return client.Identity{
		Credentials: &map[string]client.IdentityCredentials{
			"oidc": {
				Config: map[string]any{
					"providers": []any{
						map[string]any{"initial_id_token": idToken},
					},
				},
			},
		},
	}
}

const developerRules = `rules:
  - name: developers
    expr: '"developer" in idtoken.groups'
`

func TestGetIDTokenClaims(t *testing.T) {
	tests := []struct {
		name     string
		identity client.Identity
		want     map[string]any
		wantErr  bool
	}{
		{
			name:     "returns the claims of the id token",
			identity: identityWithIDToken(fakeIDToken(t, map[string]any{"groups": []any{"developer"}})),
			want:     map[string]any{"groups": []any{"developer"}},
		},
		{
			name:     "no credentials",
			identity: client.Identity{},
			want:     map[string]any{},
		},
		{
			name: "no oidc credentials",
			identity: client.Identity{
				Credentials: &map[string]client.IdentityCredentials{"password": {}},
			},
			want: map[string]any{},
		},
		{
			name:     "provider without id token",
			identity: identityWithIDToken(""),
			want:     map[string]any{},
		},
		{
			name:     "malformed id token",
			identity: identityWithIDToken("only.two"),
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			adminClient := mocks.NewAdminClient(t)
			adminClient.EXPECT().GetIdentityWithCredentials(mock.Anything, "user-1").Return(tt.identity, nil)

			s := NewTeamSyncService(nil, adminClient, nil)
			claims, err := s.getIDTokenClaims(t.Context(), "user-1")

			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, claims)
		})
	}
}

func TestSyncUser(t *testing.T) {
	orgID := uuid.New()
	team := models.Team{Model: models.Model{ID: uuid.New()}, OrganizationID: orgID, ManagedByRules: true, Rules: developerRules}

	t.Run("adds the user when a rule matches", func(t *testing.T) {
		teamRepository := mocks.NewTeamRepository(t)
		teamRepository.EXPECT().GetByOrgID(mock.Anything, mock.Anything, orgID).Return([]models.Team{team}, nil)
		adminClient := mocks.NewAdminClient(t)
		adminClient.EXPECT().GetIdentityWithCredentials(mock.Anything, "user-1").
			Return(identityWithIDToken(fakeIDToken(t, map[string]any{"groups": []any{"developer"}})), nil)
		rbac := mocks.NewAccessControl(t)
		rbac.EXPECT().GetAllMembersOfOrganization().Return([]string{"user-1"}, nil)
		rbac.EXPECT().AddUserToTeam(mock.Anything, "user-1", team.ID.String()).Return(nil)
		rbacProvider := mocks.NewRBACProvider(t)
		rbacProvider.EXPECT().GetDomainRBAC(orgID.String()).Return(rbac)

		require.NoError(t, NewTeamSyncService(teamRepository, adminClient, rbacProvider).SyncUser(t.Context(), orgID, "user-1"))
	})

	t.Run("removes the user when no rule matches", func(t *testing.T) {
		teamRepository := mocks.NewTeamRepository(t)
		teamRepository.EXPECT().GetByOrgID(mock.Anything, mock.Anything, orgID).Return([]models.Team{team}, nil)
		adminClient := mocks.NewAdminClient(t)
		adminClient.EXPECT().GetIdentityWithCredentials(mock.Anything, "user-1").
			Return(identityWithIDToken(fakeIDToken(t, map[string]any{"groups": []any{"admin"}})), nil)
		rbac := mocks.NewAccessControl(t)
		rbac.EXPECT().GetAllMembersOfOrganization().Return([]string{"user-1"}, nil)
		rbac.EXPECT().RemoveUserFromTeam(mock.Anything, "user-1", team.ID.String()).Return(nil)
		rbacProvider := mocks.NewRBACProvider(t)
		rbacProvider.EXPECT().GetDomainRBAC(orgID.String()).Return(rbac)

		require.NoError(t, NewTeamSyncService(teamRepository, adminClient, rbacProvider).SyncUser(t.Context(), orgID, "user-1"))
	})

	t.Run("skips kratos when no team is managed by rules", func(t *testing.T) {
		teamRepository := mocks.NewTeamRepository(t)
		teamRepository.EXPECT().GetByOrgID(mock.Anything, mock.Anything, orgID).
			Return([]models.Team{{Model: models.Model{ID: uuid.New()}, OrganizationID: orgID}}, nil)
		rbac := mocks.NewAccessControl(t)
		rbac.EXPECT().GetAllMembersOfOrganization().Return([]string{"user-1"}, nil)
		rbacProvider := mocks.NewRBACProvider(t)
		rbacProvider.EXPECT().GetDomainRBAC(orgID.String()).Return(rbac)

		require.NoError(t, NewTeamSyncService(teamRepository, mocks.NewAdminClient(t), rbacProvider).SyncUser(t.Context(), orgID, "user-1"))
	})

	t.Run("does nothing when the user is not a member of the organization", func(t *testing.T) {
		rbac := mocks.NewAccessControl(t)
		rbac.EXPECT().GetAllMembersOfOrganization().Return([]string{"user-2"}, nil)
		rbacProvider := mocks.NewRBACProvider(t)
		rbacProvider.EXPECT().GetDomainRBAC(orgID.String()).Return(rbac)

		require.NoError(t, NewTeamSyncService(mocks.NewTeamRepository(t), mocks.NewAdminClient(t), rbacProvider).SyncUser(t.Context(), orgID, "user-1"))
	})
}

func TestSyncTeam(t *testing.T) {
	orgID := uuid.New()
	team := models.Team{Model: models.Model{ID: uuid.New()}, OrganizationID: orgID, ManagedByRules: true, Rules: developerRules}

	t.Run("adds matching and removes non matching members", func(t *testing.T) {
		adminClient := mocks.NewAdminClient(t)
		adminClient.EXPECT().GetIdentityWithCredentials(mock.Anything, "dev").
			Return(identityWithIDToken(fakeIDToken(t, map[string]any{"groups": []any{"developer"}})), nil)
		adminClient.EXPECT().GetIdentityWithCredentials(mock.Anything, "other").
			Return(client.Identity{}, nil)
		rbac := mocks.NewAccessControl(t)
		rbac.EXPECT().GetAllMembersOfOrganization().Return([]string{"dev", "other"}, nil)
		rbac.EXPECT().AddUserToTeam(mock.Anything, "dev", team.ID.String()).Return(nil)
		rbac.EXPECT().RemoveUserFromTeam(mock.Anything, "other", team.ID.String()).Return(nil)
		rbacProvider := mocks.NewRBACProvider(t)
		rbacProvider.EXPECT().GetDomainRBAC(orgID.String()).Return(rbac)

		require.NoError(t, NewTeamSyncService(nil, adminClient, rbacProvider).SyncTeam(t.Context(), team))
	})

	t.Run("does nothing for teams not managed by rules", func(t *testing.T) {
		require.NoError(t, NewTeamSyncService(nil, mocks.NewAdminClient(t), mocks.NewRBACProvider(t)).SyncTeam(t.Context(), models.Team{}))
	})
}
