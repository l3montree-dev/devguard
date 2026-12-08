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
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
)

type TeamSyncService struct {
	teamRepository shared.TeamRepository
	adminClient    shared.AdminClient
	rbacProvider   shared.RBACProvider
}

func NewTeamSyncService(teamRepository shared.TeamRepository, adminClient shared.AdminClient, rbacProvider shared.RBACProvider) *TeamSyncService {
	return &TeamSyncService{teamRepository: teamRepository, adminClient: adminClient, rbacProvider: rbacProvider}
}

func (s *TeamSyncService) getIDTokenClaims(ctx context.Context, userID string) (map[string]any, error) {
	identity, err := s.adminClient.GetIdentityWithCredentials(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity: %w", err)
	}

	if identity.Credentials == nil {
		return map[string]any{}, nil
	}

	creds, ok := (*identity.Credentials)["oidc"]
	if !ok {
		return map[string]any{}, nil
	}

	providers, ok := creds.Config["providers"].([]any)
	if !ok {
		return map[string]any{}, nil
	}

	for _, p := range providers {
		provider, ok := p.(map[string]any)
		if !ok {
			continue
		}

		idToken, ok := provider["initial_id_token"].(string)
		if !ok || idToken == "" {
			continue
		}

		parts := strings.Split(idToken, ".")
		if len(parts) != 3 {
			return nil, fmt.Errorf("invalid id token")
		}

		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, fmt.Errorf("failed to decode id token payload: %w", err)
		}

		var claims map[string]any
		if err := json.Unmarshal(payload, &claims); err != nil {
			return nil, fmt.Errorf("failed to parse id token claims: %w", err)
		}
		return claims, nil
	}

	return map[string]any{}, nil
}

func (s *TeamSyncService) syncUserInTeam(ctx context.Context, rbac shared.AccessControl, team models.Team, userID string, claims map[string]any) error {
	compiledRules, err := celrules.ParseTeamRules(team.Rules)
	if err != nil {
		return fmt.Errorf("failed to compile celrule: %w", err)
	}

	matched, _ := celrules.EvaluateTeam(compiledRules, claims)
	if matched {
		if err := rbac.AddUserToTeam(ctx, userID, team.ID.String()); err != nil {
			return fmt.Errorf("failed to add user %s to team: %w", userID, err)
		}
	} else {
		if err := rbac.RemoveUserFromTeam(ctx, userID, team.ID.String()); err != nil {
			return fmt.Errorf("failed to remove user %s from team: %w", userID, err)
		}
	}
	return nil
}

func (s *TeamSyncService) SyncUser(ctx context.Context, orgID uuid.UUID, userID string) error {
	rbac := s.rbacProvider.GetDomainRBAC(orgID.String())
	members, err := rbac.GetAllMembersOfOrganization()
	if err != nil {
		return fmt.Errorf("failed to get org members: %w", err)
	}
	if !utils.Contains(members, userID) {
		return nil
	}

	teams, err := s.teamRepository.GetByOrgID(ctx, nil, orgID)
	if err != nil {
		return fmt.Errorf("failed to get teams: %w", err)
	}

	ruleTeams := utils.Filter(teams, func(t models.Team) bool { return t.ManagedByRules })
	if len(ruleTeams) == 0 {
		return nil
	}

	claims, err := s.getIDTokenClaims(ctx, userID)
	if err != nil {
		return fmt.Errorf("failed to get id token claims: %w", err)
	}

	for _, team := range ruleTeams {
		if err := s.syncUserInTeam(ctx, rbac, team, userID, claims); err != nil {
			return fmt.Errorf("failed to sync user in team: %w", err)
		}
	}
	return nil
}

func (s *TeamSyncService) SyncTeam(ctx context.Context, team models.Team) error {
	if !team.ManagedByRules {
		return nil
	}
	rbac := s.rbacProvider.GetDomainRBAC(team.OrganizationID.String())
	members, err := rbac.GetAllMembersOfOrganization()
	if err != nil {
		return err
	}

	for _, member := range members {
		claims, err := s.getIDTokenClaims(ctx, member)
		if err != nil {
			slog.Warn("failed to get id token claims", "userID", member, "err", err)
			continue
		}

		if err := s.syncUserInTeam(ctx, rbac, team, member, claims); err != nil {
			return err
		}
	}
	return nil
}
