package shared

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

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/monitoring"

	"github.com/google/uuid"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/ory/client-go"
	"golang.org/x/sync/singleflight"
)

const (
	membersFreshFor = 5 * time.Minute
	membersStaleFor = 30 * time.Minute
)

type membersCacheEntry struct {
	users     []dtos.User
	fetchedAt time.Time
}

var membersCache = expirable.NewLRU[uuid.UUID, membersCacheEntry](256, nil, membersStaleFor)
var membersFetchGroup singleflight.Group

// IdentityName safely extracts a display name from Kratos identity traits.
// The "name" field may be a plain string (v1 schema) or a map with "first"
// and "last" entries (pre-v1 schema). Any unexpected layout returns "".
func IdentityName(traits any) string {
	traitsMap, ok := traits.(map[string]any)
	if !ok {
		return ""
	}
	nameVal, exists := traitsMap["name"]
	if !exists || nameVal == nil {
		return ""
	}
	switch name := nameVal.(type) {
	case string:
		return name
	case map[string]any:
		var result string
		if first, ok := name["first"].(string); ok {
			result = first
		}
		if last, ok := name["last"].(string); ok && last != "" {
			if result != "" {
				result += " "
			}
			result += last
		}
		return result
	}
	return ""
}

// IdentityEmail safely extracts the email address from Kratos identity traits.
// Returns "" if the traits do not contain a valid string "email" entry.
func IdentityEmail(traits any) string {
	traitsMap, ok := traits.(map[string]any)
	if !ok {
		return ""
	}
	email, _ := traitsMap["email"].(string)
	return email
}

func InvalidateMembersCache(orgID uuid.UUID) {
	membersCache.Remove(orgID)
}

// FetchMembersOfOrganization retrieves all members of an organization including their roles
// from both the RBAC system and third-party integrations.
func FetchMembersOfOrganization(ctx Context) ([]dtos.User, error) {
	organization := GetOrg(ctx)
	accessControl := GetRBAC(ctx)
	authAdminClient := GetAuthAdminClient(ctx)
	thirdPartyIntegrations := GetThirdPartyIntegration(ctx)
	orgID := organization.ID
	reqCtx := ctx.Request().Context()

	if entry, ok := membersCache.Get(orgID); ok {
		age := time.Since(entry.fetchedAt)
		if age < membersFreshFor {
			return entry.users, nil
		}
		if age < membersStaleFor {
			// serve stale, refresh in the background - callers never wait on this.
			go func() {
				if _, err, _ := membersFetchGroup.Do(orgID.String(), func() (any, error) {
					users, err := fetchMembersOfOrganization(reqCtx, organization, accessControl, authAdminClient, thirdPartyIntegrations)
					if err != nil {
						return nil, err
					}
					membersCache.Add(orgID, membersCacheEntry{users: users, fetchedAt: time.Now()})
					return users, nil
				}); err != nil {
					monitoring.AlertAndSaveInErrorLog(reqCtx, nil, monitoring.AlertContext{}, "could not revalidate organization members in background", err)
				}
			}()
			return entry.users, nil
		}
	}

	// cache miss or fully expired - fetch synchronously, deduping concurrent callers.
	v, err, _ := membersFetchGroup.Do(orgID.String(), func() (any, error) {
		users, err := fetchMembersOfOrganization(reqCtx, organization, accessControl, authAdminClient, thirdPartyIntegrations)
		if err != nil {
			monitoring.AlertAndSaveInErrorLog(reqCtx, nil, monitoring.AlertContext{}, "could not fetch organization members", err)
			return nil, err
		}
		membersCache.Add(orgID, membersCacheEntry{users: users, fetchedAt: time.Now()})
		return users, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]dtos.User), nil
}

func fetchMembersOfOrganization(ctx context.Context, organization models.Org, accessControl AccessControl, authAdminClient AdminClient, thirdPartyIntegrations IntegrationAggregate) ([]dtos.User, error) {
	members, err := accessControl.GetAllMembersOfOrganization()

	if err != nil {
		return nil, err
	}

	users := make([]dtos.User, 0, len(members))
	if len(members) > 0 {
		// fetch the users from the auth service
		m, err := authAdminClient.ListUser(client.IdentityAPIListIdentitiesRequest{}.Ids(members))
		if err != nil {
			return nil, err
		}

		// get the roles for the members
		errGroup := utils.ErrGroup[map[string]Role](10)
		for _, member := range m {
			errGroup.Go(func() (map[string]Role, error) {
				role, err := accessControl.GetDomainRole(member.Id)
				if err != nil {
					return map[string]Role{member.Id: RoleUnknown}, nil
				}
				return map[string]Role{member.Id: role}, nil
			})
		}

		roles, err := errGroup.WaitAndCollect()
		if err != nil {
			return nil, err
		}

		roleMap := utils.Reduce(roles, func(acc map[string]Role, r map[string]Role) map[string]Role {
			maps.Copy(acc, r)
			return acc
		}, make(map[string]Role))

		for _, member := range m {
			users = append(users, dtos.User{
				ID:    member.Id,
				Name:  IdentityName(member.Traits),
				Role:  string(roleMap[member.Id]),
				Email: IdentityEmail(member.Traits),
			})
		}
	}

	// fetch all members from third party integrations
	users = append(users, thirdPartyIntegrations.GetUsers(organization)...)
	return users, nil
}

func PendingInvitationUsers(invitations map[string]Role) []dtos.User {
	users := make([]dtos.User, 0, len(invitations))
	for _, id := range slices.Sorted(maps.Keys(invitations)) {
		users = append(users, dtos.User{ID: id, Role: string(invitations[id]), Pending: true})
	}
	return users
}
