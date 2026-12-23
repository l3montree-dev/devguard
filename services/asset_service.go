// Copyright (C) 2024 Tim Bastin, l3montree GmbH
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
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/gosimple/slug"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
	"github.com/ory/client-go"
	"gorm.io/gorm"
)

type assetService struct {
	assetRepository          shared.AssetRepository
	dependencyVulnRepository shared.DependencyVulnRepository
	dependencyVulnService    shared.DependencyVulnService
}

var _ shared.AssetService = (*assetService)(nil) // Ensure assetService implements shared.AssetService interface

func NewAssetService(assetRepository shared.AssetRepository, dependencyVulnRepository shared.DependencyVulnRepository, dependencyVulnService shared.DependencyVulnService) *assetService {
	return &assetService{
		assetRepository:          assetRepository,
		dependencyVulnRepository: dependencyVulnRepository,
		dependencyVulnService:    dependencyVulnService,
	}
}

func (s *assetService) FindOrCreateAsset(ctx context.Context, rbac shared.AccessControl, providerID string, orgID uuid.UUID, projectID uuid.UUID, name string, externalEntityID string, currentUser string, description string) (*models.Asset, error) {

	asset := &models.Asset{
		Name:                     name,
		Slug:                     slug.Make(name),
		ProjectID:                projectID,
		ExternalEntityID:         &externalEntityID,
		ExternalEntityProviderID: &providerID,
		Description:              description,
	}

	newAssets, _, err := s.assetRepository.UpsertSplit(ctx, nil, providerID, []*models.Asset{asset})
	if err != nil {
		return nil, err
	}

	if len(newAssets) > 0 {
		if err := s.BootstrapAsset(ctx, rbac, asset); err != nil {
			return nil, err
		}
	}

	return asset, nil
}

func (s *assetService) CreateAsset(ctx context.Context, rbac shared.AccessControl, session shared.AuthSession, asset models.Asset) (*models.Asset, error) {
	newAsset := asset
	if newAsset.Name == "" || newAsset.Slug == "" {
		return nil, echo.NewHTTPError(409, "assets with an empty name or an empty slug are not allowed").WithInternal(fmt.Errorf("assets with an empty name or an empty slug are not allowed"))
	}

	tx := s.assetRepository.GetDB(ctx, nil).Begin()
	defer tx.Rollback()

	err := s.assetRepository.Create(ctx, tx, &newAsset)

	if err != nil {
		return nil, echo.NewHTTPError(500, "could not create asset").WithInternal(err)
	}

	// bootstrap the asset in the rbac system
	if err := s.BootstrapAsset(ctx, rbac, &newAsset); err != nil {
		slog.Error("error bootstrapping asset in rbac", "err", err)
		return nil, err
	}

	if session.GetSessionActorType() == shared.SessionActorUser {
		// make the current user the admin of the asset
		if err := rbac.GrantRoleInAsset(ctx, session, shared.RoleAdmin, newAsset.GetID().String()); err != nil {
			slog.Error("error assigning current user as asset admin", "err", err)
			return nil, err
		}
	}

	if err := tx.Commit().Error; err != nil {
		return nil, err
	}

	return &newAsset, nil
}

func (s *assetService) BootstrapAsset(ctx context.Context, rbac shared.AccessControl, asset *models.Asset) error {
	// make sure and project admin is an asset admin - Always
	if err := rbac.LinkProjectAndAssetRole(ctx, shared.RoleAdmin, shared.RoleAdmin, asset.ProjectID.String(), asset.GetID().String()); err != nil {
		return err
	}

	// give the admin of an asset all the permissions of a member
	if err := rbac.InheritAssetRole(ctx, shared.RoleAdmin, shared.RoleMember, asset.GetID().String()); err != nil {
		return err
	}

	if err := rbac.AllowRoleInAsset(ctx, asset.GetID().String(), shared.RoleMember, shared.ObjectAsset, []shared.Action{shared.ActionRead, shared.ActionWrite}); err != nil {
		return err
	}
	if err := rbac.AllowRoleInAsset(ctx, asset.GetID().String(), shared.RoleAdmin, shared.ObjectAsset, []shared.Action{shared.ActionRead, shared.ActionUpdate, shared.ActionDelete}); err != nil {
		return err
	}

	return nil
}

func (s *assetService) GetByAssetID(ctx context.Context, tx *gorm.DB, assetID uuid.UUID) (models.Asset, error) {
	return s.assetRepository.Read(ctx, tx, assetID)
}

func (s *assetService) UpdateAssetRequirements(ctx context.Context, asset models.Asset, responsible string, justification string) error {
	err := s.dependencyVulnRepository.Transaction(ctx, func(tx shared.DB) error {

		err := s.assetRepository.Save(ctx, tx, &asset)
		if err != nil {
			slog.Info("error saving asset", "err", err)
			return fmt.Errorf("could not save asset: %v", err)
		}
		// get the dependencyVulns
		dependencyVulns, err := s.dependencyVulnRepository.GetAllVulnsByAssetID(ctx, tx, asset.GetID())
		if err != nil {
			slog.Info("error getting dependencyVulns", "err", err)
			return fmt.Errorf("could not get dependencyVulns: %v", err)
		}

		_, err = s.dependencyVulnService.RecalculateRawRiskAssessment(ctx, tx, responsible, dependencyVulns, justification, asset)
		if err != nil {
			slog.Info("error updating raw risk assessment", "err", err)
			return fmt.Errorf("could not update raw risk assessment: %v", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("could not update asset: %v", err)
	}

	return nil
}

func (s *assetService) GetCVSSBadgeSVG(ctx context.Context, latest *models.ArtifactRiskHistory) string {

	if latest == nil {
		return shared.GetBadgeSVG("CVSS", []shared.BadgeValues{
			{Key: "unknown", Value: 0, Color: "#808080"},
		})
	}
	CVSS := models.Distribution{
		Critical: latest.CVEPurlCriticalCVSS,
		High:     latest.CVEPurlHighCVSS,
		Medium:   latest.CVEPurlMediumCVSS,
		Low:      latest.CVEPurlLowCVSS,
	}

	if CVSS.Critical == 0 && CVSS.High == 0 && CVSS.Medium == 0 && CVSS.Low == 0 {
		return shared.GetBadgeSVG("CVSS", []shared.BadgeValues{
			{Key: "all clear", Value: 0, Color: "#008000"},
		})
	}

	values := []shared.BadgeValues{
		{Key: "C", Value: CVSS.Critical, Color: "#8B0000"},
		{Key: "H", Value: CVSS.High, Color: "#B22222"},
		{Key: "M", Value: CVSS.Medium, Color: "#CD5C5C"},
		{Key: "L", Value: CVSS.Low, Color: "#F08080"},
	}
	return shared.GetBadgeSVG("CVSS", values)

}

func FetchMembersOfAsset(ctx shared.Context) ([]dtos.User, error) {
	asset := shared.GetAsset(ctx)
	// get rbac
	rbac := shared.GetRBAC(ctx)

	members, err := rbac.GetAllMembersOfAsset(asset.ID.String())
	if err != nil {
		return nil, echo.NewHTTPError(500, "could not get members of project").WithInternal(err)
	}
	members = utils.Filter(members, func(user string) bool {
		if shared.IsSessionActor(ctx, user) {
			return true
		}
		managed, err := rbac.IsManagedViaTeamInAsset(user, asset.ID.String())
		return err != nil || !managed
	})
	invitations, err := rbac.GetInvitationsOfAsset(asset.ID.String())
	if err != nil {
		return nil, echo.NewHTTPError(500, "could not get invitations of asset").WithInternal(err)
	}
	if len(members) == 0 {
		return shared.PendingInvitationUsers(invitations), nil
	}

	// get the auth admin client from the context
	authAdminClient := shared.GetAuthAdminClient(ctx)
	// fetch the users from the auth service
	m, err := authAdminClient.ListUser(client.IdentityAPIListIdentitiesRequest{}.Ids(members))

	if err != nil {
		return nil, echo.NewHTTPError(500, "could not get members").WithInternal(err)
	}

	users := utils.Map(m, func(i client.Identity) dtos.User {
		name := shared.IdentityName(i.Traits)
		role, err := rbac.GetAssetRole(i.Id, asset.ID.String())
		if err != nil {
			return dtos.User{
				ID:   i.Id,
				Name: name,
			}
		}
		inherited, _ := rbac.GetInheritedAssetRole(i.Id, asset.ID.String())
		return dtos.User{
			ID:            i.Id,
			Name:          name,
			Role:          string(role),
			InheritedRole: string(inherited),
		}
	})

	return append(users, shared.PendingInvitationUsers(invitations)...), nil
}

func (s *assetService) UpdateAssetSlug(ctx context.Context, assetID uuid.UUID, newSlug string) error {
	asset, err := s.assetRepository.Read(ctx, nil, assetID)
	if err != nil {
		return err
	}

	asset.Slug = newSlug

	return s.assetRepository.Save(ctx, nil, &asset)
}
