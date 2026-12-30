// Copyright (C) 2025 l3montree UG (haftungsbeschraenkt)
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
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/ory/client-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestAssetControllerGetConfigFile(t *testing.T) {
	e := echo.New()

	t.Run("returns 200 with asset config file", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)
		ctx.SetParamNames("config-file")
		ctx.SetParamValues("config1")

		shared.SetOrg(ctx, models.Org{
			ConfigFiles: map[string]any{
				"config1": "organization-config-content",
			},
		})
		shared.SetProject(ctx, models.Project{
			ConfigFiles: map[string]any{
				"config1": "project-config-content",
			},
		})
		shared.SetAsset(ctx, models.Asset{
			ConfigFiles: map[string]any{
				"config1": "asset-config-content",
			},
		})

		controller := &AssetController{}

		err := controller.GetConfigFile(ctx)

		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "asset-config-content", rec.Body.String())
	})

	t.Run("should return project config file if asset config file is not found", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)
		ctx.SetParamNames("config-file")
		ctx.SetParamValues("config1")

		shared.SetOrg(ctx, models.Org{
			ConfigFiles: map[string]any{
				"config1": "organization-config-content",
			},
		})
		shared.SetProject(ctx, models.Project{
			ConfigFiles: map[string]any{
				"config1": "project-config-content",
			},
		})
		shared.SetAsset(ctx, models.Asset{
			ConfigFiles: map[string]any{},
		})

		controller := &AssetController{}

		err := controller.GetConfigFile(ctx)

		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "project-config-content", rec.Body.String())
	})

	t.Run("should return organization config file if asset and project config files are not found", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)
		ctx.SetParamNames("config-file")
		ctx.SetParamValues("config1")

		shared.SetOrg(ctx, models.Org{
			ConfigFiles: map[string]any{
				"config1": "organization-config-content",
			},
		})
		shared.SetProject(ctx, models.Project{
			ConfigFiles: map[string]any{},
		})
		shared.SetAsset(ctx, models.Asset{
			ConfigFiles: map[string]any{},
		})

		controller := &AssetController{}

		err := controller.GetConfigFile(ctx)

		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "organization-config-content", rec.Body.String())
	})
}

func TestHTTPControllerMembers(t *testing.T) {
	e := echo.New()

	t.Run("returns members successfully", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)

		assetID := uuid.New()
		asset := models.Asset{
			Model: models.Model{ID: assetID},
		}

		mockRBAC := mocks.NewAccessControl(t)
		mockAdminClient := mocks.NewAdminClient(t)

		userID := "user-123"
		mockRBAC.On("GetAllMembersOfAsset", assetID.String()).Return([]string{userID}, nil)
		mockRBAC.On("IsManagedViaTeamInAsset", mock.Anything, assetID.String()).Return(false, nil)
		mockRBAC.On("GetInvitationsOfAsset", assetID.String()).Return(map[string]shared.Role{}, nil)

		identities := []client.Identity{
			{
				Id: userID,
				Traits: map[string]any{
					"name": map[string]any{
						"first": "Test",
						"last":  "User",
					},
				},
			},
		}

		mockAdminClient.On("ListUsers", mock.Anything).Return(identities, nil)
		mockRBAC.On("GetAssetRole", userID, assetID.String()).Return(shared.RoleMember, nil)
		mockRBAC.On("GetInheritedAssetRole", userID, assetID.String()).Return(shared.Role(""), nil)

		shared.SetAsset(ctx, asset)
		shared.SetRBAC(ctx, mockRBAC)
		shared.SetAuthAdminClient(ctx, mockAdminClient)

		controller := &AssetController{}
		err := controller.Members(ctx)

		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)

		var users []dtos.User
		json.Unmarshal(rec.Body.Bytes(), &users) // nolint:errcheck
		assert.Len(t, users, 1)
		assert.Equal(t, "Test User", users[0].Name)
	})
}

func TestHTTPControllerInviteMembers(t *testing.T) {
	e := echo.New()

	t.Run("successfully invites members", func(t *testing.T) {
		reqBody := dtos.AssetInviteToAssetRequest{
			Members: []dtos.MemberRef{{ID: "user-123", Type: dtos.MemberTypeUser}, {ID: "user-456", Type: dtos.MemberTypeUser}},
		}
		body, _ := json.Marshal(reqBody)
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)

		projectID := uuid.New()
		assetID := uuid.New()
		asset := models.Asset{
			Model:     models.Model{ID: assetID},
			ProjectID: projectID,
		}

		mockRBAC := mocks.NewAccessControl(t)

		// Mock getting project members
		mockRBAC.On("GetAllMembersOfProject", projectID.String()).Return([]string{"user-123", "user-456", "user-789"}, nil)
		mockRBAC.On("GetInvitationsOfProject", projectID.String()).Return(map[string]shared.Role{}, nil)

		// Mock granting roles
		mockRBAC.On("GrantRoleInAsset", mock.Anything, shared.NewSession("user-123", shared.SessionActorUser, nil, false), shared.RoleMember, assetID.String()).Return(nil)
		mockRBAC.On("GrantRoleInAsset", mock.Anything, shared.NewSession("user-456", shared.SessionActorUser, nil, false), shared.RoleMember, assetID.String()).Return(nil)

		shared.SetAsset(ctx, asset)
		shared.SetRBAC(ctx, mockRBAC)
		session := mocks.NewAuthSession(t)
		session.On("GetActorID").Return("user-123")
		session.On("GetSessionActorType").Return(shared.SessionActorUser)
		shared.SetSession(ctx, session)
		controller := &AssetController{}
		err := controller.InviteMembers(ctx)

		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("returns error when user is not project member", func(t *testing.T) {
		reqBody := dtos.AssetInviteToAssetRequest{
			Members: []dtos.MemberRef{{ID: "user-123", Type: dtos.MemberTypeUser}},
		}
		body, _ := json.Marshal(reqBody)
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)

		projectID := uuid.New()
		assetID := uuid.New()
		asset := models.Asset{
			Model:     models.Model{ID: assetID},
			ProjectID: projectID,
		}

		mockRBAC := mocks.NewAccessControl(t)
		mockRBAC.On("GetAllMembersOfProject", projectID.String()).Return([]string{"user-789"}, nil)
		mockRBAC.On("GetInvitationsOfProject", projectID.String()).Return(map[string]shared.Role{}, nil)

		session := mocks.NewAuthSession(t)
		// 	session.On("GetUserID").Return("user-000")

		shared.SetAsset(ctx, asset)
		shared.SetRBAC(ctx, mockRBAC)
		shared.SetSession(ctx, session)

		controller := &AssetController{}
		err := controller.InviteMembers(ctx)

		assert.Error(t, err)
		httpErr, ok := err.(*echo.HTTPError)
		assert.True(t, ok)
		assert.Equal(t, http.StatusBadRequest, httpErr.Code)
		assert.Contains(t, httpErr.Message, "not a member of the project")
	})

	t.Run("returns error when RBAC fails", func(t *testing.T) {
		reqBody := dtos.AssetInviteToAssetRequest{
			Members: []dtos.MemberRef{{ID: "user-123", Type: dtos.MemberTypeUser}},
		}
		body, _ := json.Marshal(reqBody)
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)

		projectID := uuid.New()
		assetID := uuid.New()
		asset := models.Asset{
			Model:     models.Model{ID: assetID},
			ProjectID: projectID,
		}

		mockRBAC := mocks.NewAccessControl(t)
		mockRBAC.On("GetAllMembersOfProject", projectID.String()).Return([]string{}, errors.New("rbac error"))

		shared.SetAsset(ctx, asset)
		shared.SetRBAC(ctx, mockRBAC)

		controller := &AssetController{}
		err := controller.InviteMembers(ctx)

		assert.Error(t, err)
	})
}

func TestHTTPControllerRemoveMember(t *testing.T) {
	e := echo.New()

	t.Run("successfully removes member", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/", nil)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)
		ctx.SetParamNames("userID")
		ctx.SetParamValues("user-123")

		assetID := uuid.New()
		asset := models.Asset{
			Model: models.Model{ID: assetID},
		}

		mockRBAC := mocks.NewAccessControl(t)
		mockRBAC.On("IsManagedViaTeamInAsset", "user-123", assetID.String()).Return(false, nil)
		mockRBAC.On("GetInheritedAssetRole", "user-123", assetID.String()).Return(shared.Role(""), nil)
		mockRBAC.On("RevokeRoleInAsset", mock.Anything, shared.NewSession("user-123", shared.SessionActorUser, nil, false), shared.RoleAdmin, assetID.String()).Return(nil)
		mockRBAC.On("RevokeRoleInAsset", mock.Anything, shared.NewSession("user-123", shared.SessionActorUser, nil, false), shared.RoleMember, assetID.String()).Return(nil)

		session := mocks.NewAuthSession(t)
		session.On("GetActorID").Return("user-123")
		session.On("GetSessionActorType").Return(shared.SessionActorUser)
		shared.SetSession(ctx, session)
		shared.SetAsset(ctx, asset)
		shared.SetRBAC(ctx, mockRBAC)

		controller := &AssetController{}
		err := controller.RemoveMember(ctx)

		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("returns error when userID is missing", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/", nil)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)

		assetID := uuid.New()
		asset := models.Asset{
			Model: models.Model{ID: assetID},
		}

		mockRBAC := mocks.NewAccessControl(t)
		shared.SetAsset(ctx, asset)
		shared.SetRBAC(ctx, mockRBAC)

		controller := &AssetController{}
		err := controller.RemoveMember(ctx)

		assert.Error(t, err)
		httpErr, ok := err.(*echo.HTTPError)
		assert.True(t, ok)
		assert.Equal(t, http.StatusBadRequest, httpErr.Code)
	})

	t.Run("removes member even when revoke fails (nolint)", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/", nil)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)
		ctx.SetParamNames("userID")
		ctx.SetParamValues("user-123")

		assetID := uuid.New()
		asset := models.Asset{
			Model: models.Model{ID: assetID},
		}

		mockRBAC := mocks.NewAccessControl(t)
		mockRBAC.On("IsManagedViaTeamInAsset", "user-123", assetID.String()).Return(false, nil)
		mockRBAC.On("GetInheritedAssetRole", "user-123", assetID.String()).Return(shared.Role(""), nil)
		// Even if revoke fails, the function should succeed (as per nolint comment)
		mockRBAC.On("RevokeRoleInAsset", mock.Anything, shared.NewSession("user-123", shared.SessionActorUser, nil, false), shared.RoleAdmin, assetID.String()).Return(errors.New("not an admin"))
		mockRBAC.On("RevokeRoleInAsset", mock.Anything, shared.NewSession("user-123", shared.SessionActorUser, nil, false), shared.RoleMember, assetID.String()).Return(errors.New("not a member"))

		session := mocks.NewAuthSession(t)
		session.On("GetActorID").Return("user-123")
		session.On("GetSessionActorType").Return(shared.SessionActorUser)
		shared.SetSession(ctx, session)
		shared.SetAsset(ctx, asset)
		shared.SetRBAC(ctx, mockRBAC)

		controller := &AssetController{}
		err := controller.RemoveMember(ctx)

		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
	})
}

func TestAssetControllerGetBadges(t *testing.T) {
	e := echo.New()

	t.Run("uses latest snapshot for whole asset version when no artifact is in scope", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)
		ctx.SetParamNames("badge")
		ctx.SetParamValues("cvss")

		assetID := uuid.New()
		shared.SetAsset(ctx, models.Asset{Model: models.Model{ID: assetID}})

		defaultVersion := models.AssetVersion{ID: uuid.New(), Name: "main"}
		latestRow := &models.ArtifactRiskHistory{ArtifactName: "artifact-a", AssetVersionName: "main", AssetID: assetID}

		mockAssetVersionRepository := mocks.NewAssetVersionRepository(t)
		mockArtifactRiskHistoryRepository := mocks.NewArtifactRiskHistoryRepository(t)
		mockAssetService := mocks.NewAssetService(t)

		mockAssetVersionRepository.On("GetDefaultAssetVersion", mock.Anything, mock.Anything, assetID).Return(defaultVersion, nil).Once()
		mockArtifactRiskHistoryRepository.On("GetLatestRiskHistory", mock.Anything, mock.Anything, (*uuid.UUID)(nil), defaultVersion.ID).Return(latestRow, nil).Once()
		mockAssetService.On("GetCVSSBadgeSVG", mock.Anything, latestRow).Return("<svg>ok</svg>").Once()

		controller := &AssetController{
			assetVersionRepository:        mockAssetVersionRepository,
			artifactRiskHistoryRepository: mockArtifactRiskHistoryRepository,
			assetService:                  mockAssetService,
		}

		err := controller.GetBadges(ctx)

		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "<svg>ok</svg>", rec.Body.String())
		assert.Equal(t, "image/svg+xml", rec.Header().Get(echo.HeaderContentType))
		assert.Equal(t, "no-cache, no-store", rec.Header().Get(echo.HeaderCacheControl))
	})

	t.Run("uses artifact-scoped latest snapshot when artifact is in context", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		ctx := e.NewContext(req, rec)
		ctx.SetParamNames("badge")
		ctx.SetParamValues("cvss")

		assetID := uuid.New()
		assetVersionID := uuid.New()
		assetVersionName := "release-2026-04"
		artifactID := uuid.New()
		artifactName := "pkg:npm/lodash@4.17.21"

		shared.SetAsset(ctx, models.Asset{Model: models.Model{ID: assetID}})
		shared.SetAssetVersion(ctx, models.AssetVersion{ID: assetVersionID, Name: assetVersionName})
		shared.SetArtifact(ctx, models.Artifact{ID: artifactID, ArtifactName: artifactName})

		latestRow := &models.ArtifactRiskHistory{ArtifactName: artifactName, AssetVersionName: assetVersionName, AssetID: assetID}

		mockAssetVersionRepository := mocks.NewAssetVersionRepository(t)
		mockArtifactRiskHistoryRepository := mocks.NewArtifactRiskHistoryRepository(t)
		mockAssetService := mocks.NewAssetService(t)

		mockArtifactRiskHistoryRepository.On(
			"GetLatestRiskHistory",
			mock.Anything,
			mock.Anything,
			mock.MatchedBy(func(v *uuid.UUID) bool { return v != nil && *v == artifactID }),
			assetVersionID,
		).Return(latestRow, nil).Once()
		mockAssetService.On("GetCVSSBadgeSVG", mock.Anything, latestRow).Return("<svg>artifact</svg>").Once()

		controller := &AssetController{
			assetVersionRepository:        mockAssetVersionRepository,
			artifactRiskHistoryRepository: mockArtifactRiskHistoryRepository,
			assetService:                  mockAssetService,
		}

		err := controller.GetBadges(ctx)

		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "<svg>artifact</svg>", rec.Body.String())
	})
}

func TestAssetControllerUpdateRepositoryIDInstallationOwnership(t *testing.T) {
	e := echo.New()
	orgID := uuid.New()
	foreignOrgID := uuid.New()

	cases := map[string]struct {
		installation models.GithubAppInstallation
		readErr      error
	}{
		"rejects installation bound to another organization": {installation: models.GithubAppInstallation{InstallationID: 222, OrgID: &foreignOrgID}},
		"rejects installation not bound to any organization": {installation: models.GithubAppInstallation{InstallationID: 222}},
		"rejects unknown installation":                       {readErr: errors.New("record not found")},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPatch, "/", bytes.NewBufferString(`{"repositoryId":"github:222:victim/repo"}`))
			rec := httptest.NewRecorder()
			ctx := e.NewContext(req, rec)

			shared.SetOrg(ctx, models.Org{Model: models.Model{ID: orgID}})
			shared.SetAsset(ctx, models.Asset{Model: models.Model{ID: uuid.New()}, Name: "asset", Slug: "asset"})

			installationRepository := mocks.NewGithubAppInstallationRepository(t)
			installationRepository.On("Read", mock.Anything, mock.Anything, 222).Return(tc.installation, tc.readErr).Once()

			controller := &AssetController{githubAppInstallationRepository: installationRepository}
			err := controller.Update(ctx)

			httpErr, ok := err.(*echo.HTTPError)
			assert.True(t, ok)
			assert.Equal(t, http.StatusForbidden, httpErr.Code)
		})
	}
}
