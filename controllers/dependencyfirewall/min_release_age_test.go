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

package dependencyfirewall

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/l3montree-dev/devguard/database/models"
	databasetypes "github.com/l3montree-dev/devguard/database/types"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/mock"
	"golang.org/x/sync/singleflight"
)

// newMinReleaseAgeController builds a proxy controller whose configs resolve to
// the given MinReleaseAge (in hours) for any request carrying the proxy secret.
func newMinReleaseAgeController(t *testing.T, minReleaseAge int) (*DependencyProxyController, uuid.UUID) {
	t.Helper()

	secret := uuid.New()
	assetID := uuid.New()
	projectID := uuid.New()
	orgID := uuid.New()

	secretService := mocks.NewDependencyProxySecretService(t)
	secretService.EXPECT().GetModelBySecret(mock.Anything, secret).Return("asset", assetID, nil).Maybe()

	assetRepository := mocks.NewAssetRepository(t)
	assetRepository.EXPECT().Read(mock.Anything, mock.Anything, assetID).Return(models.Asset{
		ProjectID: projectID,
		ConfigFiles: databasetypes.JSONB{
			"dependency-proxy-configs": fmt.Sprintf("rules:\n  - name: min-release-age\n    action: deny\n    expr: now() - timestamp(pkg.releasedAt) < duration(\"%dh\")\n", minReleaseAge),
		},
	}, nil).Maybe()

	projectRepository := mocks.NewProjectRepository(t)
	projectRepository.EXPECT().Read(mock.Anything, mock.Anything, projectID).Return(models.Project{
		OrganizationID: orgID,
	}, nil).Maybe()
	projectRepository.EXPECT().GetAncestors(mock.Anything, mock.Anything, mock.Anything).Return(nil, nil).Maybe()

	orgRepository := mocks.NewOrganizationRepository(t)
	orgRepository.EXPECT().Read(mock.Anything, mock.Anything, orgID).Return(models.Org{}, nil).Maybe()

	maliciousChecker := mocks.NewMaliciousPackageChecker(t)
	maliciousChecker.EXPECT().GetMaliciousComponents(mock.Anything, mock.Anything, mock.Anything).
		Return([]models.MaliciousAffectedComponent{}, nil).Maybe()

	return &DependencyProxyController{
		dependencyProxyService: secretService,
		assetRepository:        assetRepository,
		projectRepository:      projectRepository,
		orgRepository:          orgRepository,
		secretService:          newPassthroughSecretService(t),
		maliciousChecker:       maliciousChecker,
		caches:                 newSecretCaches(t.TempDir(), 10),
		client:                 http.DefaultClient,
		configInFlight:         &singleflight.Group{},
		configCache:            expirable.NewLRU[string, DependencyProxyConfigs](0, nil, 5*time.Minute),
	}, secret
}

// newPassthroughSecretService returns the config string unchanged, as if it contained no secret placeholders.
func newPassthroughSecretService(t *testing.T) *mocks.SecretService {
	secretService := mocks.NewSecretService(t)
	secretService.EXPECT().ReplaceSecretsInString(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, _ uuid.UUID, _, _ *uuid.UUID, _ string, _ *string, payload string) (string, error) {
			return payload, nil
		}).Maybe()
	return secretService
}

// newProxyRequest builds an echo context for a proxy request that carries the secret.
func newProxyRequest(secret uuid.UUID, path string) (echo.Context, *httptest.ResponseRecorder) {
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("secret")
	c.SetParamValues(secret.String())
	return c, rec
}

func TestNPMMinReleaseAgeOnCacheHit(t *testing.T) {
	cases := []struct {
		name           string
		releaseAge     time.Duration
		expectedStatus int
		expectBlocked  bool
	}{
		{
			name:           "blocks package younger than the minimum release age",
			releaseAge:     1 * time.Hour,
			expectedStatus: http.StatusForbidden,
			expectBlocked:  true,
		},
		{
			name:           "serves package older than the minimum release age",
			releaseAge:     48 * time.Hour,
			expectedStatus: http.StatusOK,
			expectBlocked:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, secret := newMinReleaseAgeController(t, 24)
			controller := NewNPMDependencyProxyController(d)

			secretCache, err := d.caches.forSecret(secret)
			if err != nil {
				t.Fatalf("failed to get secret cache: %v", err)
			}

			npmMetadata.Set("npm/metadata/"+npmRegistry+"/lodash", npmMetadataCacheEntry{
				data:        []byte(fmt.Sprintf(`{"name":"lodash","time":{"4.17.21":%q}}`, time.Now().Add(-tc.releaseAge).UTC().Format(time.RFC3339))),
				contentType: "application/json",
			})
			t.Cleanup(func() { npmMetadata.Delete("npm/metadata/" + npmRegistry + "/lodash") })

			requestPath := "/lodash/-/lodash-4.17.21.tgz"
			if err := secretCache.Set("npm/tarball"+requestPath, cacheValue{
				data:        []byte("tarball"),
				releaseTime: time.Now().Add(-tc.releaseAge),
			}); err != nil {
				t.Fatalf("failed to seed cache: %v", err)
			}

			c, rec := newProxyRequest(secret, "/api/v1/dependency-proxy/"+secret.String()+"/npm"+requestPath)

			if err := controller.ProxyNPMTarball(c); err != nil {
				t.Fatalf("expected no error, got %v", err)
			}

			assertTooNewBlocked(t, rec, tc.expectedStatus, tc.expectBlocked)
		})
	}
}

func TestGoMinReleaseAgeOnCacheHit(t *testing.T) {
	cases := []struct {
		name           string
		releaseAge     time.Duration
		expectedStatus int
		expectBlocked  bool
	}{
		{
			name:           "blocks module younger than the minimum release age",
			releaseAge:     30 * time.Minute,
			expectedStatus: http.StatusForbidden,
			expectBlocked:  true,
		},
		{
			name:           "serves module older than the minimum release age",
			releaseAge:     72 * time.Hour,
			expectedStatus: http.StatusOK,
			expectBlocked:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, secret := newMinReleaseAgeController(t, 24)
			controller := NewGoDependencyProxyController(d)

			secretCache, err := d.caches.forSecret(secret)
			if err != nil {
				t.Fatalf("failed to get secret cache: %v", err)
			}

			requestPath := "github.com/foo/bar/@v/v1.2.3.info"
			if err := secretCache.Set("go/"+requestPath, cacheValue{
				data:        []byte(`{"Version":"v1.2.3"}`),
				releaseTime: time.Now().Add(-tc.releaseAge),
			}); err != nil {
				t.Fatalf("failed to seed cache: %v", err)
			}

			c, rec := newProxyRequest(secret, "/api/v1/dependency-proxy/"+secret.String()+"/go/"+requestPath)

			if err := controller.ProxyGo(c); err != nil {
				t.Fatalf("expected no error, got %v", err)
			}

			assertTooNewBlocked(t, rec, tc.expectedStatus, tc.expectBlocked)
		})
	}
}

func assertTooNewBlocked(t *testing.T, rec *httptest.ResponseRecorder, expectedStatus int, expectBlocked bool) {
	t.Helper()

	if rec.Code != expectedStatus {
		t.Fatalf("expected status %d, got %d (body: %s)", expectedStatus, rec.Code, rec.Body.String())
	}

	blocked := rec.Header().Get("X-Not-Allowed-Package") == "blocked"
	if blocked != expectBlocked {
		t.Fatalf("expected blocked=%v, got blocked=%v (body: %s)", expectBlocked, blocked, rec.Body.String())
	}
}
