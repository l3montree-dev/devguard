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
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/l3montree-dev/devguard/database"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/events/listeners"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// NewUserSession returns a fully-stubbed user-owned shared.AuthSession mock.
// Every AuthSession method is stubbed with .Maybe() so callers don't need to
// know in advance which subset the code path under test will invoke — this
// is the single place to update when the AuthSession interface changes,
// instead of every test hand-rolling its own mocks.NewAuthSession(t) + .On(...)
// chain. Call .On(...) on the returned mock afterwards to override a default.
func NewUserSession(t testing.TB, userID string) *mocks.AuthSession {
	t.Helper()
	session := mocks.NewAuthSession(t)
	session.On("GetActorID").Maybe().Return(userID)
	session.On("GetActorName").Maybe().Return(userID)
	session.On("GetSessionActorType").Maybe().Return(shared.SessionActorUser)
	session.On("GetScopes").Maybe().Return([]string{"manage", "scan"})
	session.On("IsInstanceAdmin").Maybe().Return(false)
	return session
}

// TestFixture provides a complete test environment with database and FX app
type TestFixture struct {
	T   testing.TB
	App *TestApp
	DB  shared.DB
	// pool is the underlying pgx connection pool
	// its used by the database broker and other components
	Pool *pgxpool.Pool
}

// NewTestFixture creates a complete test environment with database container and FX app
func NewTestFixture(t testing.TB, sqlInitFile string, options *TestAppOptions) *TestFixture {
	t.Helper()

	// Initialize database container
	db, pool, terminate := InitDatabaseContainer(sqlInitFile)

	if options == nil {
		options = &TestAppOptions{
			SuppressLogs: true,
		}
	}
	// Create FX test app without automatic cleanup
	app, fxApp := NewTestAppWithT(t, db, pool, options)

	fixture := &TestFixture{
		T:    t,
		App:  app,
		DB:   db,
		Pool: pool,
	}

	// Register cleanup - this will be called in LIFO order
	t.Cleanup(func() {
		// Stop FX app first (with timeout)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = fxApp.Stop(ctx)

		// Then terminate database
		terminate()
	})

	return fixture
}

// CreateOrgProjectAssetAndVersion creates a full test hierarchy using FX services
func (f *TestFixture) CreateOrgProjectAssetAndVersion() (models.Org, models.Project, models.Asset, models.AssetVersion) {
	f.T.Helper()

	org, project, asset, assetVersion := CreateOrgProjectAndAssetAssetVersion(f.DB)
	return org, project, asset, assetVersion
}

// CreateOrg creates a test organization
func (f *TestFixture) CreateOrg(name string) models.Org {
	f.T.Helper()

	org := models.Org{
		Name:        name,
		Description: "Test Organization",
		Slug:        name,
	}
	err := f.DB.Create(&org).Error
	require.NoError(f.T, err)
	return org
}

// CreateProject creates a test project
func (f *TestFixture) CreateProject(orgID uuid.UUID, name string) models.Project {
	f.T.Helper()

	project := models.Project{
		Name:           name,
		Slug:           name,
		OrganizationID: orgID,
	}
	err := f.DB.Create(&project).Error
	require.NoError(f.T, err)
	return project
}

// CreateAsset creates a test asset
func (f *TestFixture) CreateAsset(projectID uuid.UUID, name string) models.Asset {
	f.T.Helper()

	asset := models.Asset{
		Name:      name,
		Slug:      name,
		ProjectID: projectID,
	}
	err := f.DB.Create(&asset).Error
	require.NoError(f.T, err)
	return asset
}

// CreateAssetVersion creates a test asset version
func (f *TestFixture) CreateAssetVersion(assetID uuid.UUID, name string, isDefault bool) models.AssetVersion {
	f.T.Helper()

	assetVersion := models.AssetVersion{
		Name:          name,
		AssetID:       assetID,
		DefaultBranch: isDefault,
		Slug:          name,
		Type:          "branch",
	}
	err := f.DB.Create(&assetVersion).Error
	require.NoError(f.T, err)
	return assetVersion
}

// truncates all tables effectively clearing all data from the database except metadata tables like schema migrations
func (f *TestFixture) ClearUserData() {
	_, err := f.Pool.Exec(context.Background(), `
	DO $$
		DECLARE
			tableNames text;
		BEGIN
			SELECT string_agg(format('%I.%I', schemaname, tablename), ', ')
			INTO tableNames
			FROM pg_tables
			WHERE schemaname = 'public'
			AND tablename NOT IN (
				'schema_migrations',
				'river_migration'
			);

			EXECUTE 'TRUNCATE TABLE ' || tableNames || ' RESTART IDENTITY CASCADE';
	END $$;`)
	assert.NoError(f.T, err)
}

// drops the public schema, recreates it and runs the database migrations for a clean database state
func (f *TestFixture) ResetDatabase() {
	_, err := f.Pool.Exec(context.Background(), `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	assert.NoError(f.T, err)
	f.Pool.Reset() // reset pgx pool cache
	assert.NoError(f.T, database.RunMigrations(f.DB))
	splitMerkleEdges(f.DB) // same post migration step as InitDatabaseContainer
}

// CreateDaemonRunner creates a DaemonRunner instance with all dependencies from the test app
func (f *TestFixture) CreateDaemonRunner() *listeners.DaemonRunner {
	f.T.Helper()

	// Create a daemon runner using the NewDaemonRunner constructor with all dependencies from TestApp
	return listeners.NewDaemonRunner(
		f.DB,
		f.App.Broker,
		f.App.ConfigService,
		f.App.RBACProvider,
		f.App.IntegrationAggregate,
		f.App.AssetVersionService,
		f.App.AssetVersionRepository,
		f.App.AssetRepository,
		f.App.ProjectRepository,
		f.App.OrgRepository,
		f.App.ComponentRepository,
		f.App.ComponentService,
		f.App.LicenseRiskService,
		f.App.DependencyVulnService,
		f.App.DependencyVulnRepository,
		f.App.ComponentProjectRepository,
		f.App.StatisticsService,
		f.App.ArtifactRepository,
		f.App.CveRepository,
		f.App.ScanService,
		f.App.VulnDBService,
		f.App.VexRuleRepository,
		f.App.VexRuleRecommendationRepository,
		f.App.TrustedEntityRepository,
		f.App.ExternalReferenceRepository,
		f.App.SBOMRepository,
		f.App.FixedVersionResolver,
		f.App.DebReleaseTimeService,
		f.App.ExternalEntityProviderService,
		f.App.FirstPartyVulnService,
		f.App.ExploitabilityExchangeClient,
		f.App.LabelRepository,
		f.App.InvitationRepository,
		f.Pool,
	)
}

// WithTestApp provides a callback-based pattern for tests
func WithTestApp(t *testing.T, sqlInitFile string, testFn func(*TestFixture)) {
	t.Helper()
	fixture := NewTestFixture(t, sqlInitFile, nil)
	testFn(fixture)
}

func WithTestAppOptions(t *testing.T, sqlInitFile string, options TestAppOptions, testFn func(*TestFixture)) {
	t.Helper()
	fixture := NewTestFixture(t, sqlInitFile, &options)
	testFn(fixture)
}
