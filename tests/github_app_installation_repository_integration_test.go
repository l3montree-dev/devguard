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

package tests

import (
	"context"
	"testing"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestGithubAppInstallationRepository(t *testing.T) {
	db, _, terminate := InitDatabaseContainer("../initdb.sql")
	defer terminate()

	org, _, _, _ := CreateOrgProjectAndAssetAssetVersion(db)
	otherOrg := models.Org{Name: "Other Org", Slug: "other-org"}
	require.NoError(t, db.Create(&otherOrg).Error)

	repo := repositories.NewGithubAppInstallationRepository(db)
	ctx := context.Background()
	bind := func(installationID int, org models.Org) bool {
		bound, err := repo.Bind(ctx, nil, &models.GithubAppInstallation{InstallationID: installationID, OrgID: &org.ID})
		require.NoError(t, err)
		return bound
	}
	read := func(installationID int) models.GithubAppInstallation {
		installation, err := repo.Read(ctx, nil, installationID)
		require.NoError(t, err)
		return installation
	}

	t.Run("creates a new installation bound to the org", func(t *testing.T) {
		assert.True(t, bind(1, org))
		assert.Equal(t, org.ID, *read(1).OrgID)
	})

	t.Run("binding again to the same org succeeds", func(t *testing.T) {
		assert.True(t, bind(1, org))
	})

	t.Run("refuses to rebind an installation of another org", func(t *testing.T) {
		assert.False(t, bind(1, otherOrg))
		assert.Equal(t, org.ID, *read(1).OrgID)
	})

	t.Run("binds a legacy unbound installation", func(t *testing.T) {
		require.NoError(t, db.Create(&models.GithubAppInstallation{InstallationID: 2}).Error)
		assert.True(t, bind(2, otherOrg))
		assert.Equal(t, otherOrg.ID, *read(2).OrgID)
	})

	t.Run("deletes an installation and tolerates unknown ones", func(t *testing.T) {
		require.NoError(t, repo.Delete(ctx, nil, 1))
		_, err := repo.Read(ctx, nil, 1)
		assert.ErrorIs(t, err, gorm.ErrRecordNotFound)
		assert.Equal(t, otherOrg.ID, *read(2).OrgID)

		assert.NoError(t, repo.Delete(ctx, nil, 999))
	})
}
