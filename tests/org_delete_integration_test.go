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
)

func TestDeleteOrganizationRemovesItsData(t *testing.T) {
	db, _, terminate := InitDatabaseContainer("../initdb.sql")
	defer terminate()

	org, project, asset, _ := CreateOrgProjectAndAssetAssetVersion(db)
	ctx := context.Background()

	webhook := models.WebhookIntegration{OrgID: org.ID, URL: "https://example.com/hook"}
	require.NoError(t, db.Create(&webhook).Error)
	invitation := models.Invitation{OrganizationID: org.ID, Email: "someone@example.com", Code: "code"}
	require.NoError(t, db.Omit("Organization").Create(&invitation).Error)

	secrets := []models.DependencyProxySecret{{OrgID: &org.ID}, {ProjectID: &project.ID}, {AssetID: &asset.ID}}
	require.NoError(t, db.Create(&secrets).Error)
	logs := []models.Log{
		{OrgID: &org.ID, Message: "org"},
		{OrgID: &org.ID, ProjectID: &project.ID, Message: "project"},
		{OrgID: &org.ID, ProjectID: &project.ID, AssetID: &asset.ID, Message: "asset"},
	}
	require.NoError(t, db.Create(&logs).Error)

	// an affected package which belongs to no advisory anymore, e.g. because the advisory was
	// removed together with the organization
	orphan := models.AffectedPackage{Ecosystem: "cargo", PackageName: "pkg:orphan"}
	require.NoError(t, db.Create(&orphan).Error)

	require.NoError(t, repositories.NewOrgRepository(db).Delete(ctx, nil, org.ID), "an organization with webhooks and invitations has to be deletable")

	var count int64
	require.NoError(t, db.Model(&models.Org{}).Where("id = ?", org.ID).Count(&count).Error)
	assert.Zero(t, count, "organization")
	require.NoError(t, db.Model(&models.WebhookIntegration{}).Where("id = ?", webhook.ID).Count(&count).Error)
	assert.Zero(t, count, "webhook")
	require.NoError(t, db.Model(&models.Invitation{}).Where("id = ?", invitation.ID).Count(&count).Error)
	assert.Zero(t, count, "invitation")

	for _, table := range []string{"dependency_proxy_secrets", "logs"} {
		require.NoError(t, db.Table(table).Count(&count).Error)
		assert.Zero(t, count, table)
	}

	require.NoError(t, db.Exec(repositories.CleanupOrphanedRecordsSQL).Error)
	require.NoError(t, db.Model(&models.AffectedPackage{}).Where("id = ?", orphan.ID).Count(&count).Error)
	assert.Zero(t, count, "orphaned affected package")
}
