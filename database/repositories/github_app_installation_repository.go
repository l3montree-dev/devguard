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

package repositories

import (
	"context"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/utils"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type githubAppInstallationRepository struct {
	db *gorm.DB
	utils.Repository[int, models.GithubAppInstallation, *gorm.DB]
}

func NewGithubAppInstallationRepository(db *gorm.DB) *githubAppInstallationRepository {
	return &githubAppInstallationRepository{
		db:         db,
		Repository: newGormRepository[int, models.GithubAppInstallation](db),
	}
}

func (r *githubAppInstallationRepository) FindByOrganizationID(ctx context.Context, tx *gorm.DB, orgID uuid.UUID) ([]models.GithubAppInstallation, error) {
	var installations []models.GithubAppInstallation
	if err := r.GetDB(ctx, tx).Find(&installations, "orgID = ?", orgID).Error; err != nil {
		return nil, err
	}
	return installations, nil
}

// Bind inserts the installation or binds an existing row to installation.OrgID, unless the row
// already belongs to a different org - then it reports false. A single statement, so concurrent
// calls cannot overwrite each other's binding.
func (r *githubAppInstallationRepository) Bind(ctx context.Context, tx *gorm.DB, installation *models.GithubAppInstallation) (bool, error) {
	res := r.GetDB(ctx, tx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "installation_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"org_id"}),
		Where:     clause.Where{Exprs: []clause.Expression{clause.Expr{SQL: "github_app_installations.org_id IS NULL OR github_app_installations.org_id = excluded.org_id"}}},
	}).Create(installation)
	return res.RowsAffected == 1, res.Error
}

// Delete overrides the generic one, which filters on an "id" column this table does not have.
// Deleting an unknown installation is not an error: the uninstall webhook also arrives for
// installations that were never bound to an org.
func (r *githubAppInstallationRepository) Delete(ctx context.Context, tx *gorm.DB, installationID int) error {
	return r.GetDB(ctx, tx).Delete(&models.GithubAppInstallation{}, "installation_id = ?", installationID).Error
}

func (r *githubAppInstallationRepository) Read(ctx context.Context, tx *gorm.DB, id int) (models.GithubAppInstallation, error) {
	var installation models.GithubAppInstallation
	if err := r.GetDB(ctx, tx).First(&installation, "installation_id = ?", id).Error; err != nil {
		return models.GithubAppInstallation{}, err
	}
	return installation, nil
}
