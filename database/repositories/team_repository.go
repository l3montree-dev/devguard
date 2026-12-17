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

package repositories

import (
	"context"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/utils"
	"gorm.io/gorm"
)

type teamRepository struct {
	db *gorm.DB
	utils.Repository[uuid.UUID, models.Team, *gorm.DB]
}

func NewTeamRepository(db *gorm.DB) *teamRepository {
	return &teamRepository{
		db:         db,
		Repository: newGormRepository[uuid.UUID, models.Team](db),
	}
}

func (g *teamRepository) GetByOrgID(ctx context.Context, tx *gorm.DB, orgID uuid.UUID) ([]models.Team, error) {
	teams := []models.Team{}
	err := g.GetDB(ctx, tx).Where("organization_id = ?", orgID).Find(&teams).Error
	return teams, err
}
