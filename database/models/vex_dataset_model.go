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

package models

import (
	"cmp"
	"slices"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// The level of the dataset: no id for the instance, the organization alone, organization and project, or all three for
// a VEX document of the asset, uploaded or upstream. The name is only unique within its level.
type VEXDataset struct {
	ID             uuid.UUID  `json:"id" gorm:"primaryKey;type:uuid;default:gen_random_uuid()"`
	Name           string     `json:"name" gorm:"type:text;not null"`
	OrganizationID *uuid.UUID `json:"organizationId" gorm:"type:uuid"`
	ProjectID      *uuid.UUID `json:"projectId" gorm:"type:uuid"`
	AssetID        *uuid.UUID `json:"assetId" gorm:"type:uuid"`
	// nil for an external reference which was never fetched
	UpdatedAt *time.Time `json:"updatedAt"`
}

func (VEXDataset) TableName() string {
	return "vex_datasets"
}

// Creating an existing dataset has to return its id, postgres returns nothing if the conflict does nothing.
var UpsertVEXDataset = clause.OnConflict{
	Columns: []clause.Column{{Name: "name"}, {Name: "organization_id"}, {Name: "project_id"}, {Name: "asset_id"}},
	DoUpdates: clause.Assignments(map[string]any{
		"name":       gorm.Expr("excluded.name"),
		"updated_at": gorm.Expr("COALESCE(excluded.updated_at, vex_datasets.updated_at)"),
	}),
}

// ownerIDs are the ones of an asset, see FindDatasetRuleOwners.
func (d VEXDataset) AppliesTo(ownerIDs []uuid.UUID) bool {
	owner := cmp.Or(d.AssetID, d.ProjectID, d.OrganizationID)
	return owner == nil || slices.Contains(ownerIDs, *owner)
}
