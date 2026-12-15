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
	"github.com/lib/pq"
	"gorm.io/gorm"
)

type FrameworkControlRepository struct {
	db *gorm.DB
	utils.Repository[string, models.FrameworkControl, *gorm.DB]
}

func NewFrameworkControlRepository(db *gorm.DB) *FrameworkControlRepository {
	return &FrameworkControlRepository{
		db:         db,
		Repository: newGormRepository[string, models.FrameworkControl](db),
	}
}

func (r *FrameworkControlRepository) SaveFramework(ctx context.Context, tx *gorm.DB, framework *models.Framework) error {
	return r.GetDB(ctx, tx).Transaction(func(tx *gorm.DB) error {
		var existing models.Framework
		result := tx.Where("org_id = ? AND project_id IS NOT DISTINCT FROM ? AND asset_id IS NOT DISTINCT FROM ? AND framework = ?", framework.OrgID, framework.ProjectID, framework.AssetID, framework.Framework).
			Limit(1).Find(&existing)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return tx.Create(framework).Error
		}

		if err := tx.Model(&existing).Update("document_id", framework.DocumentID).Error; err != nil {
			return err
		}

		previousHashes, err := linkedControlHashes(tx, existing.ID)
		if err != nil {
			return err
		}

		if err := tx.Model(&existing).Association("Controls").Replace(framework.Controls); err != nil {
			return err
		}
		return deleteOrphanedControls(tx, framework.OrgID, previousHashes)
	})
}

func (r *FrameworkControlRepository) DeleteFramework(ctx context.Context, tx *gorm.DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, name string) (bool, error) {
	deleted := false
	err := r.GetDB(ctx, tx).Transaction(func(tx *gorm.DB) error {
		var framework models.Framework
		result := tx.Where("org_id = ? AND project_id IS NOT DISTINCT FROM ? AND asset_id IS NOT DISTINCT FROM ? AND framework = ?", orgID, projectID, assetID, name).
			Limit(1).Find(&framework)
		if result.Error != nil || result.RowsAffected == 0 {
			return result.Error
		}

		hashes, err := linkedControlHashes(tx, framework.ID)
		if err != nil {
			return err
		}

		// the links to the controls are removed by the database (cascade)
		if err := tx.Delete(&framework).Error; err != nil {
			return err
		}
		if err := deleteOrphanedControls(tx, orgID, hashes); err != nil {
			return err
		}

		deleted = true
		return nil
	})
	return deleted, err
}

func (r *FrameworkControlRepository) GetOrgFrameworksWithControls(ctx context.Context, tx *gorm.DB, orgID uuid.UUID) ([]models.Framework, error) {
	var frameworks []models.Framework
	err := r.GetDB(ctx, tx).
		Preload("Controls", func(db *gorm.DB) *gorm.DB {
			return db.Select("control_hash", "control_id")
		}).
		Where("org_id = ?", orgID).
		Find(&frameworks).Error
	return frameworks, err
}

func linkedControlHashes(tx *gorm.DB, frameworkID uuid.UUID) ([]string, error) {
	var hashes []string
	err := tx.Raw("SELECT control_hash FROM framework_controls WHERE framework_id = ?", frameworkID).Scan(&hashes).Error
	return hashes, err
}

func deleteOrphanedControls(tx *gorm.DB, orgID uuid.UUID, hashes []string) error {
	if len(hashes) == 0 {
		return nil
	}

	if err := tx.Exec(`
		DELETE FROM compliance_postures cp
		WHERE cp.org_id = ?
			AND cp.control_hash = ANY(?)
			AND NOT EXISTS (
				SELECT 1 FROM framework_controls sfc
				JOIN frameworks sf ON sf.id = sfc.framework_id
				WHERE sfc.control_hash = cp.control_hash AND sf.org_id = cp.org_id
			)`,
		orgID, pq.Array(hashes),
	).Error; err != nil {
		return err
	}

	// the postures of other orgs reference only controls which are still linked, so no posture is left behind
	return tx.Exec(`
		DELETE FROM compliance_controls cc
		WHERE cc.control_hash = ANY(?)
			AND NOT EXISTS (SELECT 1 FROM framework_controls sfc WHERE sfc.control_hash = cc.control_hash)`,
		pq.Array(hashes),
	).Error
}

func (r *FrameworkControlRepository) GetEffectiveFrameworks(ctx context.Context, tx *gorm.DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID) ([]models.Framework, error) {
	var frameworks []models.Framework
	err := r.GetDB(ctx, tx).Raw(`
		WITH RECURSIVE project_chain AS (
			SELECT id, parent_id, 0 AS depth FROM projects WHERE id = @projectID
			UNION ALL
			SELECT p.id, p.parent_id, pc.depth + 1 FROM projects p JOIN project_chain pc ON p.id = pc.parent_id
		)
		SELECT DISTINCT ON (sf.framework) sf.*
		FROM frameworks sf
		LEFT JOIN project_chain pc ON sf.project_id = pc.id
		WHERE sf.org_id = @orgID
			AND (
				(sf.project_id IS NULL AND sf.asset_id IS NULL)
				OR (sf.asset_id IS NULL AND pc.id IS NOT NULL)
				OR sf.asset_id = @assetID
			)
		ORDER BY sf.framework, sf.asset_id IS NULL, pc.depth ASC NULLS LAST`,
		map[string]any{"orgID": orgID, "projectID": projectID, "assetID": assetID},
	).Scan(&frameworks).Error
	return frameworks, err
}
