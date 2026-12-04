package repositories

import (
	"context"
	"strings"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/lib/pq"
	"gorm.io/gorm"
)

type LabelRepository struct {
	db *gorm.DB
	utils.Repository[uuid.UUID, models.Label, *gorm.DB]
}

func NewLabelRepository(db *gorm.DB) *LabelRepository {
	return &LabelRepository{
		db:         db,
		Repository: newGormRepository[uuid.UUID, models.Label](db),
	}
}

const ancestorProjectIDsSQL = `WITH RECURSIVE ancestors AS (
		SELECT id, parent_id FROM projects WHERE id = ?
		UNION ALL
		SELECT p.id, p.parent_id FROM projects p JOIN ancestors a ON p.id = a.parent_id
	) SELECT id FROM ancestors`

const descendantProjectIDsSQL = `WITH RECURSIVE descendants AS (
		SELECT id FROM projects WHERE id = ?
		UNION ALL
		SELECT p.id FROM projects p JOIN descendants d ON p.parent_id = d.id
	) SELECT id FROM descendants`

func (l *LabelRepository) FindLabelByIDThroughHierarchy(ctx context.Context, tx *gorm.DB, labelID, orgID, projectID, assetID *uuid.UUID) (models.Label, error) {
	var label models.Label
	err := l.GetDB(ctx, tx).Where(`id = ? AND organization_id = ? AND ( 
	(project_id IS NULL AND asset_id IS NULL) OR
	(asset_id IS NULL AND project_id IN (`+ancestorProjectIDsSQL+`)) OR
	(project_id = ? AND asset_id = ?)
	)`, labelID, orgID, projectID, projectID, assetID).First(&label).Error
	if err != nil {
		return models.Label{}, err
	}
	return label, nil
}

func (l *LabelRepository) FindLabelsByIDsThroughHierarchy(ctx context.Context, tx *gorm.DB, labelIDs []uuid.UUID, orgID, projectID, assetID *uuid.UUID) ([]models.Label, error) {
	var labels []models.Label
	err := l.GetDB(ctx, tx).Where(`id = ANY(?) AND organization_id = ? AND (
	(project_id IS NULL AND asset_id IS NULL) OR
	(asset_id IS NULL AND project_id IN (`+ancestorProjectIDsSQL+`)) OR
	(project_id = ? AND asset_id = ?)
	)`, pq.Array(labelIDs), orgID, projectID, projectID, assetID).Find(&labels).Error
	if err != nil {
		return []models.Label{}, err
	}
	return labels, nil
}

func (l *LabelRepository) ListThroughHierarchy(ctx context.Context, tx *gorm.DB, orgID, projectID, assetID *uuid.UUID) ([]models.Label, error) {
	var labels []models.Label
	err := l.GetDB(ctx, tx).Where(`organization_id = ? AND(
	(project_id IS NULL AND asset_id IS NULL) OR
	(asset_id IS NULL AND project_id IN (`+ancestorProjectIDsSQL+`)) OR
	(project_id = ? AND asset_id = ?)
	)`,
		orgID, projectID, projectID, assetID).Find(&labels).Error
	if err != nil {
		return []models.Label{}, err
	}
	return labels, nil
}

func (l *LabelRepository) CreateLabelAttachmentBatch(ctx context.Context, tx *gorm.DB, labelIDs []uuid.UUID, artifactID uuid.UUID) error {
	if len(labelIDs) == 0 {
		return nil
	}

	placeholders := make([]string, 0, len(labelIDs))
	args := make([]any, 0, len(labelIDs)*2)
	for _, labelID := range labelIDs {
		placeholders = append(placeholders, "(?, ?)")
		args = append(args, artifactID, labelID)
	}

	return l.GetDB(ctx, tx).Exec(
		"INSERT INTO projects_assets_artifacts_labels (artifact_id, label_id) VALUES "+
			strings.Join(placeholders, ", ")+" ON CONFLICT DO NOTHING",
		args...).Error
}

func (l *LabelRepository) DeleteLabelAttachmentBatch(ctx context.Context, tx *gorm.DB, labelIDs []uuid.UUID, artifactID uuid.UUID) error {
	if len(labelIDs) == 0 {
		return nil
	}

	return l.GetDB(ctx, tx).Exec(
		"DELETE FROM projects_assets_artifacts_labels WHERE artifact_id = ? AND label_id = ANY(?)",
		artifactID, pq.Array(labelIDs)).Error
}

func (l *LabelRepository) ListUniqueLabels(ctx context.Context, tx *gorm.DB, orgID uuid.UUID, projectID *uuid.UUID) ([]models.Label, error) {
	labels := []models.Label{}
	query := l.GetDB(ctx, tx).Model(&models.Label{}).
		Select("DISTINCT ON (label) *").
		Where("organization_id = ?", orgID)

	if projectID != nil {
		query = query.Where(`(project_id IS NULL AND asset_id IS NULL) OR
			(asset_id IS NULL AND project_id IN (`+ancestorProjectIDsSQL+`)) OR
			project_id IN (`+descendantProjectIDsSQL+`)`, *projectID, *projectID)
	}

	err := query.Order("label, project_id IS NOT NULL, asset_id IS NOT NULL, created_at").Find(&labels).Error
	if err != nil {
		return []models.Label{}, err
	}
	return labels, nil
}
