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

const contactPrefix = "contact="

func ancestorProjectsSQL(projectID string) string {
	return `WITH RECURSIVE ancestors AS (
		SELECT id, parent_id, 0 AS depth FROM projects WHERE id = ` + projectID + `
		UNION ALL
		SELECT parent.id, parent.parent_id, child.depth + 1 FROM projects parent JOIN ancestors child ON parent.id = child.parent_id
	) SELECT id, depth FROM ancestors`
}

var ancestorProjectIDsSQL = `SELECT id FROM (` + ancestorProjectsSQL("?") + `) ancestor_projects`

const descendantProjectIDsSQL = `WITH RECURSIVE descendants AS (
		SELECT id FROM projects WHERE id = ?
		UNION ALL
		SELECT p.id FROM projects p JOIN descendants d ON p.parent_id = d.id
	) SELECT id FROM descendants`

// Selects the contact label which applies to the asset "a" of the project "p", both have
// to be aliases of the surrounding query. The label of the asset wins over the one of the
// closest group, which wins over the one of the organization.
const assetContactSQL = `
	WITH RECURSIVE groups_of_asset AS (
		SELECT id, parent_id, 0 AS distance FROM projects WHERE id = a.project_id
		UNION ALL
		SELECT parent.id, parent.parent_id, child.distance + 1
		FROM groups_of_asset child
		JOIN projects parent ON parent.id = child.parent_id
	)
	SELECT l.label, l.description
	FROM labels l
	LEFT JOIN groups_of_asset g ON g.id = l.project_id AND l.asset_id IS NULL
	WHERE l.organization_id = p.organization_id
	AND l.label LIKE 'contact=%'
	AND (
		l.asset_id = a.id
		OR g.id IS NOT NULL
		OR (l.asset_id IS NULL AND l.project_id IS NULL)
	)
	ORDER BY (l.asset_id IS NOT NULL) DESC, g.distance ASC NULLS LAST, l.created_at DESC
	LIMIT 1`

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
	err := l.GetDB(ctx, tx).
		Joins("LEFT JOIN ("+ancestorProjectsSQL("?")+") ancestors ON ancestors.id = labels.project_id AND labels.asset_id IS NULL", projectID).
		Where(`labels.organization_id = ? AND (
	(labels.project_id IS NULL AND labels.asset_id IS NULL) OR
	ancestors.id IS NOT NULL OR
	(labels.project_id = ? AND labels.asset_id = ?)
	)`, orgID, projectID, assetID).
		Order("labels.asset_id IS NOT NULL DESC, ancestors.depth ASC NULLS LAST, labels.created_at DESC").
		Find(&labels).Error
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

func (l *LabelRepository) DeleteAllLabelAttachments(ctx context.Context, tx *gorm.DB, labelID uuid.UUID) error {
	return l.GetDB(ctx, tx).Exec("DELETE FROM projects_assets_artifacts_labels WHERE label_id = ?", labelID).Error
}

func (l *LabelRepository) ListUniqueLabels(ctx context.Context, tx *gorm.DB, orgID uuid.UUID, projectID, assetID *uuid.UUID) ([]models.Label, error) {
	labels := []models.Label{}
	query := l.GetDB(ctx, tx).Model(&models.Label{}).
		Select("DISTINCT ON (label) *").
		Where("organization_id = ?", orgID)

	if assetID != nil {
		query = query.Where(`(project_id IS NULL AND asset_id IS NULL) OR
			(asset_id IS NULL AND project_id IN (SELECT id FROM (`+ancestorProjectsSQL("(SELECT project_id FROM assets WHERE id = ?)")+`) ancestor_projects)) OR
			asset_id = ?`, *assetID, *assetID)
	} else if projectID != nil {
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

func (l *LabelRepository) SyncRuleLabels(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, labelIDs map[uuid.UUID][]uuid.UUID) error {
	artifactIDs := make([]uuid.UUID, 0, len(labelIDs))
	flatLabelIDs := make([]uuid.UUID, 0, len(labelIDs))
	for artifactID, ids := range labelIDs {
		for _, labelID := range ids {
			artifactIDs = append(artifactIDs, artifactID)
			flatLabelIDs = append(flatLabelIDs, labelID)
		}
	}

	// labels with a cel rule can not be attached manually, so every attachment of them comes from the rule
	db := l.GetDB(ctx, tx)
	err := db.Exec(`DELETE FROM public.projects_assets_artifacts_labels
	WHERE label_id IN (SELECT id FROM public.labels WHERE cel_expression IS NOT NULL)
	AND artifact_id IN (SELECT id FROM public.artifacts WHERE asset_id = ?)
	AND (artifact_id, label_id) NOT IN (SELECT a, l FROM unnest(CAST(? AS uuid[]), CAST(? AS uuid[])) AS t(a, l))`,
		assetID, pq.Array(artifactIDs), pq.Array(flatLabelIDs)).Error
	if err != nil {
		return err
	}
	if len(artifactIDs) == 0 {
		return nil
	}

	return db.Exec(`INSERT INTO public.projects_assets_artifacts_labels (artifact_id, label_id)
	SELECT a, l FROM unnest(CAST(? AS uuid[]), CAST(? AS uuid[])) AS t(a, l) ON CONFLICT DO NOTHING`,
		pq.Array(artifactIDs), pq.Array(flatLabelIDs)).Error
}
