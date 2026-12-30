// Copyright 2026 l3montree GmbH.
// SPDX-License-Identifier: 	AGPL-3.0-or-later

package repositories

import (
	"context"

	"fmt"

	"github.com/google/uuid"

	"github.com/l3montree-dev/devguard/database"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type externalReferenceRepository struct {
	db              *gorm.DB
	createBatchSize int
}

var _ shared.ExternalReferenceRepository = (*externalReferenceRepository)(nil)

func NewExternalReferenceRepository(db *gorm.DB) shared.ExternalReferenceRepository {
	batchSize, err := database.CalcBatchSize(db, &models.ExternalReference{})
	if err != nil {
		panic(fmt.Errorf("error calculating batch size: %w", err))
	}
	return &externalReferenceRepository{
		db:              db,
		createBatchSize: batchSize,
	}
}

func (r *externalReferenceRepository) GetDB(ctx context.Context, tx *gorm.DB) *gorm.DB {
	if tx != nil {
		return tx.Session(&gorm.Session{CreateBatchSize: r.createBatchSize})
	}
	return r.db.Session(&gorm.Session{Context: ctx, CreateBatchSize: r.createBatchSize})
}

func (r *externalReferenceRepository) Create(ctx context.Context, tx *gorm.DB, t *models.ExternalReference) error {
	return r.GetDB(ctx, tx).Create(t).Error
}

func (r *externalReferenceRepository) SaveFetched(ctx context.Context, tx *gorm.DB, fetched, failed []models.ExternalReference) error {
	db := r.GetDB(ctx, tx)
	if len(fetched) > 0 {
		if err := db.Save(fetched).Error; err != nil {
			return err
		}
	}
	if len(failed) == 0 {
		return nil
	}
	return db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "asset_id"}, {Name: "url"}},
		DoUpdates: clause.AssignmentColumns([]string{"error"}),
	}).Create(failed).Error
}

func (r *externalReferenceRepository) FindByAssetID(ctx context.Context, tx *gorm.DB, assetID uuid.UUID) ([]models.ExternalReference, error) {
	var refs []models.ExternalReference
	err := r.GetDB(ctx, tx).Where("asset_id = ?", assetID).Find(&refs).Error
	return refs, err
}

func (r *externalReferenceRepository) FindByAssetIDWithVexRuleCountPaged(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, pageInfo shared.PageInfo, search string, filterQuery []shared.FilterQuery, sortQuery []shared.SortQuery) (shared.Paged[dtos.ExternalReference], error) {
	var refs []dtos.ExternalReference
	var total int64

	query := r.GetDB(ctx, tx).Table("external_references").
		Joins("LEFT JOIN vex_datasets ON vex_datasets.name = external_references.url AND vex_datasets.asset_id = external_references.asset_id").
		Joins("LEFT JOIN dataset_vex_rules ON dataset_vex_rules.dataset_id = vex_datasets.id").
		Where("external_references.asset_id = ?", assetID).
		Where("external_references.type != ?", dtos.ExternalReferenceTypeUnknown)

	// Apply search filter
	if search != "" {
		searchPattern := "%" + search + "%"
		query = query.Where("external_references.url ILIKE ?", searchPattern)
	}

	// Apply filter queries
	for _, filter := range filterQuery {
		query = filter.Where(query)
	}

	query = query.Group("external_references.asset_id, external_references.url")

	// Count total before pagination
	if err := query.Session(&gorm.Session{}).Distinct("external_references.url").Count(&total).Error; err != nil {
		return shared.Paged[dtos.ExternalReference]{}, err
	}

	query = query.Select("external_references.*, COUNT(dataset_vex_rules.id) AS vex_rule_count")

	// Apply sorting
	if len(sortQuery) > 0 {
		for _, sort := range sortQuery {
			query = sort.Order(query)
		}
	} else {
		query = query.Order("external_references.url ASC")
	}

	// Apply pagination
	query = pageInfo.ApplyOnDB(query)

	if err := query.Find(&refs).Error; err != nil {
		return shared.Paged[dtos.ExternalReference]{}, err
	}

	return shared.NewPaged(pageInfo, total, refs), nil
}

func (r *externalReferenceRepository) DeleteByURL(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, url string) error {
	return r.GetDB(ctx, tx).Where("asset_id = ? AND url = ?", assetID, url).Delete(&models.ExternalReference{}).Error
}
