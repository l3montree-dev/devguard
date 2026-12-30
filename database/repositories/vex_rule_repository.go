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
	"database/sql"

	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/l3montree-dev/devguard/database"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type vexRuleRecommendationRepository struct {
	utils.Repository[string, models.VEXRuleRecommendation, shared.DB]
}

var _ shared.VEXRuleRecommendationRepository = (*vexRuleRecommendationRepository)(nil)

func NewVEXRuleRecommendationRepository(db *gorm.DB) *vexRuleRecommendationRepository {
	return &vexRuleRecommendationRepository{
		Repository: newGormRepository[string, models.VEXRuleRecommendation](db),
	}
}

func (r *vexRuleRecommendationRepository) FindByDependencyVulnID(ctx context.Context, tx *gorm.DB, dependencyVulnID uuid.UUID) (models.VEXRuleRecommendation, error) {
	var recommendation models.VEXRuleRecommendation
	err := r.GetDB(ctx, tx).
		Preload("DatasetVEXRule.Dataset").
		Where("dependency_vuln_id = ?", dependencyVulnID).
		Order("confidence DESC NULLS FIRST, id").
		First(&recommendation).Error
	return recommendation, err
}

func (r *vexRuleRecommendationRepository) FindByIDAndAssetID(ctx context.Context, tx *gorm.DB, id string, assetID uuid.UUID) (models.VEXRuleRecommendation, error) {
	var recommendation models.VEXRuleRecommendation
	err := r.GetDB(ctx, tx).
		Preload("DatasetVEXRule.Dataset").
		Where("id = ? AND asset_id = ?", id, assetID).
		First(&recommendation).Error
	return recommendation, err
}

func (r *vexRuleRecommendationRepository) FindByDependencyVulnIDsAndVexRuleIDs(ctx context.Context, tx *gorm.DB, dependencyVulnIDs []uuid.UUID, vexRuleIDs []string, ids, packages, excludedIDs []string, search string, filterQuery []shared.FilterQuery) ([]models.VEXRuleRecommendation, error) {
	if len(dependencyVulnIDs) == 0 && len(vexRuleIDs) == 0 {
		return nil, nil
	}
	var recommendations []models.VEXRuleRecommendation
	err := r.recommendationsQuery(ctx, tx, dependencyVulnIDs, vexRuleIDs, search, filterQuery).
		Where("id = ANY (?) OR stated_package = ANY (?)", pq.Array(ids), pq.Array(packages)).
		Where("(id = ANY (?)) IS NOT TRUE", pq.Array(excludedIDs)).
		Preload("VEXRule").Preload("DatasetVEXRule.Dataset").
		Find(&recommendations).Error
	return recommendations, err
}

func (r *vexRuleRecommendationRepository) FindByDependencyVulnIDsAndVexRuleIDsPaged(ctx context.Context, tx *gorm.DB, dependencyVulnIDs []uuid.UUID, vexRuleIDs []string, pageInfo shared.PageInfo, search string, filterQuery []shared.FilterQuery, sortQuery []shared.SortQuery) (shared.Paged[models.VEXRuleRecommendation], error) {
	if len(dependencyVulnIDs) == 0 && len(vexRuleIDs) == 0 {
		return shared.NewPaged(pageInfo, 0, []models.VEXRuleRecommendation{}), nil
	}

	var recommendations []models.VEXRuleRecommendation
	var total int64

	query := r.recommendationsQuery(ctx, tx, dependencyVulnIDs, vexRuleIDs, search, filterQuery)

	if err := query.Count(&total).Error; err != nil {
		return shared.Paged[models.VEXRuleRecommendation]{}, err
	}

	if len(sortQuery) > 0 {
		for _, sort := range sortQuery {
			query = sort.Order(query)
		}
	} else {
		query = query.Order("confidence DESC NULLS FIRST, id")
	}

	query = pageInfo.ApplyOnDB(query)

	if err := query.Preload("VEXRule").Preload("DatasetVEXRule.Dataset").Find(&recommendations).Error; err != nil {
		return shared.Paged[models.VEXRuleRecommendation]{}, err
	}

	return shared.NewPaged(pageInfo, total, recommendations), nil
}

func (r *vexRuleRecommendationRepository) FindPackagesByDependencyVulnIDsAndVexRuleIDsPaged(ctx context.Context, tx *gorm.DB, dependencyVulnIDs []uuid.UUID, vexRuleIDs []string, pageInfo shared.PageInfo, search string, filterQuery []shared.FilterQuery) (shared.Paged[dtos.Group], error) {
	if len(dependencyVulnIDs) == 0 && len(vexRuleIDs) == 0 {
		return shared.NewPaged(pageInfo, 0, []dtos.Group{}), nil
	}
	return findPackagesPaged(r.recommendationsQuery(ctx, tx, dependencyVulnIDs, vexRuleIDs, search, filterQuery), pageInfo)
}

func (r *vexRuleRecommendationRepository) FindByDependencyVulnIDsAndVexRuleIDsAndPackagePaged(ctx context.Context, tx *gorm.DB, dependencyVulnIDs []uuid.UUID, vexRuleIDs []string, packageName string, pageInfo shared.PageInfo, search string, filterQuery []shared.FilterQuery) (shared.Paged[dtos.GroupWithItems[models.VEXRuleRecommendation]], error) {
	if len(dependencyVulnIDs) == 0 && len(vexRuleIDs) == 0 {
		return shared.NewPaged(pageInfo, 0, []dtos.GroupWithItems[models.VEXRuleRecommendation]{}), nil
	}
	query := r.recommendationsQuery(ctx, tx, dependencyVulnIDs, vexRuleIDs, search, filterQuery)
	return findPagedByVulnerability[models.VEXRuleRecommendation](query.Preload("VEXRule").Preload("DatasetVEXRule.Dataset"), packageName, pageInfo, "confidence DESC NULLS FIRST, id")
}

func (r *vexRuleRecommendationRepository) recommendationsQuery(ctx context.Context, tx *gorm.DB, dependencyVulnIDs []uuid.UUID, vexRuleIDs []string, search string, filterQuery []shared.FilterQuery) *gorm.DB {
	db := r.GetDB(ctx, tx)

	// the columns of the dataset rules in the shape of a vex rule, so search, filters and sorting work on both
	byVuln := db.Table("vex_rule_recommendations r").
		Select(`r.id,
			r.dependency_vuln_id,
			r.dependency_vuln_signature,
			r.dataset_vex_rule_id,
			NULL::text AS vex_rule_id,
			r.confidence,
			s.name AS title,
			COALESCE(d.action_statement, d.impact_statement, d.justification, '') AS justification,
			CASE WHEN d.status = 'not_affected' THEN d.justification END AS mechanical_justification,
			CASE WHEN d.status IN ('not_affected', 'fixed') THEN ? WHEN d.status = 'affected' THEN ? END AS event_type,
			d.vulnerability,
			d.stated_package,
			s.name AS vex_source`, dtos.EventTypeFalsePositive, dtos.EventTypeComment).
		Joins("JOIN dataset_vex_rules d ON d.id = r.dataset_vex_rule_id").
		Joins("JOIN vex_datasets s ON s.id = d.dataset_id").
		Where("r.dependency_vuln_id = ANY (?)", pq.Array(dependencyVulnIDs))

	byRule := db.Table("asset_vex_rules").
		Select(`id,
			'00000000-0000-0000-0000-000000000000'::uuid AS dependency_vuln_id,
			0 AS dependency_vuln_signature,
			NULL::text AS dataset_vex_rule_id,
			id AS vex_rule_id,
			1::real AS confidence,
			title, justification, mechanical_justification, event_type, vulnerability, stated_package, vex_source`).
		Where("id = ANY (?)", pq.Array(vexRuleIDs))

	var union *gorm.DB
	switch {
	case len(vexRuleIDs) == 0:
		union = byVuln
	case len(dependencyVulnIDs) == 0:
		union = byRule
	default:
		union = db.Raw("? UNION ?", byVuln, byRule)
	}

	query := db.Model(&models.VEXRuleRecommendation{}).Table("(?) AS vex_rule_recommendations", union)

	if search != "" {
		searchPattern := "%" + search + "%"
		query = query.Where("vulnerability ILIKE ? OR title ILIKE ? OR justification ILIKE ? OR stated_package ILIKE ?",
			searchPattern, searchPattern, searchPattern, searchPattern)
	}

	for _, filter := range filterQuery {
		query = filter.Where(query)
	}
	return query
}

func (r *vexRuleRecommendationRepository) ReplaceByAssetID(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, recommendations []models.VEXRuleRecommendation) error {
	return r.GetDB(ctx, tx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("asset_id = ?", assetID).Delete(&models.VEXRuleRecommendation{}).Error; err != nil {
			return err
		}
		if len(recommendations) == 0 {
			return nil
		}
		return tx.CreateInBatches(recommendations, 1000).Error
	})
}

func (r *vexRuleRecommendationRepository) ReplaceByDependencyVulnIDs(ctx context.Context, tx *gorm.DB, dependencyVulnIDs []uuid.UUID, recommendations []models.VEXRuleRecommendation) error {
	return r.GetDB(ctx, tx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("dependency_vuln_id = ANY (?)", pq.Array(dependencyVulnIDs)).Delete(&models.VEXRuleRecommendation{}).Error; err != nil {
			return err
		}
		if len(recommendations) == 0 {
			return nil
		}
		// a scan may have stored the same recommendation in the meantime
		return tx.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(recommendations, 1000).Error
	})
}

func (r *vexRuleRecommendationRepository) DeleteByClosedDependencyVulns(ctx context.Context, tx *gorm.DB) error {
	return r.GetDB(ctx, tx).Exec(`DELETE FROM vex_rule_recommendations r USING dependency_vulns v
		WHERE v.id = r.dependency_vuln_id AND v.state != ?`, dtos.VulnStateOpen).Error
}

func (r *vexRuleRecommendationRepository) DeleteByAssetIDAndDatasetVEXRuleIDs(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, datasetVEXRuleIDs []string) error {
	if len(datasetVEXRuleIDs) == 0 {
		return nil
	}
	return r.GetDB(ctx, tx).Where("asset_id = ? AND dataset_vex_rule_id = ANY (?)", assetID, pq.Array(datasetVEXRuleIDs)).Delete(&models.VEXRuleRecommendation{}).Error
}

// a recommendation without confidence is authoritative and always applies
func (r *vexRuleRecommendationRepository) FindAutoApplicable(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, threshold float64) ([]models.VEXRuleRecommendation, error) {
	var recommendations []models.VEXRuleRecommendation
	err := r.GetDB(ctx, tx).
		Preload("DatasetVEXRule.Dataset").
		Where("asset_id = ? AND (confidence IS NULL OR confidence >= ?)", assetID, threshold).
		Find(&recommendations).Error
	return recommendations, err
}

type vexRuleRepository struct {
	db              *gorm.DB
	createBatchSize int
}

func NewVEXRuleRepository(db *gorm.DB) *vexRuleRepository {
	batchSize, err := database.CalcBatchSize(db, &models.VEXRule{})
	if err != nil {
		panic(fmt.Errorf("error calculating batch size: %w", err))
	}
	return &vexRuleRepository{
		db:              db,
		createBatchSize: batchSize,
	}
}

var _ shared.VEXRuleRepository = (*vexRuleRepository)(nil)

func (r *vexRuleRepository) GetDB(ctx context.Context, tx *gorm.DB) *gorm.DB {
	if tx != nil {
		return tx.Session(&gorm.Session{CreateBatchSize: r.createBatchSize})
	}
	return r.db.Session(&gorm.Session{Context: ctx, CreateBatchSize: r.createBatchSize})
}

func (r *vexRuleRepository) Begin(ctx context.Context) shared.DB {
	return r.GetDB(ctx, nil).Begin()
}

func (r *vexRuleRepository) All(ctx context.Context, tx *gorm.DB) ([]models.VEXRule, error) {
	var result []models.VEXRule

	err := r.GetDB(ctx, tx).Model(models.VEXRule{}).Preload("Asset").Find(&result).Error
	return result, err
}

func (r *vexRuleRepository) FindByAssetID(ctx context.Context, tx *gorm.DB, assetID uuid.UUID) ([]models.VEXRule, error) {
	var rules []models.VEXRule
	err := r.GetDB(ctx, tx).Where("asset_id = ?", assetID).Order("created_at DESC").Find(&rules).Error
	return rules, err
}

func purlWithoutVersionSQL(element string) string {
	return "replace(regexp_replace(lower(" + element + "), @version_and_qualifiers, ''), '%40', chr(64))"
}

// The asset itself, its project with all parents and the organization: an asset only gets the dataset rules of those.
func (r *vexRuleRepository) FindDatasetRuleOwners(ctx context.Context, tx *gorm.DB, assetIDs []uuid.UUID) (map[uuid.UUID][]uuid.UUID, error) {
	var rows []struct {
		AssetID uuid.UUID
		OwnerID uuid.UUID
	}
	err := r.GetDB(ctx, tx).Raw(`
		WITH RECURSIVE ancestors AS (
			SELECT a.id AS asset_id, p.id, p.parent_id, p.organization_id
			FROM assets a JOIN projects p ON p.id = a.project_id
			WHERE a.id = ANY (?)
			UNION ALL
			SELECT child.asset_id, parent.id, parent.parent_id, parent.organization_id
			FROM ancestors child JOIN projects parent ON parent.id = child.parent_id
		)
		SELECT asset_id, asset_id AS owner_id FROM ancestors
		UNION
		SELECT asset_id, id FROM ancestors
		UNION
		SELECT asset_id, organization_id FROM ancestors`, pq.Array(assetIDs)).Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	owners := make(map[uuid.UUID][]uuid.UUID, len(assetIDs))
	for _, row := range rows {
		owners[row.AssetID] = append(owners[row.AssetID], row.OwnerID)
	}
	return owners, nil
}

// candidates only, the path pattern or the CEL expression still has to match and a document rule only applies to the
// assets below its owner. vulnerabilities and firstElements are pairs, a path pattern is looked up by both. The versions are ignored
// since a pattern may contain a version range.
//
// The CTE has to stay materialized, otherwise postgres may read all rules of a vulnerability again for every pair. The
// repeated vulnerabilities have to be removed, they made postgres choose a plan which took 400ms longer.
func (r *vexRuleRepository) FindDatasetRuleCandidates(ctx context.Context, tx *gorm.DB, ownerIDs []uuid.UUID, vulnerabilities []string, firstElements []string) ([]models.DatasetVEXRule, error) {
	if len(vulnerabilities) == 0 {
		return nil, nil
	}
	var rules []models.DatasetVEXRule
	err := r.GetDB(ctx, tx).Preload("Dataset").Where(`id IN (
		WITH rules AS MATERIALIZED (
			SELECT id, vulnerability, path_pattern, split_part(path_pattern, ' ', 1) AS first_element
			FROM dataset_vex_rules
			WHERE dataset_id IN (SELECT id FROM vex_datasets WHERE organization_id IS NULL OR COALESCE(asset_id, project_id, organization_id) = ANY (@owner_ids))
				AND (vulnerability IS NULL OR vulnerability = ANY (ARRAY(SELECT DISTINCT unnest(CAST(@vulnerabilities AS text[])))))
		)
		SELECT id FROM rules WHERE path_pattern IS NULL OR first_element IN ('*', 'ROOT')
		UNION
		SELECT id FROM rules WHERE (vulnerability, `+purlWithoutVersionSQL("first_element")+`) IN (
			SELECT vulnerability, `+purlWithoutVersionSQL("element")+`
			FROM unnest(CAST(@vulnerabilities AS text[]), CAST(@first_elements AS text[])) AS keys(vulnerability, element)
		)
	)`,
		sql.Named("version_and_qualifiers", "(@[^@/]*)?([?#].*)?$"),
		sql.Named("owner_ids", pq.Array(ownerIDs)),
		sql.Named("vulnerabilities", pq.Array(vulnerabilities)),
		sql.Named("first_elements", pq.Array(firstElements)),
	).Find(&rules).Error
	return rules, err
}

func (r *vexRuleRepository) FindVulnerabilitiesOfChangedDatasetRules(ctx context.Context, tx *gorm.DB, changedSince time.Time) ([]string, error) {
	var vulnerabilities []string
	err := r.GetDB(ctx, tx).Model(&models.DatasetVEXRule{}).
		Where("updated_at >= ? AND vulnerability IS NOT NULL", changedSince).
		Distinct().Pluck("vulnerability", &vulnerabilities).Error
	return vulnerabilities, err
}

// the dataset rules a copy in the asset rules may come from
func (r *vexRuleRepository) FindDatasetRulesOfOwners(ctx context.Context, tx *gorm.DB, ownerIDs []uuid.UUID, datasets []string, vulnerabilities []string) ([]models.DatasetVEXRule, error) {
	if len(datasets) == 0 {
		return nil, nil
	}
	var rules []models.DatasetVEXRule
	err := r.GetDB(ctx, tx).Preload("Dataset").
		Where(`dataset_id IN (SELECT id FROM vex_datasets
			WHERE name = ANY (?) AND (organization_id IS NULL OR COALESCE(asset_id, project_id, organization_id) = ANY (?)))`, pq.Array(datasets), pq.Array(ownerIDs)).
		Where("vulnerability IS NULL OR vulnerability = ANY (?)", pq.Array(vulnerabilities)).
		Find(&rules).Error
	return rules, err
}

// exactly the datasets of the level, not the ones above or below it
const datasetLevelSQL = `(organization_id = @organization AND project_id IS NOT DISTINCT FROM @project AND asset_id IS NOT DISTINCT FROM @asset)`

// the datasets of the instance, of the level and of every level above it
const visibleDatasetSQL = `(organization_id IS NULL OR (
	organization_id = @organization
	AND (asset_id IS NULL OR asset_id = @asset)
	AND (project_id IS NULL OR project_id IN (
		WITH RECURSIVE ancestors AS (
			SELECT id, parent_id FROM projects WHERE id = @project
			UNION ALL
			SELECT parent.id, parent.parent_id FROM ancestors child JOIN projects parent ON parent.id = child.parent_id
		)
		SELECT id FROM ancestors
	))
))`

func datasetLevelArgs(organizationID uuid.UUID, projectID, assetID *uuid.UUID) map[string]any {
	return map[string]any{"organization": organizationID, "project": projectID, "asset": assetID}
}

func (r *vexRuleRepository) UpsertDataset(ctx context.Context, tx *gorm.DB, dataset *models.VEXDataset) error {
	return r.GetDB(ctx, tx).Clauses(models.UpsertVEXDataset).Create(dataset).Error
}

func (r *vexRuleRepository) ReplaceDatasetRules(ctx context.Context, tx *gorm.DB, datasetID uuid.UUID, rules []models.DatasetVEXRule) error {
	db := r.GetDB(ctx, tx)
	ids := utils.Map(rules, func(rule models.DatasetVEXRule) string { return rule.ID })
	if err := db.Where("dataset_id = ? AND NOT (id = ANY (?))", datasetID, pq.Array(ids)).Delete(&models.DatasetVEXRule{}).Error; err != nil {
		return err
	}
	return db.Omit("Dataset").Clauses(models.UpsertChangedDatasetVEXRules).CreateInBatches(rules, 1000).Error
}

// An upstream URL is deleted with its external reference and an instance dataset is not of the level, like the kind in
// ListDatasets.
func (r *vexRuleRepository) DeleteUploadedDataset(ctx context.Context, tx *gorm.DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID, datasetID uuid.UUID) error {
	result := r.GetDB(ctx, tx).
		Where(datasetLevelSQL, datasetLevelArgs(organizationID, projectID, assetID)).
		Where("id = ?", datasetID).
		Where("NOT EXISTS (SELECT 1 FROM external_references e WHERE e.dataset_id = vex_datasets.id)").
		Delete(&models.VEXDataset{})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

// The rules of a VEX document were stored as plain rules of the asset before the documents became datasets. Once the
// document is stored as a dataset they are its copies, so the rules it no longer lists are deleted.
func (r *vexRuleRepository) MarkAsRecommended(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, datasets []string) error {
	if len(datasets) == 0 {
		return nil
	}
	return r.GetDB(ctx, tx).Model(&models.VEXRule{}).
		Where("asset_id = ? AND vex_source = ANY (?) AND vex_source <> ? AND was_recommended = false", assetID, pq.Array(datasets), models.AssetVEXRuleSourceManual).
		Update("was_recommended", true).Error
}

func (r *vexRuleRepository) FindRecommendedByAssetIDs(ctx context.Context, tx *gorm.DB, assetIDs []uuid.UUID) ([]models.VEXRule, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	var rules []models.VEXRule
	err := r.GetDB(ctx, tx).Where("asset_id = ANY (?) AND was_recommended = true", pq.Array(assetIDs)).Find(&rules).Error
	return rules, err
}

func (r *vexRuleRepository) CreateIfNotExists(ctx context.Context, tx *gorm.DB, rules []models.VEXRule) error {
	if len(rules) == 0 {
		return nil
	}
	return r.GetDB(ctx, tx).Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(rules, r.createBatchSize).Error
}

func (r *vexRuleRepository) FindByAssetIDs(ctx context.Context, tx *gorm.DB, assetIDs []uuid.UUID) ([]models.VEXRule, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	var rules []models.VEXRule
	err := r.GetDB(ctx, tx).Where("asset_id = ANY (?)", pq.Array(assetIDs)).Order("created_at DESC").Find(&rules).Error
	return rules, err
}

func (r *vexRuleRepository) FindOpenVexRulesByAssetIDs(ctx context.Context, tx *gorm.DB, assetIDs []uuid.UUID) ([]models.VEXRule, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	var rules []models.VEXRule
	err := r.GetDB(ctx, tx).Where("asset_id = ANY (?) AND event_type != ?", pq.Array(assetIDs), dtos.EventTypeReopened).Order("created_at DESC").Find(&rules).Error
	return rules, err
}

func (r *vexRuleRepository) FindByAssetIDPaged(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, pageInfo shared.PageInfo, search string, filterQuery []shared.FilterQuery, sortQuery []shared.SortQuery) (shared.Paged[models.VEXRule], error) {
	var rules []models.VEXRule
	var total int64

	query := r.assetRulesQuery(ctx, tx, assetID, search, filterQuery)

	// Count total before pagination
	if err := query.Count(&total).Error; err != nil {
		return shared.Paged[models.VEXRule]{}, err
	}

	// Apply sorting
	if len(sortQuery) > 0 {
		for _, sort := range sortQuery {
			query = sort.Order(query)
		}
	} else {
		query = query.Order("created_at DESC")
	}

	// Apply pagination
	query = pageInfo.ApplyOnDB(query)

	if err := query.Find(&rules).Error; err != nil {
		return shared.Paged[models.VEXRule]{}, err
	}

	return shared.NewPaged(pageInfo, total, rules), nil
}

func (r *vexRuleRepository) FindPackagesByAssetIDPaged(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, pageInfo shared.PageInfo, search string, filterQuery []shared.FilterQuery) (shared.Paged[dtos.Group], error) {
	return findPackagesPaged(r.assetRulesQuery(ctx, tx, assetID, search, filterQuery), pageInfo)
}

func (r *vexRuleRepository) FindByAssetIDAndPackagePaged(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, packageName string, pageInfo shared.PageInfo, search string, filterQuery []shared.FilterQuery) (shared.Paged[dtos.GroupWithItems[models.VEXRule]], error) {
	return findPagedByVulnerability[models.VEXRule](r.assetRulesQuery(ctx, tx, assetID, search, filterQuery), packageName, pageInfo, "created_at DESC")
}

func (r *vexRuleRepository) assetRulesQuery(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, search string, filterQuery []shared.FilterQuery) *gorm.DB {
	query := r.GetDB(ctx, tx).Model(&models.VEXRule{}).Where("asset_id = ? ", assetID)
	if search != "" {
		searchPattern := "%" + search + "%"
		query = query.Where("vulnerability ILIKE ? OR title ILIKE ? OR justification ILIKE ? OR path_pattern ILIKE ?", searchPattern, searchPattern, searchPattern, searchPattern)
	}
	for _, filter := range filterQuery {
		query = filter.Where(query)
	}
	return query
}

func (r *vexRuleRepository) FindByID(ctx context.Context, tx *gorm.DB, id string) (models.VEXRule, error) {
	var rule models.VEXRule
	db := withOwnershipScope(ctx, r.GetDB(ctx, tx).Where("id = ?", id), rule)
	err := db.First(&rule).Error
	return rule, err
}

func (r *vexRuleRepository) Create(ctx context.Context, tx *gorm.DB, rule *models.VEXRule) error {
	// Ensure the ID and CVE scope are calculated
	rule.EnsureID()
	rule.SetVulnerabilityFromCELExpression()
	return r.GetDB(ctx, tx).Create(rule).Error
}

func (r *vexRuleRepository) Upsert(ctx context.Context, tx *gorm.DB, rule *models.VEXRule) error {
	// Ensure the ID and CVE scope are calculated
	rule.EnsureID()
	rule.SetVulnerabilityFromCELExpression()
	return r.GetDB(ctx, tx).Clauses(clause.OnConflict{
		UpdateAll: true,
	}).Create(rule).Error
}

func (r *vexRuleRepository) Update(ctx context.Context, tx *gorm.DB, rule *models.VEXRule) error {
	// Recalculate ID if path pattern changed
	rule.EnsureID()
	rule.SetVulnerabilityFromCELExpression()
	return r.GetDB(ctx, tx).Save(rule).Error
}

func (r *vexRuleRepository) Delete(ctx context.Context, tx *gorm.DB, rule models.VEXRule) error {
	return r.GetDB(ctx, tx).Delete(&rule).Error
}

func (r *vexRuleRepository) DeleteByAssetID(ctx context.Context, tx *gorm.DB, assetID uuid.UUID) error {
	return r.GetDB(ctx, tx).Where("asset_id = ?", assetID).Delete(&models.VEXRule{}).Error
}

func (r *vexRuleRepository) FindByAssetAndVexSource(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, vexSource string) ([]models.VEXRule, error) {
	var rules []models.VEXRule
	err := r.GetDB(ctx, tx).Where("asset_id = ? AND vex_source = ?", assetID, vexSource).Find(&rules).Error
	return rules, err
}

func (r *vexRuleRepository) UpsertBatch(ctx context.Context, tx *gorm.DB, rules []models.VEXRule) error {
	if len(rules) == 0 {
		return nil
	}
	// Ensure IDs and CVE scopes are calculated
	for i := range rules {
		rules[i].EnsureID()
		rules[i].SetVulnerabilityFromCELExpression()
	}

	// Deduplicate by ID - postgres cannot affect the same row twice within a single
	// INSERT ... ON CONFLICT DO UPDATE statement (SQLSTATE 21000).
	deduped := make([]models.VEXRule, 0, len(rules))
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		if _, ok := seen[rule.ID]; ok {
			continue
		}
		seen[rule.ID] = struct{}{}
		deduped = append(deduped, rule)
	}

	return r.GetDB(ctx, tx).Clauses(clause.OnConflict{
		UpdateAll: true,
	}).Create(&deduped).Error
}

func (r *vexRuleRepository) DeleteBatch(ctx context.Context, tx *gorm.DB, rules []models.VEXRule) error {
	if len(rules) == 0 {
		return nil
	}
	ids := utils.Map(rules, func(rule models.VEXRule) string { return rule.ID })
	return r.GetDB(ctx, tx).Where("id = ANY (?)", pq.Array(ids)).Delete(&models.VEXRule{}).Error
}

func (r *vexRuleRepository) ListDatasets(ctx context.Context, tx *gorm.DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID) ([]dtos.VEXDataset, error) {
	var datasets []dtos.VEXDataset
	args := datasetLevelArgs(organizationID, projectID, assetID)
	args["url"] = dtos.VEXDatasetKindURL
	args["upload"] = dtos.VEXDatasetKindUpload
	args["instance"] = dtos.VEXDatasetKindInstance
	err := r.GetDB(ctx, tx).Raw(`
		SELECT d.id,
			d.name,
			d.rule_count,
			COALESCE(a.rule_count, 0) AS applied_rule_count,
			d.updated_at,
			d.organization_id,
			d.project_id,
			d.asset_id,
			CASE WHEN e.dataset_id IS NOT NULL THEN @url WHEN d.organization_id IS NOT NULL THEN @upload ELSE @instance END AS kind,
			e.type,
			e.error,
			COALESCE(e.products, d.products) AS products
		FROM (
			SELECT s.id, s.name, s.organization_id, s.project_id, s.asset_id, COUNT(r.id) AS rule_count, MAX(r.updated_at) AS updated_at,
				-- aggregated separately, a DISTINCT here would read all instance rules in the order of an index
				(SELECT jsonb_agg(DISTINCT p.stated_package ORDER BY p.stated_package) FROM dataset_vex_rules p
				WHERE s.organization_id IS NOT NULL AND p.dataset_id = s.id AND p.stated_package <> '') AS products
			FROM vex_datasets s
			LEFT JOIN dataset_vex_rules r ON r.dataset_id = s.id
			WHERE `+visibleDatasetSQL+`
			GROUP BY s.id
			-- the computed instance datasets exist before they have a rule
			HAVING s.organization_id IS NOT NULL OR COUNT(r.id) > 0
		) d
		LEFT JOIN external_references e ON e.dataset_id = d.id
		LEFT JOIN (
			SELECT vex_source, COUNT(*) AS rule_count FROM asset_vex_rules
			WHERE asset_id = @asset AND was_recommended = true
			GROUP BY vex_source
		) a ON a.vex_source = d.name
		ORDER BY name, d.organization_id NULLS FIRST, d.project_id NULLS FIRST, d.asset_id NULLS FIRST`,
		args).Scan(&datasets).Error
	return datasets, err
}

func (r *vexRuleRepository) FindDatasetPackagesPaged(ctx context.Context, tx *gorm.DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID, datasetID uuid.UUID, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.Group], error) {
	return findPackagesPaged(r.datasetRulesQuery(ctx, tx, organizationID, projectID, assetID, datasetID, search), pageInfo)
}

func (r *vexRuleRepository) FindDatasetRulesByPackagePaged(ctx context.Context, tx *gorm.DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID, datasetID uuid.UUID, packageName string, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.GroupWithItems[models.DatasetVEXRule]], error) {
	return findPagedByVulnerability[models.DatasetVEXRule](r.datasetRulesQuery(ctx, tx, organizationID, projectID, assetID, datasetID, search), packageName, pageInfo, "id")
}

func (r *vexRuleRepository) datasetRulesQuery(ctx context.Context, tx *gorm.DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID, datasetID uuid.UUID, search string) *gorm.DB {
	args := datasetLevelArgs(organizationID, projectID, assetID)
	args["dataset"] = datasetID
	query := r.GetDB(ctx, tx).Model(&models.DatasetVEXRule{}).Preload("Dataset").
		Where("dataset_id IN (SELECT id FROM vex_datasets WHERE id = @dataset AND "+visibleDatasetSQL+")", args)
	if search != "" {
		searchPattern := "%" + search + "%"
		query = query.Where("vulnerability ILIKE ? OR path_pattern ILIKE ?", searchPattern, searchPattern)
	}
	return query
}

const vulnerabilitySQL = `COALESCE(vulnerability, '')`

var vexPackageGrouping = grouping{key: "stated_package", total: "COUNT(DISTINCT " + vulnerabilitySQL + ")"}

var vexVulnerabilityGrouping = grouping{key: vulnerabilitySQL, total: "COUNT(*)"}

func findPackagesPaged(rules *gorm.DB, pageInfo shared.PageInfo) (shared.Paged[dtos.Group], error) {
	return findGroupsPaged(rules, vexPackageGrouping, pageInfo, "group_key")
}

func findPagedByVulnerability[T interface{ VulnerabilityName() string }](rules *gorm.DB, packageName string, pageInfo shared.PageInfo, order string) (shared.Paged[dtos.GroupWithItems[T]], error) {
	rules = rules.Where("stated_package = ?", packageName)
	return findGroupItemsPaged(rules, vexVulnerabilityGrouping, pageInfo, "group_key", func(vulns []string) ([]T, error) {
		var items []T
		err := rules.Where(vulnerabilitySQL+" = ANY (?)", pq.Array(vulns)).Order(order).Find(&items).Error
		return items, err
	}, func(rule T) string { return rule.VulnerabilityName() })
}
