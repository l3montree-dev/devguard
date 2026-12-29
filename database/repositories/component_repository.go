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
	"database/sql"
	"log/slog"
	"strings"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/lib/pq"
	"gorm.io/gorm"
)

type componentRepository struct {
	utils.Repository[string, models.Component, *gorm.DB]
	db *gorm.DB
}

var _ shared.ComponentRepository = (*componentRepository)(nil)

func NewComponentRepository(db *gorm.DB) *componentRepository {
	return &componentRepository{
		Repository: newGormRepository[string, models.Component](db),
		db:         db,
	}
}

// paged by id - the caller passes the last id of the previous page
func (c *componentRepository) FindDueForEnrichment(ctx context.Context, tx *gorm.DB, afterID string, limit int) ([]models.Component, error) {
	var components []models.Component
	err := c.GetDB(ctx, tx).
		Where("enrichment_next_try <= now() AND id > ?", afterID).
		Order("id").Limit(limit).Find(&components).Error
	return components, err
}

// SyncWithSBOMs creates an id only row for every component of the sbom merkle nodes and deletes the components no node references anymore
func (c *componentRepository) SyncWithSBOMs(ctx context.Context, tx *gorm.DB) (inserted int64, deleted int64, err error) {
	err = c.GetDB(ctx, tx).Raw(`
		WITH inserted AS (
			INSERT INTO components (id)
			SELECT DISTINCT n.component_id FROM sbom_merkle_nodes n
			WHERE n.component_id <> @root AND NOT EXISTS (SELECT 1 FROM components c WHERE c.id = n.component_id)
			ON CONFLICT (id) DO NOTHING
			RETURNING 1
		), deleted AS (
			DELETE FROM components c
			WHERE NOT EXISTS (SELECT 1 FROM sbom_merkle_nodes n WHERE n.component_id = c.id AND n.component_id <> @root)
			RETURNING 1
		)
		SELECT (SELECT COUNT(*) FROM inserted), (SELECT COUNT(*) FROM deleted)`,
		sql.Named("root", normalize.MerkleRootID),
	).Row().Scan(&inserted, &deleted)
	return inserted, deleted, err
}

func (c *componentRepository) LoadComponentsWithProject(ctx context.Context, tx *gorm.DB, overwrittenLicenses []models.LicenseRisk, assetVersion models.AssetVersion, pageInfo shared.PageInfo, search string, filter []shared.FilterQuery, sort []shared.SortQuery) (shared.Paged[models.ComponentDependency], error) {
	db := c.GetDB(ctx, tx)

	// Edges come from a walk over this asset version's SBOMs. The walk stays on
	// hashes and resolves both ends against the node table once at the end - this
	// is the one caller that needs a purl on each side of the edge. The subquery
	// keeps the `component_dependencies` alias because callers pass filters and
	// sorts already qualified with that name.
	edges := db.Raw(`
		WITH RECURSIVE walk AS (
			SELECT ar.asset_version_id, e.subtree_hash, e.direct_dependency_subtree_hash
			FROM sboms s
			JOIN artifacts ar ON ar.id = s.artifact_id
			JOIN sbom_merkle_edges e ON e.subtree_hash = s.root_subtree_hash
			WHERE ar.asset_version_id = ?
		UNION
			SELECT w.asset_version_id, e.subtree_hash, e.direct_dependency_subtree_hash
			FROM walk w
			JOIN sbom_merkle_edges e ON e.subtree_hash = w.direct_dependency_subtree_hash
		)
		SELECT DISTINCT w.asset_version_id,
		       parent.component_id AS component_id,
		       child.component_id AS dependency_id
		FROM walk w
		JOIN sbom_merkle_nodes parent ON parent.node_hash = w.subtree_hash
		JOIN sbom_merkle_nodes child ON child.node_hash = w.direct_dependency_subtree_hash`, assetVersion.ID)

	query := db.Table("(?) AS component_dependencies", edges).
		Joins("LEFT JOIN components as dependency ON dependency.id = component_dependencies.dependency_id").
		Joins("LEFT JOIN component_projects as dependency_project ON dependency.project_key = dependency_project.project_key")

	for _, f := range filter {
		query = f.Where(query)
	}
	for _, s := range sort {
		query = s.Order(query)
	}
	if search != "" {
		query = query.Where("component_dependencies.dependency_id ILIKE ?", "pkg:%"+search+"%")
	}

	var total int64
	if err := query.Session(&gorm.Session{}).Distinct("component_dependencies.dependency_id").Count(&total).Error; err != nil {
		return shared.Paged[models.ComponentDependency]{}, err
	}

	distinctFields := []string{"component_dependencies.dependency_id"}
	for _, f := range sort {
		distinctFields = append(distinctFields, f.GetField())
	}
	selectClause := "DISTINCT ON (" + strings.Join(distinctFields, ",") + ") component_dependencies.component_id, component_dependencies.dependency_id"

	if pageInfo.PageSize == -1 {
		slog.Warn("unlimited page size requested - returning all results...", "assetVersionName", assetVersion.Name, "assetID", assetVersion.AssetID)
	} else {
		query = query.Limit(pageInfo.PageSize).Offset((pageInfo.Page - 1) * pageInfo.PageSize)
	}

	var rows []struct {
		ComponentID  string
		DependencyID string
	}
	if err := query.Select(selectClause).Scan(&rows).Error; err != nil {
		return shared.Paged[models.ComponentDependency]{}, err
	}

	// component metadata lives in the components table, keyed by purl
	ids := make([]string, 0, len(rows)*2)
	for _, row := range rows {
		ids = append(ids, row.ComponentID, row.DependencyID)
	}
	components, err := c.FindByIDs(ctx, tx, ids)
	if err != nil {
		return shared.Paged[models.ComponentDependency]{}, err
	}
	byID := make(map[string]models.Component, len(components))
	for _, component := range components {
		byID[component.ID] = component
	}

	overwritten := make(map[string]string, len(overwrittenLicenses))
	for i := range overwrittenLicenses {
		if overwrittenLicenses[i].FinalLicenseDecision != nil {
			overwritten[overwrittenLicenses[i].ComponentPurl] = *overwrittenLicenses[i].FinalLicenseDecision
		}
	}
	resolve := func(id string) models.Component {
		component := byID[id]
		component.ID = id
		if license, ok := overwritten[id]; ok {
			component.License = &license
			component.IsLicenseOverwritten = true
		}
		return component
	}

	componentDependencies := make([]models.ComponentDependency, 0, len(rows))
	for _, row := range rows {
		componentDependencies = append(componentDependencies, models.ComponentDependency{
			AssetID:          assetVersion.AssetID,
			AssetVersionName: assetVersion.Name,
			ComponentID:      row.ComponentID,
			DependencyID:     row.DependencyID,
			Component:        resolve(row.ComponentID),
			Dependency:       resolve(row.DependencyID),
		})
	}

	return shared.NewPaged(pageInfo, total, componentDependencies), nil
}

// FindByIDs loads component metadata for the given purls. The merkle tree
// stores only component ids, so anything richer - licenses, types, published
// dates - is looked up here when a document has to be rendered.
func (c *componentRepository) FindByIDs(ctx context.Context, tx *gorm.DB, ids []string) ([]models.Component, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var components []models.Component
	err := c.GetDB(ctx, tx).Preload("ComponentProject").Where("id = ANY (?)", pq.Array(ids)).Find(&components).Error
	return components, err
}

func (c *componentRepository) SearchImpact(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[dtos.Group], error) {
	rows := c.GetDB(ctx, tx).Raw(`
	WITH RECURSIVE scoped_sboms AS (
		SELECT DISTINCT artifact_id, root_subtree_hash FROM sboms WHERE artifact_id = ANY (@artifactIDs)
	), walk AS (
		-- every node together with the root of the sboms containing it
		SELECT roots.root_subtree_hash AS root_hash, e.direct_dependency_subtree_hash AS node_hash
		FROM (SELECT DISTINCT root_subtree_hash FROM scoped_sboms) roots
		JOIN sbom_merkle_edges e ON e.subtree_hash = roots.root_subtree_hash
		UNION
		SELECT w.root_hash, e.direct_dependency_subtree_hash
		FROM walk w
		JOIN sbom_merkle_edges e ON e.subtree_hash = w.node_hash
	), aliases AS (
		SELECT target_cve AS cve FROM cve_relationships WHERE relationship_type = 'alias' AND source_cve ILIKE @search
		UNION
		SELECT source_cve FROM cve_relationships WHERE relationship_type = 'alias' AND target_cve ILIKE @search
	), matches AS (
		SELECT dv.cve_id AS key, adv.artifact_id, COALESCE(dv.risk_assessment, 0) AS risk
		FROM artifact_dependency_vulns adv
		JOIN dependency_vulns dv ON dv.id = adv.dependency_vuln_id
		WHERE adv.artifact_id = ANY (@artifactIDs)
		AND (dv.cve_id ILIKE @search OR dv.cve_id IN (SELECT cve FROM aliases))
		UNION ALL
		SELECT n.component_id AS key, s.artifact_id, NULL AS risk
		FROM walk w
		JOIN sbom_merkle_nodes n ON n.node_hash = w.node_hash
		JOIN scoped_sboms s ON s.root_subtree_hash = w.root_hash
		WHERE n.component_id LIKE 'pkg:%'
		AND n.component_id ILIKE @search
	)
	SELECT m.key, m.artifact_id, m.risk, cves.cvss
	FROM matches m
	LEFT JOIN cves ON cves.cve = m.key`, map[string]any{
		"artifactIDs": pq.Array(artifactIDs),
		"search":      "%" + search + "%",
	})
	return findGroupsPaged(rows, grouping{
		key:   "key",
		total: "COUNT(DISTINCT artifact_id)",
		extra: maxRiskAggregates,
	}, pageInfo, searchOrder(sort, map[string]string{
		"key":     "group_key",
		"maxRisk": "max_risk",
		"maxCvss": "max_cvss",
	}, "max_risk DESC NULLS LAST, group_key ASC"))
}

// One row per artifact and component: a dependency vuln exists once per path,
// the highest risk path represents them.
const cveMatchesSQL = `
	SELECT DISTINCT ON (adv.artifact_id, dv.component_purl)
		adv.artifact_id,
		dv.component_purl,
		dv.id AS dependency_vuln_id,
		dv.state,
		COALESCE(dv.risk_assessment, 0) AS risk
	FROM artifact_dependency_vulns adv
	JOIN dependency_vulns dv ON dv.id = adv.dependency_vuln_id
	WHERE adv.artifact_id = ANY (@artifactIDs)
	AND dv.cve_id = @key
	ORDER BY adv.artifact_id, dv.component_purl, dv.risk_assessment DESC NULLS LAST`

const packageMatchesSQL = `
	WITH RECURSIVE scoped_sboms AS (
		SELECT DISTINCT artifact_id, root_subtree_hash FROM sboms WHERE artifact_id = ANY (@artifactIDs)
	), walk AS (
		-- every node together with the root of the sboms containing it
		SELECT roots.root_subtree_hash AS root_hash, e.direct_dependency_subtree_hash AS node_hash
		FROM (SELECT DISTINCT root_subtree_hash FROM scoped_sboms) roots
		JOIN sbom_merkle_edges e ON e.subtree_hash = roots.root_subtree_hash
		UNION
		SELECT w.root_hash, e.direct_dependency_subtree_hash
		FROM walk w
		JOIN sbom_merkle_edges e ON e.subtree_hash = w.node_hash
	)
	SELECT DISTINCT
		s.artifact_id,
		n.component_id AS component_purl,
		CAST(NULL AS uuid) AS dependency_vuln_id,
		CAST(NULL AS text) AS state,
		CAST(NULL AS float8) AS risk
	FROM walk w
	JOIN sbom_merkle_nodes n ON n.node_hash = w.node_hash
	JOIN scoped_sboms s ON s.root_subtree_hash = w.root_hash
	WHERE n.component_id = @key`

func (c *componentRepository) impactOccurrencesQuery(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, key string) *gorm.DB {
	db := c.GetDB(ctx, tx)

	matchesSQL := cveMatchesSQL
	if strings.HasPrefix(key, "pkg:") {
		matchesSQL = packageMatchesSQL
	}
	matches := db.Raw(matchesSQL, map[string]any{"artifactIDs": pq.Array(artifactIDs), "key": key})

	occurrences := db.Raw(`
	WITH matches AS (
		@matches
	), contacts AS (
		SELECT a.id AS asset_id, contact.label, contact.description
		FROM assets a
		JOIN projects p ON p.id = a.project_id
		LEFT JOIN LATERAL (@contactOfAsset) contact ON true
		WHERE a.id IN (SELECT asset_id FROM artifacts WHERE id IN (SELECT artifact_id FROM matches))
	)
	SELECT
		art.id AS artifact_id,
		art.artifact_name,
		av.name AS asset_version_name,
		av.slug AS asset_version_slug,
		av.type AS asset_version_type,
		a.id AS asset_id,
		a.name AS asset_name,
		a.slug AS asset_slug,
		p.id AS project_id,
		p.slug AS project_slug,
		m.component_purl,
		m.dependency_vuln_id,
		m.state,
		m.risk,
		contacts.label AS contact,
		contacts.description AS contact_description
	FROM matches m
	JOIN artifacts art ON art.id = m.artifact_id
	JOIN asset_versions av ON av.id = art.asset_version_id
	JOIN assets a ON a.id = art.asset_id
	JOIN projects p ON p.id = a.project_id
	LEFT JOIN contacts ON contacts.asset_id = a.id`, map[string]any{
		"matches":        matches,
		"contactOfAsset": gorm.Expr(assetContactSQL),
	})
	return db.Table("(?) AS occurrences", occurrences)
}

func (c *componentRepository) GetImpactTreeLevel(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, key string, parentID *uuid.UUID, pageInfo shared.PageInfo, sort []shared.SortQuery) (shared.Paged[dtos.ImpactTreeNode], error) {
	return findProjectTreeLevel[dtos.ImpactTreeNode](c.GetDB(ctx, tx), artifactIDs, parentID, func(artifactIDs []uuid.UUID) *gorm.DB {
		return c.impactOccurrencesQuery(ctx, tx, artifactIDs, key)
	}, `
		MAX(risk) AS max_risk,
		CASE WHEN COUNT(DISTINCT contact) = 1 AND COUNT(contact) = COUNT(*) THEN MIN(contact) END AS contact,
		CASE WHEN COUNT(DISTINCT contact) = 1 AND COUNT(contact) = COUNT(*) THEN MIN(contact_description) END AS contact_description`,
		pageInfo, searchOrder(sort, riskTreeSortColumns, "max_risk DESC NULLS LAST, name ASC, id ASC"))
}

func (c *componentRepository) GetImpactAssetVersions(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, key string, assetPath string, pageInfo shared.PageInfo, sort []shared.SortQuery) (shared.Paged[dtos.GroupWithItems[dtos.ImpactOccurrence]], error) {
	return findAssetVersionsPaged(c.GetDB(ctx, tx), artifactIDs, assetPath, func(artifactIDs []uuid.UUID) *gorm.DB {
		return c.impactOccurrencesQuery(ctx, tx, artifactIDs, key)
	}, "MAX(risk) AS max_risk", pageInfo,
		searchOrder(sort, riskTreeSortColumns, "max_risk DESC NULLS LAST, group_key ASC"),
		searchOrder(sort, riskTreeItemSortColumns, "risk DESC NULLS LAST, artifact_name ASC, component_purl ASC"),
		func(occurrence dtos.ImpactOccurrence) string { return occurrence.AssetVersionSlug })
}
