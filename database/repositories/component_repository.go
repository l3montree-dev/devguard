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

const sbomWalkSQL = `
	WITH RECURSIVE scoped_sboms AS (
		SELECT DISTINCT artifact_id, root_subtree_hash FROM sboms WHERE artifact_id = ANY (@artifactIDs)
	), walk AS (
		SELECT roots.root_subtree_hash AS root_hash, e.direct_dependency_subtree_hash AS node_hash
		FROM (SELECT DISTINCT root_subtree_hash FROM scoped_sboms) roots
		JOIN sbom_merkle_edges e ON e.subtree_hash = roots.root_subtree_hash
	UNION
		SELECT w.root_hash, e.direct_dependency_subtree_hash
		FROM walk w
		JOIN sbom_merkle_edges e ON e.subtree_hash = w.node_hash
	)`

func vulnMatchesSQL(condition string) string {
	return `
		SELECT DISTINCT ON (adv.artifact_id, dependency_vulns.cve_id, dependency_vulns.component_purl)
			dependency_vulns.cve_id AS key, adv.artifact_id, dependency_vulns.component_purl,
			dependency_vulns.id AS dependency_vuln_id, dependency_vulns.state, COALESCE(dependency_vulns.risk_assessment, 0) AS risk
		FROM artifact_dependency_vulns adv
		JOIN dependency_vulns ON dependency_vulns.id = adv.dependency_vuln_id
		WHERE adv.artifact_id = ANY (@artifactIDs) AND (` + condition + `)
		ORDER BY adv.artifact_id, dependency_vulns.cve_id, dependency_vulns.component_purl, dependency_vulns.risk_assessment DESC NULLS LAST`
}

func componentMatchesSQL(condition string) string {
	return `
		SELECT DISTINCT n.component_id AS key, s.artifact_id, n.component_id AS component_purl,
			NULL::uuid AS dependency_vuln_id, NULL::text AS state, NULL::float8 AS risk
		FROM walk w
		JOIN sbom_merkle_nodes n ON n.node_hash = w.node_hash
		JOIN scoped_sboms s ON s.root_subtree_hash = w.root_hash
		WHERE n.component_id LIKE 'pkg:%' AND (` + condition + `)`
}

func (c *componentRepository) SearchImpact(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[dtos.Group], error) {
	rows := c.GetDB(ctx, tx).Raw(sbomWalkSQL+`, matches AS (
		(`+vulnMatchesSQL(cveAliasSearchSQL)+`)
		UNION ALL
		(`+componentMatchesSQL("n.component_id ILIKE @search")+`)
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
		extra: "MAX(risk) AS max_risk, MAX(cvss) AS max_cvss",
	}, pageInfo, searchOrder(sort, map[string]string{
		"key":     "group_key",
		"maxRisk": "max_risk",
		"maxCvss": "max_cvss",
	}, "max_risk DESC NULLS LAST, group_key ASC"))
}

func (c *componentRepository) ListImpactOccurrences(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, key string, pageInfo shared.PageInfo) (shared.Paged[dtos.GroupWithItems[dtos.ImpactOccurrence]], error) {
	matchesSQL := `WITH matches AS (` + vulnMatchesSQL("dependency_vulns.cve_id = @key") + `)`
	if strings.HasPrefix(key, "pkg:") {
		matchesSQL = sbomWalkSQL + `, matches AS (` + componentMatchesSQL("n.component_id = @key") + `)`
	}
	args := func(artifactIDs []uuid.UUID) map[string]any {
		return map[string]any{"artifactIDs": pq.Array(artifactIDs), "key": key}
	}
	db := c.GetDB(ctx, tx)
	rows := db.Raw(matchesSQL+`
	SELECT m.artifact_id, m.risk, art.artifact_name
	FROM matches m
	JOIN artifacts art ON art.id = m.artifact_id`, args(artifactIDs))
	return findGroupItemsPaged(rows, artifactGrouping(", MAX(risk) AS max_risk"), pageInfo, "max_risk DESC NULLS LAST, artifact_name ASC, group_key ASC", func(ids []string) ([]dtos.ImpactOccurrence, error) {
		var items []dtos.ImpactOccurrence
		err := db.Raw(matchesSQL+`, contacts AS (`+assetContactsSQL("SELECT asset_id FROM artifacts WHERE id IN (SELECT artifact_id FROM matches)")+`)
		SELECT m.artifact_id, m.component_purl, m.dependency_vuln_id, m.state,
			art.artifact_name, a.name AS asset_name, p.slug AS project_slug, a.slug AS asset_slug,
			av.name AS asset_version_name, av.slug AS asset_version_slug,
			ct.contact, ct.contact_description
		FROM matches m
		JOIN artifacts art ON art.id = m.artifact_id
		JOIN asset_versions av ON av.id = art.asset_version_id
		JOIN assets a ON a.id = art.asset_id
		JOIN projects p ON p.id = a.project_id
		LEFT JOIN contacts ct ON ct.asset_id = a.id
		ORDER BY m.risk DESC NULLS LAST, m.component_purl ASC`, args(utils.Map(ids, uuid.MustParse))).Scan(&items).Error
		return items, err
	}, func(occurrence dtos.ImpactOccurrence) string { return occurrence.ArtifactID.String() })
}
