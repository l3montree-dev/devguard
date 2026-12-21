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
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/dtos"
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

func componentOccurrenceMatchesSQL(artifactIDs []uuid.UUID, search, packageName string) (string, []any) {
	args := []any{pq.Array(artifactIDs)}

	// omit the LIKE if we have no search string
	filter := ""
	if search != "" {
		filter += "AND LOWER(n.component_id) LIKE LOWER(?) "
		args = append(args, "%"+search+"%")
	}
	if packageName != "" {
		filter += "AND n.component_id = ? "
		args = append(args, packageName)
	}

	// Walk every SBOM of the artifacts in scope, carrying only hashes. Stepping to
	// the child hash rather than the parent's is what reaches leaves: a leaf has
	// no outgoing edge, so it never appears as a subtree_hash. It also drops the
	// root, which is the artifact rather than one of its dependencies.
	//
	// Keyed by root hash, not by asset version and artifact: identical trees
	// share one root hash, so walking per sboms row re-expands the same subtree
	// once per row. project_sboms is joined back afterwards.
	return `
		WITH RECURSIVE project_sboms AS (
			SELECT DISTINCT s.asset_id, ar.asset_version_id, av.name AS asset_version_name, ar.artifact_name, s.root_subtree_hash
			FROM sboms s
			JOIN artifacts ar ON ar.id = s.artifact_id
			JOIN asset_versions av ON av.id = ar.asset_version_id
			WHERE s.artifact_id = ANY (?)
		), roots AS (
			SELECT DISTINCT root_subtree_hash FROM project_sboms
		), walk AS (
			SELECT r.root_subtree_hash AS root_hash,
			       e.direct_dependency_subtree_hash AS node_hash
			FROM roots r
			JOIN sbom_merkle_edges e ON e.subtree_hash = r.root_subtree_hash
		UNION
			SELECT w.root_hash, e.direct_dependency_subtree_hash
			FROM walk w
			JOIN sbom_merkle_edges e ON e.subtree_hash = w.node_hash
		), matches AS (
			SELECT DISTINCT ps.asset_id, ps.asset_version_id, ps.asset_version_name, ps.artifact_name, n.component_id
			FROM walk w
			JOIN sbom_merkle_nodes n ON n.node_hash = w.node_hash
			JOIN project_sboms ps ON ps.root_subtree_hash = w.root_hash
			WHERE n.component_id LIKE 'pkg:%' ` + filter + `
		)`, args
}

func pageLimitOffset(pageInfo shared.PageInfo) (int, int) {
	if pageInfo.PageSize <= 0 {
		return -1, 0
	}
	return pageInfo.PageSize, (max(pageInfo.Page, 1) - 1) * pageInfo.PageSize
}

func (c *componentRepository) SearchComponentPackagesByArtifacts(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[dtos.Group], error) {
	db := c.GetDB(ctx, tx)
	matches, args := componentOccurrenceMatchesSQL(artifactIDs, strings.TrimSpace(search), "")
	limit, offset := pageLimitOffset(pageInfo)
	order := searchOrder(sort, map[string]string{
		"key":   "group_key",
		"total": "total",
	}, "group_key ASC")

	var rows []struct {
		dtos.Group
		TotalCount int64
	}
	if err := db.Raw(matches+`
		SELECT component_id AS group_key, COUNT(*) AS total, COUNT(*) OVER () AS total_count
		FROM matches
		GROUP BY component_id
		ORDER BY `+order+`
		LIMIT NULLIF(?, -1) OFFSET ?`, append(args, limit, offset)...).Scan(&rows).Error; err != nil {
		return shared.Paged[dtos.Group]{}, err
	}

	groups := make([]dtos.Group, 0, len(rows))
	var total int64
	for _, row := range rows {
		groups = append(groups, row.Group)
		total = row.TotalCount
	}
	if len(rows) == 0 && offset > 0 {
		if err := db.Raw(matches+`SELECT COUNT(DISTINCT component_id) FROM matches`, args...).Scan(&total).Error; err != nil {
			return shared.Paged[dtos.Group]{}, err
		}
	}
	return shared.NewPaged(pageInfo, total, groups), nil
}

func (c *componentRepository) SearchComponentOccurrencesByArtifacts(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, packageName string, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[models.ComponentOccurrence], error) {
	occurrences := []models.ComponentOccurrence{}
	db := c.GetDB(ctx, tx)
	matches, args := componentOccurrenceMatchesSQL(artifactIDs, strings.TrimSpace(search), packageName)

	limit, offset := pageLimitOffset(pageInfo)

	type rowWithCount struct {
		models.ComponentOccurrence
		TotalCount int64
	}
	var rows []rowWithCount

	order := searchOrder(sort, map[string]string{
		"dependencyPurl": "component_id",
		"artifactName":   "artifact_name",
		"contact":        "contact",
	}, "component_id ASC, asset_version_name ASC, artifact_name ASC, asset_id ASC")

	if err := db.Raw(matches+`
        , contacts AS (`+assetContactsSQL("SELECT asset_id FROM matches")+`
        ), page AS (
            SELECT *, COUNT(*) OVER () AS total_count, ROW_NUMBER() OVER (ORDER BY `+order+`) AS position
            FROM matches
            LEFT JOIN contacts USING (asset_id)
            ORDER BY position
            LIMIT NULLIF(?, -1) OFFSET ?
        )
        SELECT
            projects.id AS project_id,
            projects.name AS project_name,
            projects.slug AS project_slug,
            assets.id AS asset_id,
            assets.name AS asset_name,
            assets.slug AS asset_slug,
            page.asset_version_name AS asset_version_name,
            asset_versions.slug AS asset_version_slug,
            page.component_id AS dependency_id,
            page.artifact_name AS artifact_name,
            page.asset_version_name AS artifact_asset_version_name,
            page.contact,
            page.contact_description,
            page.total_count
        FROM page
        JOIN assets ON page.asset_id = assets.id
        JOIN projects ON assets.project_id = projects.id
        JOIN asset_versions ON asset_versions.id = page.asset_version_id
        ORDER BY page.position`,
		append(args, limit, offset)...,
	).Scan(&rows).Error; err != nil {
		return shared.Paged[models.ComponentOccurrence]{}, err
	}
	var total int64
	if len(rows) > 0 {
		total = rows[0].TotalCount
		for _, r := range rows {
			occurrences = append(occurrences, r.ComponentOccurrence)
		}
	} else if offset > 0 {
		if err := db.Raw(matches+`SELECT COUNT(*) FROM matches`, args...).Scan(&total).Error; err != nil {
			return shared.Paged[models.ComponentOccurrence]{}, err
		}
	}

	return shared.NewPaged(pageInfo, total, occurrences), nil
}
