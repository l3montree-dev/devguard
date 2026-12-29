// Copyright 2026 L3montree GmbH and the DevGuard Contributors.
// SPDX-License-Identifier: AGPL-3.0-or-later

package repositories

import (
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/lib/pq"
	"gorm.io/gorm"
)

// The expressions are evaluated on the columns of the rows, so they have to be unqualified.
type grouping struct {
	key   string
	total string
	// optional SELECT list aliased after the other gorm columns of dtos.Group
	extra string
}

// nosemgrep: repo-method-missing-ctx, repo-method-missing-ctx-empty-params -- pure string builder; no DB access
func (g grouping) selectSQL() string {
	sql := g.key + " AS group_key, " + g.total + " AS total"
	if g.extra != "" {
		sql += ", " + g.extra
	}
	return sql
}

// The order may reference group_key, total and the extra aliases, the groups
// are sorted in a subquery around the GROUP BY.
func findGroupsPaged(rows *gorm.DB, by grouping, pageInfo shared.PageInfo, order string) (shared.Paged[dtos.Group], error) {
	db := rows.Session(&gorm.Session{NewDB: true})
	groups := func() *gorm.DB {
		return db.Table("(?) AS paged_groups", db.Table("(?) AS grouped_rows", rows).
			Select(by.selectSQL()).
			Group(by.key))
	}

	var total int64
	if err := groups().Count(&total).Error; err != nil {
		return shared.Paged[dtos.Group]{}, err
	}
	data := []dtos.Group{}
	if err := pageInfo.ApplyOnDB(groups().Order(order)).Scan(&data).Error; err != nil {
		return shared.Paged[dtos.Group]{}, err
	}
	return shared.NewPaged(pageInfo, total, data), nil
}

// Paged by group rather than by item, so a group is never split across pages.
// loadItems receives the keys of the page and has to return the items ordered
// as they are listed inside a group.
func findGroupItemsPaged[T any](rows *gorm.DB, by grouping, pageInfo shared.PageInfo, order string, loadItems func(keys []string) ([]T, error), keyOf func(T) string) (shared.Paged[dtos.GroupWithItems[T]], error) {
	groups, err := findGroupsPaged(rows, by, pageInfo, order)
	if err != nil {
		return shared.Paged[dtos.GroupWithItems[T]]{}, err
	}

	itemsByKey := make(map[string][]T, len(groups.Data))
	if len(groups.Data) > 0 {
		items, err := loadItems(utils.Map(groups.Data, func(group dtos.Group) string { return group.Key }))
		if err != nil {
			return shared.Paged[dtos.GroupWithItems[T]]{}, err
		}
		for _, item := range items {
			itemsByKey[keyOf(item)] = append(itemsByKey[keyOf(item)], item)
		}
	}

	data := make([]dtos.GroupWithItems[T], 0, len(groups.Data))
	for _, group := range groups.Data {
		items := itemsByKey[group.Key]
		if items == nil {
			items = []T{}
		}
		data = append(data, dtos.GroupWithItems[T]{Group: group, Items: items})
	}
	return shared.NewPaged(pageInfo, groups.Total, data), nil
}

// Builds the query of the rows a tree is made of, for the given artifacts only. A row has
// to select the ids, names and slugs of its artifact, asset version, asset and project.
type artifactRows func(artifactIDs []uuid.UUID) *gorm.DB

func filterArtifactsBelowProject(db *gorm.DB, artifactIDs []uuid.UUID, projectID uuid.UUID) ([]uuid.UUID, error) {
	filtered := []uuid.UUID{}
	err := db.Raw(`
	WITH RECURSIVE descendants AS (
		SELECT id FROM projects WHERE id = @projectID
		UNION ALL
		SELECT child.id FROM descendants parent JOIN projects child ON child.parent_id = parent.id
	)
	SELECT art.id
	FROM artifacts art
	JOIN assets a ON a.id = art.asset_id
	WHERE art.id = ANY (@artifactIDs)
	AND a.project_id IN (SELECT id FROM descendants)`,
		map[string]any{"projectID": projectID, "artifactIDs": pq.Array(artifactIDs)}).Scan(&filtered).Error
	return filtered, err
}

// The asset is given by its path, as slugs are only unique per project.
func filterArtifactsOfAsset(db *gorm.DB, artifactIDs []uuid.UUID, assetPath string) ([]uuid.UUID, error) {
	filtered := []uuid.UUID{}
	err := db.Raw(`
	SELECT art.id
	FROM artifacts art
	JOIN assets a ON a.id = art.asset_id
	JOIN projects p ON p.id = a.project_id
	WHERE art.id = ANY (@artifactIDs)
	AND p.slug || '/' || a.slug = @assetPath`,
		map[string]any{"assetPath": assetPath, "artifactIDs": pq.Array(artifactIDs)}).Scan(&filtered).Error
	return filtered, err
}

func findProjectTreeLevel[T any](db *gorm.DB, artifactIDs []uuid.UUID, parentID *uuid.UUID, rows artifactRows, aggregates string, pageInfo shared.PageInfo, order string) (shared.Paged[T], error) {
	// the rows are expensive to query, so the artifacts are filtered before instead of the rows afterwards
	if parentID != nil {
		var err error
		artifactIDs, err = filterArtifactsBelowProject(db, artifactIDs, *parentID)
		if err != nil {
			return shared.Paged[T]{}, err
		}
	}
	nodes := db.Raw(`
	WITH RECURSIVE tree_rows AS (
		@rows
	), project_chain AS (
		-- every project with rows together with all of its ancestors
		SELECT DISTINCT project_id AS leaf_id, project_id AS id FROM tree_rows
		UNION ALL
		SELECT child.leaf_id, p.parent_id
		FROM project_chain child
		JOIN projects p ON p.id = child.id
		WHERE p.parent_id IS NOT NULL
	), node_rows AS (
		-- a sub project of the parent gets the rows of everything nested in it
		SELECT 'project' AS node_type, p.id AS node_id, p.name AS node_name, p.slug AS node_slug, p.slug AS node_project_slug, tr.*
		FROM tree_rows tr
		JOIN project_chain pc ON pc.leaf_id = tr.project_id
		JOIN projects p ON p.id = pc.id
		WHERE p.parent_id IS NOT DISTINCT FROM CAST(@parentID AS uuid)
		UNION ALL
		-- an asset of the parent gets its own rows
		SELECT 'asset', tr.asset_id, tr.asset_name, tr.asset_slug, tr.project_slug, tr.*
		FROM tree_rows tr
		WHERE tr.project_id = CAST(@parentID AS uuid)
	)
	SELECT
		node_type AS type,
		node_id AS id,
		node_name AS name,
		node_slug AS slug,
		node_project_slug AS project_slug,
		COUNT(DISTINCT asset_id) AS num_assets,
		COUNT(DISTINCT (asset_id, asset_version_slug)) AS num_asset_versions,
		@aggregates
	FROM node_rows
	GROUP BY node_type, node_id, node_name, node_slug, node_project_slug`, map[string]any{
		"rows":       rows(artifactIDs),
		"parentID":   parentID,
		"aggregates": gorm.Expr(aggregates),
	})

	return findPaged[T](db.Table("(?) AS nodes", nodes), pageInfo, order)
}

func findAssetVersionsPaged[T any](db *gorm.DB, artifactIDs []uuid.UUID, assetPath string, rows artifactRows, extra string, pageInfo shared.PageInfo, order, itemOrder string, slugOf func(T) string) (shared.Paged[dtos.GroupWithItems[T]], error) {
	artifactIDs, err := filterArtifactsOfAsset(db, artifactIDs, assetPath)
	if err != nil {
		return shared.Paged[dtos.GroupWithItems[T]]{}, err
	}
	return findGroupItemsPaged(rows(artifactIDs), grouping{
		key:   "asset_version_slug",
		total: "COUNT(DISTINCT artifact_id)",
		extra: extra,
	}, pageInfo, order, func(slugs []string) ([]T, error) {
		var items []T
		err := rows(artifactIDs).Where("asset_version_slug = ANY (?)", pq.Array(slugs)).Order(itemOrder).Find(&items).Error
		return items, err
	}, slugOf)
}
