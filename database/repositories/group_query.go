// Copyright 2026 L3montree GmbH and the DevGuard Contributors.
// SPDX-License-Identifier: AGPL-3.0-or-later

package repositories

import (
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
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
