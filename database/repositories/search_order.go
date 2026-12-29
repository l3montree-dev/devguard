// Copyright 2026 L3montree GmbH and the DevGuard Contributors.
// SPDX-License-Identifier: 	AGPL-3.0-or-later

package repositories

import (
	"database/sql"
	"strings"

	"github.com/l3montree-dev/devguard/shared"
	"gorm.io/gorm"
)

func searchOrder(sort []shared.SortQuery, columns map[string]string, defaultOrder string) string {
	for _, s := range sort {
		column, ok := columns[s.Field]
		if !ok {
			continue
		}
		direction := "ASC"
		if s.Operator == "desc" {
			direction = "DESC"
		}
		return column + " " + direction + " NULLS LAST, " + defaultOrder
	}
	return defaultOrder
}

func searchSubquery(db *gorm.DB, query *gorm.DB, search string, columns ...string) *gorm.DB {
	subquery := db.Table("(?) AS sub", query)
	if search == "" {
		return subquery
	}
	conditions := make([]string, 0, len(columns))
	for _, column := range columns {
		conditions = append(conditions, column+" ILIKE @search")
	}
	return subquery.Where(strings.Join(conditions, " OR "), sql.Named("search", "%"+search+"%"))
}

func findPaged[T any](query *gorm.DB, pageInfo shared.PageInfo, order string) (shared.Paged[T], error) {
	query = query.Session(&gorm.Session{})
	var rows []struct {
		Item       T `gorm:"embedded"`
		PagedTotal int64
	}
	if err := pageInfo.ApplyOnDB(query).Select("*, COUNT(*) OVER () AS paged_total").Order(order).Find(&rows).Error; err != nil {
		return shared.Paged[T]{}, err
	}
	items := make([]T, 0, len(rows))
	for _, row := range rows {
		items = append(items, row.Item)
	}
	var total int64
	if len(rows) > 0 {
		total = rows[0].PagedTotal
	} else if pageInfo.Page > 1 {
		// a page past the end has no row carrying the total
		if err := query.Count(&total).Error; err != nil {
			return shared.Paged[T]{}, err
		}
	}
	return shared.NewPaged(pageInfo, total, items), nil
}
