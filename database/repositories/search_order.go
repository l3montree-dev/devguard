// Copyright 2026 L3montree GmbH and the DevGuard Contributors.
// SPDX-License-Identifier: 	AGPL-3.0-or-later

package repositories

import "github.com/l3montree-dev/devguard/shared"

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
