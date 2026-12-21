// Copyright 2026 L3montree GmbH and the DevGuard Contributors.
// SPDX-License-Identifier: AGPL-3.0-or-later

package dtos

import "github.com/lib/pq"

const (
	GroupFlagExploited = "exploited"
	GroupFlagFixable   = "fixable"
)

type Group struct {
	Key string `json:"key" gorm:"column:group_key"`
	// the number of children on the next level, what the group pages over
	Total   int            `json:"total" gorm:"column:total"`
	MaxRisk *float64       `json:"maxRisk" gorm:"column:max_risk"`
	MaxCVSS *float64       `json:"maxCvss" gorm:"column:max_cvss"`
	Flags   pq.StringArray `json:"flags" gorm:"column:flags;type:text[]"`
}

type GroupWithItems[T any] struct {
	Group
	Items []T `json:"items"`
}

func MapGroupItems[T any, D any](groups []GroupWithItems[T], f func(T) D) []GroupWithItems[D] {
	mapped := make([]GroupWithItems[D], 0, len(groups))
	for _, group := range groups {
		items := make([]D, 0, len(group.Items))
		for _, item := range group.Items {
			items = append(items, f(item))
		}
		mapped = append(mapped, GroupWithItems[D]{Group: group.Group, Items: items})
	}
	return mapped
}
