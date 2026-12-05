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

package models

import (
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

// Path pattern rules are looked up by vulnerability and purl, a CEL rule has to be evaluated against every
// vulnerability. So every rule that can be a path pattern is stored as one.

const (
	// a rule a user created, the source of a rule from a VEX document is the url or file name of the document
	AssetVEXRuleSourceManual = "manual"
	// a crowdsourced recommendation a user accepted
	AssetVEXRuleSourceExchange = "exchange"
)

// AssetPathPatternVEXRule is user data: created by a user, imported from a VEX document of the asset or copied
// from an accepted recommendation. The exchange never changes it.
type AssetPathPatternVEXRule struct {
	ID          string    `json:"id" gorm:"primaryKey"`
	AssetID     uuid.UUID `json:"assetId" gorm:"type:uuid;not null"`
	Asset       Asset     `json:"-" gorm:"foreignKey:AssetID;references:ID;constraint:OnDelete:CASCADE;"`
	CreatedByID string    `json:"createdById" gorm:"type:text;not null"`
	Enabled     bool      `json:"enabled" gorm:"default:true;not null"`
	Source      string    `json:"source" gorm:"type:text;not null"`

	schemas.PurlIndex
	schemas.PathPatternVEXStatement

	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func (AssetPathPatternVEXRule) TableName() string {
	return "asset_path_pattern_vex_rules"
}

// Applied directly when the confidence reaches the threshold of the asset, otherwise only suggested. The confidence
// comes from the producer of the dataset, e.g. a reachability analysis, or from the vote in the dataset crowdsourced.
// A statement without confidence is authoritative. The dataset column is always set.
type ExchangePathPatternVEXRule struct {
	ID string `json:"id" gorm:"primaryKey"`

	schemas.PurlIndex
	schemas.PathPatternVEXStatement

	UpdatedAt time.Time `json:"updatedAt"`
}

func (ExchangePathPatternVEXRule) TableName() string {
	return "exchange_path_pattern_vex_rules"
}

// applied like ExchangePathPatternVEXRule
type ExchangeCELVEXRule struct {
	ID      string `json:"id" gorm:"primaryKey"`
	Dataset string `json:"dataset" gorm:"type:text;not null"`
	// set when the expression only applies to one vulnerability, so the rule is only evaluated for it
	Vulnerability *string `json:"vulnerability" gorm:"type:text"`

	schemas.CELVEXStatement

	UpdatedAt time.Time `json:"updatedAt"`
}

func (ExchangeCELVEXRule) TableName() string {
	return "exchange_cel_vex_rules"
}
