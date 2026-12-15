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

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
)

const (
	// a rule a user created. The source of a rule from a VEX document is the url or file name of the document, the
	// one of a copied recommendation its dataset.
	AssetVEXRuleSourceManual = "manual"
)

// crowdsourced vexing of the instance, computed from the asset rules of all its assets. The exchange never lists it.
const CrowdsourcedVexingDataset = "crowdsourced-vexing"

// Never applied itself: it is recommended to the assets whose vulns it matches and copied into the rules of an asset
// once its confidence reaches the threshold of the asset. The confidence comes from the producer of the dataset, e.g.
// a reachability analysis, or from a vote. A statement without confidence is authoritative.
//
// Like an asset rule, either a path pattern, looked up by its vulnerability and purl, or a CEL expression, whose
// vulnerability is set when it only checks one.
type DatasetVEXRule struct {
	ID            string               `json:"id" gorm:"primaryKey"`
	Dataset       string               `json:"dataset" gorm:"type:text;not null"`
	Vulnerability *string              `json:"vulnerability" gorm:"type:text"`
	PathPattern   *schemas.PathPattern `json:"pathPattern" gorm:"type:text"`
	CELExpression *string              `json:"celExpression" gorm:"type:text"`
	schemas.PurlIndex

	Status          schemas.Status         `json:"status" gorm:"type:text;not null"`
	Justification   *schemas.Justification `json:"justification" gorm:"type:text"`
	ImpactStatement *string                `json:"impactStatement" gorm:"type:text"`
	ActionStatement *string                `json:"actionStatement" gorm:"type:text"`
	Timestamp       *time.Time             `json:"timestamp"`
	Confidence      *float64               `json:"confidence" gorm:"type:real"`

	UpdatedAt time.Time `json:"updatedAt"`
}

func (DatasetVEXRule) TableName() string {
	return "dataset_vex_rules"
}

func (r DatasetVEXRule) IsPathPattern() bool {
	return r.PathPattern != nil
}

// a CEL statement has no vulnerability, the one of the rule only narrows the vulns it is evaluated for
func (r DatasetVEXRule) Statement() schemas.VEXStatement {
	statement := schemas.VEXStatement{
		CELExpression:   r.CELExpression,
		Status:          r.Status,
		Justification:   r.Justification,
		ImpactStatement: r.ImpactStatement,
		ActionStatement: r.ActionStatement,
		Dataset:         &r.Dataset,
		Timestamp:       r.Timestamp,
		Confidence:      r.Confidence,
	}
	if r.IsPathPattern() {
		statement.Vulnerability = r.Vulnerability
		statement.PathPattern = *r.PathPattern
	}
	return statement
}
