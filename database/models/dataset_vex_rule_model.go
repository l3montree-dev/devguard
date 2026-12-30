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
	"cmp"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/utils"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	// a rule a user created. Every other rule is copied from a dataset and its source is the dataset, for a VEX
	// document of the asset its url or origin.
	AssetVEXRuleSourceManual = "manual"
)

// A copy of an instance dataset only echoes the dataset, it neither votes in crowdsourced vexing nor is submitted to
// the exchange. A copy of a VEX document of the asset is a statement of the asset like a manual rule.
const AssetOwnVEXRuleCondition = `(asset_vex_rules.was_recommended = false OR EXISTS (
	SELECT 1 FROM dataset_vex_rules d WHERE d.asset_id = asset_vex_rules.asset_id AND d.dataset = asset_vex_rules.vex_source))`

// crowdsourced vexing of the instance, computed from the asset rules of all its assets. The exchange never lists it.
const CrowdsourcedVexingDataset = "crowdsourced-vexing"

// Never applied itself: it is recommended to the assets whose vulns it matches and copied into the rules of an asset
// once its confidence reaches the threshold of the asset. The confidence comes from the producer of the dataset, e.g.
// a reachability analysis, or from a vote. A statement without confidence is authoritative.
//
// Like an asset rule, either a path pattern, looked up by its vulnerability and purl, or a CEL expression, whose
// vulnerability is set when it only checks one.
type DatasetVEXRule struct {
	ID      string `json:"id" gorm:"primaryKey"`
	Dataset string `json:"dataset" gorm:"type:text;not null"`
	// The level of the rule: no id for the instance, the organization alone, organization and project, or all three for
	// a VEX document of the asset, uploaded or upstream.
	OrganizationID *uuid.UUID `json:"organizationId" gorm:"type:uuid"`
	ProjectID      *uuid.UUID `json:"projectId" gorm:"type:uuid"`
	AssetID        *uuid.UUID `json:"assetId" gorm:"type:uuid"`

	Vulnerability *string              `json:"vulnerability" gorm:"type:text"`
	PathPattern   *schemas.PathPattern `json:"pathPattern" gorm:"type:text"`
	StatedPackage string               `gorm:"type:text;not null"`
	CELExpression *string              `json:"celExpression" gorm:"type:text"`
	schemas.PurlIndex

	Status          schemas.Status         `json:"status" gorm:"type:text;not null"`
	Justification   *schemas.Justification `json:"justification" gorm:"type:text"`
	ImpactStatement *string                `json:"impactStatement" gorm:"type:text"`
	ActionStatement *string                `json:"actionStatement" gorm:"type:text"`
	Timestamp       *time.Time             `json:"timestamp"`
	Confidence      *float64               `json:"confidence" gorm:"type:real"`

	// the recommendation daemon only evaluates changed rules again, write rules with UpsertChangedDatasetVEXRules
	UpdatedAt time.Time `json:"updatedAt"`
}

// ownerIDs are the ones of an asset, see FindDatasetRuleOwners.
func (r DatasetVEXRule) AppliesTo(ownerIDs []uuid.UUID) bool {
	owner := cmp.Or(r.AssetID, r.ProjectID, r.OrganizationID)
	return owner == nil || slices.Contains(ownerIDs, *owner)
}

// Every sync writes all rules of a dataset again, an unchanged one has to keep its updated_at.
var UpsertChangedDatasetVEXRules = clause.OnConflict{
	Columns:   []clause.Column{{Name: "id"}},
	UpdateAll: true,
	Where: clause.Where{Exprs: []clause.Expression{
		clause.Expr{SQL: "to_jsonb(dataset_vex_rules) - 'updated_at' IS DISTINCT FROM to_jsonb(excluded) - 'updated_at'"},
	}},
}

func (DatasetVEXRule) TableName() string {
	return "dataset_vex_rules"
}

// keep this hook: every write has to set the stated package, all frontend views group and order the rules by it
func (r *DatasetVEXRule) BeforeSave(*gorm.DB) error {
	r.StatedPackage = utils.OrDefault(r.PathPattern, nil).StatedPackage()
	return nil
}

func (r DatasetVEXRule) IsPathPattern() bool {
	return r.PathPattern != nil
}

func (r DatasetVEXRule) VulnerabilityName() string {
	return utils.SafeDereference(r.Vulnerability)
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
