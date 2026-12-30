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
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/normalize"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/utils"
	"gorm.io/gorm"
)

// A rule is either a CEL expression or a path pattern, never both. A rule that can be a path pattern is stored as one: it
// is looked up by its vulnerability and the purl of a vuln, then matched by suffix, which needs the artifacts of a vuln
// only when its first element may be one. A CEL rule has to be evaluated against every vuln.
type VEXRule struct {
	ID        string `json:"id" gorm:"primaryKey;not null;"`
	VexSource string `json:"vexSource" gorm:"type:text;not null;index:,composite:vex_composite_key"`

	Title                   string                           `json:"title" gorm:"type:text;not null"`
	Justification           string                           `json:"justification" gorm:"type:text;not null"`
	MechanicalJustification dtos.MechanicalJustificationType `json:"mechanicalJustification" gorm:"type:text;"`
	EventType               dtos.VulnEventType               `json:"eventType" gorm:"type:text;not null;"`

	CELExpression *string `json:"celExpression" gorm:"type:text;"`
	// a CEL rule checking a single vulnerability is only evaluated for its vulns
	Vulnerability *string              `json:"vulnerability" gorm:"type:text;index"`
	PathPattern   *schemas.PathPattern `json:"pathPattern" gorm:"type:text"`
	StatedPackage string               `gorm:"type:text;not null"`
	// the purl index of schemas.PurlIndex, nil for a CEL rule and for the pattern [*]
	Ecosystem          *string `gorm:"type:text"`
	PurlWithoutVersion *string `gorm:"type:text"`
	Version            *string `gorm:"type:text"`

	CreatedAt time.Time `json:"createdAt" gorm:"not null;default:now();"`

	// a rule of a VEX document has no asset until it is stored for one
	AssetID     uuid.UUID `json:"assetId" gorm:"type:uuid;not null;index:,composite:vex_composite_key"`
	Asset       Asset     `json:"asset" gorm:"foreignKey:AssetID;references:ID;constraint:OnDelete:CASCADE;"`
	CreatedByID string    `json:"createdById" gorm:"type:text;not null"`

	// A copy of a dataset rule is user data, only the user changes or deletes it. A deleted one is copied again while
	// it reaches the threshold.
	WasRecommended bool `json:"recommendedRule" gorm:"default:false;not null;"`
	// a copy outlives its dataset and has none afterwards
	DatasetID *uuid.UUID `json:"datasetId" gorm:"type:uuid"`
}

func (VEXRule) TableName() string {
	return "asset_vex_rules"
}

// keep this hook: every write has to set the stated package, all frontend views group and order the rules by it
func (r *VEXRule) BeforeSave(*gorm.DB) error {
	r.StatedPackage = utils.OrDefault(r.PathPattern, nil).StatedPackage()
	return nil
}

func (r VEXRule) IsPathPattern() bool {
	return r.PathPattern != nil
}

func (r VEXRule) VulnerabilityName() string {
	return utils.SafeDereference(r.Vulnerability)
}

// what the rule matches, rules of different assets with the same matcher make the same statement
func (r VEXRule) Matcher() string {
	if r.PathPattern == nil {
		return utils.SafeDereference(r.CELExpression)
	}
	pathPattern, _ := r.PathPattern.Value()
	return fmt.Sprintf("path_pattern/%s/%s", utils.SafeDereference(r.Vulnerability), pathPattern)
}

// A changed rule is a new rule, so a sync replaces its row by comparing ids. Hashed twice, the ids of existing rules
// were calculated like this.
func (r *VEXRule) EnsureID() {
	content := utils.HashString(fmt.Sprintf("%s/%s/%s/%s/%s/%s", r.Matcher(), r.VexSource, r.Title, r.Justification, r.MechanicalJustification, r.EventType))
	r.ID = utils.HashString(fmt.Sprintf("%s/%s", r.AssetID.String(), content))
}

// a path pattern rule keeps its vulnerability
func (r *VEXRule) SetVulnerabilityFromCELExpression() {
	if r.CELExpression == nil {
		return
	}
	r.Vulnerability = normalize.VulnerabilityOfCELExpression(*r.CELExpression)
}

func (r *VEXRule) SetPurlIndex(pathPattern schemas.PathPattern) {
	purlIndex, ok := schemas.NewPurlIndex(pathPattern)
	if !ok {
		r.Ecosystem, r.PurlWithoutVersion, r.Version = nil, nil, nil
		return
	}
	r.Ecosystem = &purlIndex.Ecosystem
	r.PurlWithoutVersion = &purlIndex.PurlWithoutVersion
	r.Version = &purlIndex.Version
}

// A dataset rule matching a vuln of the asset. Accepting it copies the rule into the asset rules, only those change
// the state of a vuln.
type VEXRuleRecommendation struct {
	ID                      string    `json:"id" gorm:"primaryKey"`
	AssetID                 uuid.UUID `json:"assetId" gorm:"type:uuid;not null"`
	DependencyVulnID        uuid.UUID `json:"dependencyVulnerabilityId" gorm:"type:uuid;not null"`
	DependencyVulnSignature int64     `json:"dependencyVulnSignature" gorm:"type:bigint;not null"`

	// nil on the rows of a session rule the recommendation query adds
	DatasetVEXRuleID *string         `json:"datasetVexRuleId" gorm:"type:text"`
	DatasetVEXRule   *DatasetVEXRule `json:"datasetVexRule,omitempty" gorm:"foreignKey:DatasetVEXRuleID;references:ID"`
	// the one of the dataset rule, without confidence it is authoritative
	Confidence *float64 `json:"confidence"`

	// only set on the rows of a session rule the recommendation query adds, never stored
	VEXRuleID *string `json:"vexRuleId" gorm:"->;column:vex_rule_id;type:text"`
	VEXRule   VEXRule `json:"vexRule" gorm:"foreignKey:VEXRuleID;references:ID"`
}

func (VEXRuleRecommendation) TableName() string {
	return "vex_rule_recommendations"
}

func (r VEXRuleRecommendation) VulnerabilityName() string {
	if r.DatasetVEXRule != nil {
		return r.DatasetVEXRule.VulnerabilityName()
	}
	return r.VEXRule.VulnerabilityName()
}
