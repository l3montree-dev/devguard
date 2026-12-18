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

package dtos

import (
	"time"

	"github.com/google/uuid"
)

type VEXRule struct {
	// Primary key
	ID string `json:"id"`

	// Composite key components
	AssetID   uuid.UUID `json:"assetId"`
	CVEID     string    `json:"cveId"`
	VexSource string    `json:"vexSource"`

	// Rule data
	Title                   string                      `json:"title"`
	Justification           string                      `json:"justification"`
	MechanicalJustification MechanicalJustificationType `json:"mechanicalJustification"`
	EventType               VulnEventType               `json:"eventType"`
	PathPattern             []string                    `json:"pathPattern"`
	CELExpression           string                      `json:"celExpression"`
	CreatedByID             string                      `json:"createdById"`
	CreatedAt               string                      `json:"createdAt"`
	RecommendedRule         bool                        `json:"recommendedRule"`
	// pathPattern or cel, a path pattern rule also carries its pathPattern. The cveId is empty for a CEL rule checking
	// more than a single vulnerability
	Type string `json:"type"`

	// Metrics
	AppliesToAmountOfDependencyVulns int `json:"appliesToAmountOfDependencyVulns"`
}

type AcceptVEXRuleRecommendationsRequest struct {
	RecommendationIDs         []string `json:"recommendationIds" validate:"max=1000,dive,max=256"`
	Packages                  []string `json:"packages" validate:"max=1000,dive,max=1024"`
	ExcludedRecommendationIDs []string `json:"excludedRecommendationIds" validate:"max=1000,dive,max=256"`
}

type AcceptVEXRuleRecommendationsResponse struct {
	CreatedRules int `json:"createdRules"`
}

type VEXRulePackage struct {
	PackageName string `json:"packageName"`
	RuleCount   int    `json:"ruleCount"`
	VulnCount   int    `json:"vulnCount"`
}

type VEXRulesByVulnerability[T any] struct {
	Vulnerability string `json:"vulnerability"`
	Rules         []T    `json:"rules"`
}

// VexRuleRecommendationType identifies how a recommendation was derived,
// since that determines which of its fields (Confidence/votes) are meaningful.
type VexRuleRecommendationType string

const (
	// VexRuleRecommendationTypeSession: taken directly from a matching rule on
	// an asset the requesting user already has access to.
	VexRuleRecommendationTypeSession VexRuleRecommendationType = "session"
	// VexRuleRecommendationTypeCrowdsourced: derived from voting across every
	// matching asset-owned VEX rule.
	VexRuleRecommendationTypeCrowdsourced VexRuleRecommendationType = "crowdsourced"
	// VexRuleRecommendationTypeUpstream: matched a trusted upstream VEX rule;
	// always fully confident and has no votes.
	VexRuleRecommendationTypeUpstream VexRuleRecommendationType = "upstream"
)

type VexRuleRecommendation struct {
	// empty for session recommendations, those are no stored recommendations and cannot be accepted
	ID                      string                      `json:"id,omitempty"`
	Title                   string                      `json:"title"`
	CELExpression           string                      `json:"celExpression"`
	Justification           string                      `json:"justification"`
	MechanicalJustification MechanicalJustificationType `json:"mechanicalJustification"`
	EventType               VulnEventType               `json:"eventType"`
	Type                    VexRuleRecommendationType   `json:"type"`
	Source                  string                      `json:"source,omitempty"`
	Confidence              float64                     `json:"confidence"`
	VerifiedVotes           int                         `json:"verifiedVotes"`
	TotalVotes              int                         `json:"totalVotes"`

	// ProjectSlug/OriginAssetSlug are set when this recommendation was
	// taken directly from a rule on an asset the requesting user already has
	// access to, rather than from the crowd-voted recommendation across
	// every matching rule. Lets the frontend link to that project/asset.
	ProjectSlug             *string `json:"projectSlug,omitempty"`
	AssetSlug               *string `json:"assetSlug,omitempty"`
	AssetSignature          int64   `json:"assetSignature,omitempty,string"`
	DependencyVulnSignature int64   `json:"dependencyVulnSignature,omitempty,string"`
}

type TestVEXRulesRequest struct {
	CelExpression []string      `json:"celExpression" validate:"required,max=100,dive,max=4000"`
	EventType     VulnEventType `json:"eventType" validate:"required,oneof=accepted falsePositive reopened comment"`
}
type CreateVEXRuleRequest struct {
	Title                   string                      `json:"title" validate:"max=256"`
	Justification           string                      `json:"justification" validate:"required,max=4000"`
	MechanicalJustification MechanicalJustificationType `json:"mechanicalJustification"`
	CELExpression           string                      `json:"celExpression" validate:"required,max=4000"`
	EventType               VulnEventType               `json:"eventType" validate:"required,oneof=accepted falsePositive reopened comment"`
}

type VEXDatasetKind string

const (
	VEXDatasetKindURL    VEXDatasetKind = "url"
	VEXDatasetKindUpload VEXDatasetKind = "upload"
	// not scoped to an asset, e.g. synced from the exploitability exchange
	VEXDatasetKindInstance VEXDatasetKind = "instance"
)

type VEXDataset struct {
	Name      string         `json:"name"`
	Kind      VEXDatasetKind `json:"kind" enums:"url,upload,instance"`
	RuleCount int64          `json:"ruleCount"`
	// nil for an upstream URL that never yielded a rule
	UpdatedAt *time.Time `json:"updatedAt"`
	// only set for kind url
	Type     *ExternalReferenceType `json:"type,omitempty"`
	Error    *string                `json:"error,omitempty"`
	Products []string               `json:"products,omitempty" gorm:"serializer:json"`
}

// a dataset rule in the shape of an asset rule, without confidence it is authoritative
type DatasetVEXRule struct {
	VEXRule
	Confidence *float64 `json:"confidence"`
}

// the rules of an asset copied from one dataset, an instance dataset or a VEX document of the asset
type VEXRuleSource struct {
	VexSource   string    `json:"vexSource"`
	Recommended bool      `json:"recommended"`
	RuleCount   int64     `json:"ruleCount"`
	UpdatedAt   time.Time `json:"updatedAt"`
}
