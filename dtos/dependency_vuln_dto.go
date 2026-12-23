// Copyright (C) 2024 Tim Bastin, l3montree GmbH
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

	"gorm.io/datatypes"
)

const ScoringMethodDevGuard = "DevGuard"

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type Relationship struct {
	RelationshipType string `json:"relationshipType"`
	TargetCVE        string `json:"targetCve"`
}

type CVE struct {
	CVE                   string              `json:"cve"`
	CreatedAt             time.Time           `json:"createdAt"`
	UpdatedAt             time.Time           `json:"updatedAt"`
	DatePublished         time.Time           `json:"datePublished"`
	DateLastModified      time.Time           `json:"dateLastModified"`
	Description           string              `json:"description"`
	CVSS                  float32             `json:"cvss"`
	References            string              `json:"references"`
	CISAExploitAdd        *datatypes.Date     `json:"cisaExploitAdd" swaggertype:"string" format:"date"`
	CISAActionDue         *datatypes.Date     `json:"cisaActionDue" swaggertype:"string" format:"date"`
	CISARequiredAction    *string             `json:"cisaRequiredAction"`
	CISAVulnerabilityName *string             `json:"cisaVulnerabilityName"`
	EPSS                  *float64            `json:"epss"`
	Percentile            *float32            `json:"percentile"`
	Vector                string              `json:"vector"`
	Risk                  RiskMetrics         `json:"risk"`
	Exploits              []Exploit           `json:"exploits"`
	Relationships         []Relationship      `json:"relationships"`
	EUVDExploitAdd        *datatypes.Date     `json:"euvdExploitAdd" format:"date"`
	AffectedComponents    []AffectedComponent `json:"affectedComponents"`
	Withdrawn             *datatypes.Date     `json:"withdrawn"`
	CWEs                  []string            `json:"cwes"`
}

type VulnState string

const (
	VulnStateOpen              VulnState = "open"
	VulnStateFixed             VulnState = "fixed"         // we did not find the dependencyVuln anymore in the last scan!
	VulnStateAccepted          VulnState = "accepted"      // like ignore
	VulnStateFalsePositive     VulnState = "falsePositive" // we can use that for crowdsource vulnerability management. 27 People marked this as false positive and they have the same dependency tree - propably you are not either
	VulnStateMarkedForTransfer VulnState = "markedForTransfer"
	VulnStateImplemented       VulnState = "implemented"   // for compliance posture
	VulnStateNotApplicable     VulnState = "notApplicable" // for compliance posture
	VulnStateDraft             VulnState = "draft"         // for advisory
	VulnStatePublished         VulnState = "public"        // for advisory
	VulnStateWithdrawn         VulnState = "withdrawn"     // for advisory
)

type Exploit struct {
	ID          string     `json:"id"`
	Published   *time.Time `json:"pushed_at"`
	Updated     *time.Time `json:"updated_at"`
	Author      string     `json:"author"`
	Type        string     `json:"type"`
	Verified    bool       `json:"verified"`
	SourceURL   string     `json:"sourceURL"`
	Description string     `json:"description"`
	CVEID       string     `json:"cveID"`
	Tags        string     `json:"tags"`
	Forks       int        `json:"forks"`
	Watchers    int        `json:"watchers"`
	Subscribers int        `json:"subscribers_count"`
	Stars       int        `json:"stargazers_count"`
}

type DependencyVuln struct {
	ID                           uuid.UUID  `json:"id"`
	AssetVersionName             string     `json:"assetVersionId"`
	AssetID                      string     `json:"assetId"`
	State                        VulnState  `json:"state"`
	CVE                          *CVE       `json:"cve"`
	CVEID                        string     `json:"cveID"`
	ComponentPurl                string     `json:"componentPurl"`
	ComponentFixedVersion        *string    `json:"componentFixedVersion"`
	VulnerabilityPath            []string   `json:"vulnerabilityPath"`
	DirectDependencyFixedVersion *string    `json:"directDependencyFixedVersion"`
	RiskAssessment               *float64   `json:"riskAssessment"`
	LastStateChange              time.Time  `json:"lastStateChange"`
	CreatedAt                    time.Time  `json:"createdAt"`
	TicketID                     *string    `json:"ticketId"`
	TicketURL                    *string    `json:"ticketUrl"`
	ManualTicketCreation         bool       `json:"manualTicketCreation"`
	Artifacts                    []Artifact `json:"artifacts"`
	Exploits                     []Exploit  `json:"exploits"`

	RiskRecalculatedAt time.Time `json:"riskRecalculatedAt"`

	Signature      int64 `json:"signature,string"`
	AssetSignature int64 `json:"assetSignature,string"`
}

func (d DependencyVuln) GetCVE() CVE {
	if d.CVE == nil {
		return CVE{}
	}
	return *d.CVE
}

type DetailedDependencyVuln struct {
	DependencyVuln
	Events []VulnEvent `json:"events"`
}

type CreateEventRequest struct {
	StatusType              string                      `json:"status" validate:"max=256"`
	Justification           string                      `json:"justification" validate:"max=4000"`
	MechanicalJustification MechanicalJustificationType `json:"mechanicalJustification"`
}

type BatchDependencyVulnStatusRequest struct {
	VulnIDs []uuid.UUID `json:"vulnIds" validate:"max=1000"`
	// every vuln of these packages which is not fixed and matches the filters of the request
	Packages                []string                    `json:"packages" validate:"max=1000,dive,max=1024"`
	ExcludedVulnIDs         []uuid.UUID                 `json:"excludedVulnIds" validate:"max=1000"`
	StatusType              string                      `json:"status" validate:"max=256"`
	Justification           string                      `json:"justification" validate:"max=4000"`
	MechanicalJustification MechanicalJustificationType `json:"mechanicalJustification"`
}

type DetailedDependencyVulnWithRelations struct {
	DetailedDependencyVuln
	Related map[RelationshipType][]CVE `json:"related"`
}

type CVEWithRelations struct {
	CVE
	Related map[RelationshipType][]CVE `json:"related"`
}
