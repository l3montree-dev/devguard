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
	"github.com/google/uuid"
	"gorm.io/datatypes"
)

type CompliancePosture struct {
	ControlID          string `json:"controlId"`
	ControlTitle       string `json:"controlTitle"`
	ControlDescription string `json:"controlDescription"`

	TicketID             *string `json:"ticketId"`
	TicketURL            *string `json:"ticketUrl"`
	ManualTicketCreation bool    `json:"manualTicketCreation"`

	AssetID   string `json:"assetId"`
	ProjectID string `json:"projectId"`
	OrgID     string `json:"orgId"`

	State string `json:"state"`
}

type DetailsCompliancePosture struct {
	CompliancePosture
	Events []VulnEvent `json:"events"`
}

type CompliancePostureWithControl struct {
	ControlHash string   `json:"controlHash"`
	Frameworks  []string `json:"frameworks"`
	// DocumentIDs[i] is the document-id of Frameworks[i]
	DocumentIDs         []string       `json:"documentIds"`
	ControlID           string         `json:"controlId"`
	Title               string         `json:"title"`
	Description         string         `json:"description"`
	Importance          string         `json:"importance"`
	SecurityLevel       string         `json:"securityLevel"`
	Class               string         `json:"class"`
	Additional          datatypes.JSON `json:"additional" swaggertype:"object"`
	ParentControlID     *string        `json:"parentControlId"`
	CompliancePostureID string         `json:"compliancePostureId"`
	State               VulnState      `json:"state"`
	OrgID               *uuid.UUID     `json:"orgId"`
	ProjectID           *uuid.UUID     `json:"projectId"`
	AssetID             *uuid.UUID     `json:"assetId"`
	AssetVersionName    *string        `json:"assetVersionName"`
	TicketID            *string        `json:"ticketId"`
	TicketURL           *string        `json:"ticketUrl"`
}

type CompliancePostureWithDetails struct {
	CompliancePostureWithControl
	Events       []VulnEvent                                     `json:"events"`
	ByComponents []ComplianceComponentImplementsControlStatement `json:"byComponents"`
}

type CompliancePostureStats struct {
	Open          int64 `json:"open"`
	Implemented   int64 `json:"implemented"`
	NotApplicable int64 `json:"notApplicable"`
}

type Framework struct {
	Framework  string     `json:"framework"`
	DocumentID string     `json:"documentId"`
	ProjectID  *uuid.UUID `json:"projectId"`
	AssetID    *uuid.UUID `json:"assetId"`
}
