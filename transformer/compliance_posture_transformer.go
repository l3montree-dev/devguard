// Copyright (C) 2025 l3montree GmbH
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

package transformer

import (
	"regexp"
	"slices"
	"strings"
	"time"

	oscalTypes "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
)

var urlRegex = regexp.MustCompile(`https?://[^\s)\]"'<>]+`)

// evidenceLinks extracts URLs found in the given texts and turns them into
// OSCAL evidence links, so anything a user posted as a link on a compliance
// posture or control implementation shows up as evidence in the SSP export.
func evidenceLinks(texts ...string) []oscalTypes.Link {
	var links []oscalTypes.Link
	for _, text := range texts {
		for _, url := range urlRegex.FindAllString(text, -1) {
			links = append(links, oscalTypes.Link{
				Href: url,
				Rel:  "evidence",
			})
		}
	}
	return links
}

// CompliancePostureToDTO expects FrameworkControl.Frameworks to contain only the frameworks which apply to the scope.
func CompliancePostureToDTO(c models.CompliancePosture) dtos.CompliancePostureWithDetails {
	sorted := slices.SortedFunc(slices.Values(c.FrameworkControl.Frameworks), func(a, b models.Framework) int {
		return strings.Compare(a.Framework, b.Framework)
	})
	frameworks := make([]string, len(sorted))
	documentIDs := make([]string, len(sorted))
	for i, sf := range sorted {
		frameworks[i] = sf.Framework
		documentIDs[i] = sf.DocumentID
	}

	p := dtos.CompliancePostureWithControl{
		ControlHash:         c.ControlHash,
		Frameworks:          frameworks,
		DocumentIDs:         documentIDs,
		CompliancePostureID: c.ID.String(),
		ControlID:           c.FrameworkControl.ControlID,
		Title:               c.FrameworkControl.Title,
		Description:         c.FrameworkControl.Description,
		Importance:          c.FrameworkControl.Importance,
		SecurityLevel:       c.FrameworkControl.SecurityLevel,
		Class:               c.FrameworkControl.Class,
		Additional:          c.FrameworkControl.Additional,
		ParentControlID:     c.FrameworkControl.ParentControlID,
		AssetVersionName:    c.AssetVersionName,
		AssetID:             c.AssetID,
		ProjectID:           c.ProjectID,
		OrgID:               &c.OrgID,
		State:               c.State,
		TicketID:            c.TicketID,
		TicketURL:           c.TicketURL,
	}
	events := make([]dtos.VulnEvent, len(c.Events))
	for i, e := range c.Events {
		events[i] = ConvertVulnEventToDto(e)
	}
	byComponents := make([]dtos.ComplianceComponentImplementsControlStatement, len(c.ByComponents))
	for i, bc := range c.ByComponents {
		byComponents[i] = ComplianceComponentImplementsControlStatementToDTO(bc)
	}
	return dtos.CompliancePostureWithDetails{
		CompliancePostureWithControl: p,
		Events:                       events,
		ByComponents:                 byComponents,
	}
}

// ConvertCompliancePosturesToSystemSecurityPlanOSCAL creates an implemented requirement for every posture of the given framework.
func ConvertCompliancePosturesToSystemSecurityPlanOSCAL(compliancePostures []dtos.CompliancePostureWithDetails, framework string) (oscalTypes.OscalCompleteSchema, error) {

	//OscalCompleteSchema
	var schema oscalTypes.OscalCompleteSchema
	systemSecurityPlan := oscalTypes.SystemSecurityPlan{}

	metadata := oscalTypes.Metadata{
		Title:        "DevGuard System Security Plan",
		Version:      "0.0.1",
		OscalVersion: "1.1.3",
		LastModified: time.Now(),
	}
	systemSecurityPlan.Metadata = metadata
	systemSecurityPlan.UUID = uuid.New().String()

	systemSecurityPlan.SystemCharacteristics = oscalTypes.SystemCharacteristics{
		SystemName:  "DevGuard System Security Plan",
		Description: "DevGuard System Security Plan",
		AuthorizationBoundary: oscalTypes.AuthorizationBoundary{
			Description: "DevGuard System Security Plan",
		},
		Status: oscalTypes.Status{
			State: "operational",
		},
		SystemIds: []oscalTypes.SystemId{
			{
				ID: uuid.New().String(),
			},
		},

		SystemInformation: oscalTypes.SystemInformation{
			InformationTypes: []oscalTypes.InformationType{
				{
					UUID:        uuid.New().String(),
					Title:       "DevGuard Compliance Data",
					Description: "Compliance posture data managed by DevGuard.",
				},
			},
		},
	}

	systemImplementation := oscalTypes.SystemImplementation{
		Users: []oscalTypes.SystemUser{
			{
				UUID:  uuid.New().String(),
				Title: "DevGuard User",
			},
		},
	}

	// DevGuard itself is always a component of the system - it directly
	// tracks and assesses every control's posture, regardless of whether any
	// additional real-world components (branch protection, etc.) also claim
	// to implement it.
	devGuardComponent := oscalTypes.SystemComponent{
		UUID:        uuid.New().String(),
		Title:       "DevGuard System Component",
		Description: "This component represents the DevGuard system responsible for managing compliance posture data.",
		Status: oscalTypes.SystemComponentStatus{
			State: "operational",
		},
		Type: "software",
	}

	// seenComponents dedupes components across postures/controls - the same
	// tracked component (e.g. "branch protection") can implement many controls.
	seenComponents := map[string]oscalTypes.SystemComponent{
		devGuardComponent.UUID: devGuardComponent,
	}

	controlImplementation := oscalTypes.ControlImplementation{}
	implementedRequirements := []oscalTypes.ImplementedRequirement{}
	catalogDocumentID := ""

	for _, compliancePosture := range compliancePostures {
		var props *[]oscalTypes.Property
		if compliancePosture.SecurityLevel != "" && compliancePosture.Importance != "" {
			props = new([]oscalTypes.Property{
				{
					Name:  "modal_verb",
					Value: compliancePosture.Importance,
					Ns:    "https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek/tree/main/Dokumentation/namespaces/security_level.csv",
				},
				{
					Name:  "sec_level",
					Value: compliancePosture.SecurityLevel,
					Ns:    "https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek/tree/main/Dokumentation/namespaces/effort_level.csv",
				}})
		}

		description := ""
		state := string(compliancePosture.State)
		if state == "open" {
			state = "planned"
		}
		for i := len(compliancePosture.Events) - 1; i >= 0; i-- {
			event := compliancePosture.Events[i]
			if event.Type == dtos.EventTypeImplemented && event.Justification != nil {
				description = *event.Justification
				break
			}
		}

		for i, postureFramework := range compliancePosture.Frameworks {
			if postureFramework != framework {
				continue
			}
			documentID := compliancePosture.DocumentIDs[i]
			catalogDocumentID = documentID
			frameworkControlID := postureFramework + ":" + compliancePosture.ControlID
			requirementUUID := uuid.NewSHA1(uuid.NameSpaceURL, []byte(compliancePosture.CompliancePostureID+":"+frameworkControlID)).String()
			implementedRequirement := oscalTypes.ImplementedRequirement{
				ControlId: strings.ReplaceAll(strings.ReplaceAll(frameworkControlID, "++", ""), ":", "_"),
				UUID:      requirementUUID,
				Props:     props,
			}

			// DevGuard's own direct assessment of this control is always present.
			devGuardByComponent := oscalTypes.ByComponent{
				ComponentUuid: devGuardComponent.UUID,
				Description:   description,
				ImplementationStatus: &oscalTypes.ImplementationStatus{
					State: state,
				},
				UUID: uuid.NewSHA1(uuid.NameSpaceURL, []byte(requirementUUID+":devguard")).String(),
			}
			if links := evidenceLinks(description); len(links) > 0 {
				devGuardByComponent.Links = &links
			}
			byComponents := []oscalTypes.ByComponent{devGuardByComponent}

			// Plus any real-world components tracked for this control.
			for _, statement := range compliancePosture.ByComponents {
				if statement.DocumentID != documentID {
					continue
				}
				if _, ok := seenComponents[statement.ComplianceComponentID]; !ok {
					seenComponents[statement.ComplianceComponentID] = oscalTypes.SystemComponent{
						UUID:        statement.ComplianceComponentID,
						Title:       statement.ComplianceComponentTitle,
						Description: statement.ComplianceComponentDescription,
						Status: oscalTypes.SystemComponentStatus{
							State: "operational",
						},
						Type: "software",
					}
				}

				statementByComponent := oscalTypes.ByComponent{
					ComponentUuid: statement.ComplianceComponentID,
					Description:   statement.Description,
					ImplementationStatus: &oscalTypes.ImplementationStatus{
						State: statement.ImplementationStatus,
					},
					UUID: statement.ID,
				}
				if links := evidenceLinks(statement.Description); len(links) > 0 {
					statementByComponent.Links = &links
				}
				byComponents = append(byComponents, statementByComponent)
			}

			implementedRequirement.ByComponents = &byComponents

			implementedRequirements = append(implementedRequirements, implementedRequirement)
		}
	}

	components := make([]oscalTypes.SystemComponent, 0, len(seenComponents))
	for _, c := range seenComponents {
		components = append(components, c)
	}
	systemImplementation.Components = components
	systemSecurityPlan.SystemImplementation = systemImplementation

	controlImplementation.ImplementedRequirements = implementedRequirements
	systemSecurityPlan.ControlImplementation = controlImplementation

	if catalogDocumentID != "" {
		catalogResourceUUID := uuid.NewSHA1(uuid.NameSpaceURL, []byte(catalogDocumentID)).String()
		systemSecurityPlan.ImportProfile = oscalTypes.ImportProfile{Href: "#" + catalogResourceUUID}
		systemSecurityPlan.BackMatter = &oscalTypes.BackMatter{
			Resources: &[]oscalTypes.Resource{{
				UUID:        catalogResourceUUID,
				Title:       framework,
				DocumentIds: &[]oscalTypes.DocumentId{{Identifier: catalogDocumentID}},
			}},
		}
	}

	schema.SystemSecurityPlan = &systemSecurityPlan

	return schema, nil
}
