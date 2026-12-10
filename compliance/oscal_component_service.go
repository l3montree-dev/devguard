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

package compliance

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	oscalTypes "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/utils"
)

// The source of a control implementation only references a back-matter resource, which in practice rarely carries document-ids.
// Without document-ids the catalogs containing the most of the implemented control ids are used instead.
func ParseComponentDefinition(data []byte, catalogs []models.Framework) ([]models.ComplianceComponent, error) {
	def, err := parseOSCALComponentDefinition(data)
	if err != nil {
		return nil, err
	}
	return extractComplianceComponents(def, catalogs)
}

func parseOSCALComponentDefinition(data []byte) (*oscalTypes.ComponentDefinition, error) {
	var schema oscalTypes.OscalCompleteSchema
	if err := json.Unmarshal(data, &schema); err != nil {
		return nil, fmt.Errorf("unmarshalling oscal component definition: %w", err)
	}

	if schema.ComponentDefinition == nil {
		return nil, fmt.Errorf("no component-definition found in oscal document")
	}

	return schema.ComponentDefinition, nil
}

type catalogIndex struct {
	documentID string
	controlIDs map[string]bool
}

func newCatalogIndex(catalog models.Framework) catalogIndex {
	index := catalogIndex{
		documentID: catalog.DocumentID,
		controlIDs: make(map[string]bool, len(catalog.Controls)),
	}
	for _, c := range catalog.Controls {
		index.controlIDs[c.ControlID] = true
	}
	return index
}

func backMatterDocumentIDs(def *oscalTypes.ComponentDefinition) map[string][]string {
	documentIDs := make(map[string][]string)
	if def.BackMatter == nil {
		return documentIDs
	}
	for _, r := range deref(def.BackMatter.Resources) {
		for _, d := range deref(r.DocumentIds) {
			if d.Identifier != "" {
				documentIDs[r.UUID] = append(documentIDs[r.UUID], d.Identifier)
			}
		}
	}
	return documentIDs
}

// The document-ids of the source are kept even without a matching catalog, so the requirements apply as soon as the catalog is uploaded.
func resolveDocumentIDs(sourceDocumentIDs []string, controlIDs []string, catalogs []catalogIndex) []string {
	if len(sourceDocumentIDs) > 0 {
		var known []string
		for _, id := range sourceDocumentIDs {
			if slices.ContainsFunc(catalogs, func(c catalogIndex) bool { return c.documentID == id }) {
				known = append(known, id)
			}
		}
		if len(known) > 0 {
			return known
		}
		return sourceDocumentIDs
	}

	var best []string
	bestOverlap := 0
	for _, c := range catalogs {
		overlap := 0
		for _, id := range controlIDs {
			if c.controlIDs[id] {
				overlap++
			}
		}
		if overlap == 0 || overlap < bestOverlap {
			continue
		}
		if overlap > bestOverlap {
			best = nil
			bestOverlap = overlap
		}
		if !slices.Contains(best, c.documentID) {
			best = append(best, c.documentID)
		}
	}
	return best
}

func extractComplianceComponents(def *oscalTypes.ComponentDefinition, catalogs []models.Framework) ([]models.ComplianceComponent, error) {
	var components []models.ComplianceComponent

	if def.Components == nil {
		return components, nil
	}

	indexes := utils.Map(catalogs, newCatalogIndex)
	documentIDsByResource := backMatterDocumentIDs(def)

	for _, c := range *def.Components {
		oscalUUID, err := uuid.Parse(c.UUID)
		if err != nil {
			return nil, fmt.Errorf("invalid component uuid %q: %w", c.UUID, err)
		}

		component := models.ComplianceComponent{
			UUID:        oscalUUID,
			Title:       c.Title,
			Description: c.Description,
		}

		seen := make(map[[2]string]bool)
		for _, impl := range deref(c.ControlImplementations) {
			controlIDs := utils.Map(impl.ImplementedRequirements, func(ir oscalTypes.ImplementedRequirementControlImplementation) string {
				return ir.ControlId
			})
			// without document-ids nor overlapping catalogs nothing could ever match the requirements
			documentIDs := resolveDocumentIDs(documentIDsByResource[strings.TrimPrefix(impl.Source, "#")], controlIDs, indexes)

			for _, ir := range impl.ImplementedRequirements {
				for _, documentID := range documentIDs {
					key := [2]string{documentID, ir.ControlId}
					if seen[key] {
						continue
					}
					seen[key] = true
					component.ImplementedControls = append(component.ImplementedControls, models.ComplianceComponentImplementsControl{
						DocumentID:  documentID,
						ControlID:   ir.ControlId,
						Description: ir.Description,
					})
				}
			}
		}

		components = append(components, component)
	}

	return components, nil
}
