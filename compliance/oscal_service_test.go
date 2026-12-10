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
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readTestCatalog(t *testing.T) []byte {
	data, err := os.ReadFile("testfiles/oscal/catalog.json")
	require.NoError(t, err)
	return data
}

func controlsByID(controls []models.FrameworkControl) map[string]models.FrameworkControl {
	m := make(map[string]models.FrameworkControl, len(controls))
	for _, c := range controls {
		m[c.ControlID] = c
	}
	return m
}

func TestParseCatalog(t *testing.T) {
	catalog, err := ParseCatalog(readTestCatalog(t))
	require.NoError(t, err)
	controls := catalog.Controls

	assert.Equal(t, "Test Catalog", catalog.Title)
	assert.Nil(t, catalog.DocumentID)
	require.Len(t, controls, 3)

	byID := controlsByID(controls)
	assert.Equal(t, "Review access monthly.", byID["C.1"].Description, "params should be resolved")
	require.NotNil(t, byID["C.1.1"].ParentControlID)
	assert.Equal(t, "C.1", *byID["C.1.1"].ParentControlID)
	assert.Nil(t, byID["C.1"].ParentControlID)

	for _, c := range controls {
		assert.Len(t, c.ControlHash, 64)
		assert.Equal(t, c.CalculateHash(), c.ControlHash)
	}
}

func TestParseCatalog_InvalidDocument(t *testing.T) {
	_, err := ParseCatalog([]byte(`{"component-definition": {}}`))
	assert.Error(t, err)
}

func TestCalculateControlHash(t *testing.T) {
	t.Run("parsing the same catalog twice yields the same hashes", func(t *testing.T) {
		firstCatalog, err := ParseCatalog(readTestCatalog(t))
		first := firstCatalog.Controls
		require.NoError(t, err)
		secondCatalog, err := ParseCatalog(readTestCatalog(t))
		second := secondCatalog.Controls
		require.NoError(t, err)

		for i := range first {
			assert.Equal(t, first[i].ControlHash, second[i].ControlHash)
		}
	})

	t.Run("the same control in another catalog yields the same hash", func(t *testing.T) {
		other := strings.Replace(string(readTestCatalog(t)), `"title": "Test Catalog"`, `"title": "Other Catalog"`, 1)

		firstCatalog, err := ParseCatalog(readTestCatalog(t))
		first := firstCatalog.Controls
		require.NoError(t, err)
		secondCatalog, err := ParseCatalog([]byte(other))
		second := secondCatalog.Controls
		require.NoError(t, err)

		assert.Equal(t, controlsByID(first)["C.2"].ControlHash, controlsByID(second)["C.2"].ControlHash)
	})

	t.Run("a different param value yields a different hash", func(t *testing.T) {
		changed := strings.Replace(string(readTestCatalog(t)), `"values": ["monthly"]`, `"values": ["weekly"]`, 1)

		firstCatalog, err := ParseCatalog(readTestCatalog(t))
		first := firstCatalog.Controls
		require.NoError(t, err)
		secondCatalog, err := ParseCatalog([]byte(changed))
		second := secondCatalog.Controls
		require.NoError(t, err)

		assert.NotEqual(t, controlsByID(first)["C.1"].ControlHash, controlsByID(second)["C.1"].ControlHash)
		assert.Equal(t, controlsByID(first)["C.2"].ControlHash, controlsByID(second)["C.2"].ControlHash)
	})

	t.Run("the parent control is part of the hash", func(t *testing.T) {
		parent := "C.1"
		otherParent := "C.9"
		c := models.FrameworkControl{ControlID: "C.1.1", Title: "Sub Control", ParentControlID: &parent}
		withOtherParent := c
		withOtherParent.ParentControlID = &otherParent

		assert.NotEqual(t, c.CalculateHash(), withOtherParent.CalculateHash())
	})
}

func testFramework(framework string, documentID *string, controlIDs ...string) models.Framework {
	sf := models.Framework{Framework: framework, DocumentID: documentID}
	for _, id := range controlIDs {
		sf.Controls = append(sf.Controls, models.FrameworkControl{ControlID: id})
	}
	return sf
}

func componentDefinitionWithRequirements(source string, controlIDs ...string) []byte {
	requirements := make([]string, len(controlIDs))
	for i, id := range controlIDs {
		requirements[i] = fmt.Sprintf(`{"uuid": "%s", "control-id": "%s", "description": "implements %s"}`, uuid.New(), id, id)
	}
	return fmt.Appendf(nil, `{"component-definition": {
		"uuid": "2a0e1f4b-7c3d-4e5f-8a9b-0c1d2e3f4a5b",
		"metadata": {"title": "Test Components", "last-modified": "2026-01-01T00:00:00Z", "version": "1.0", "oscal-version": "1.1.3"},
		"components": [{
			"uuid": "8f7e6d5c-4b3a-4291-8f7e-6d5c4b3a2910", "type": "software", "title": "Branch Protection", "description": "Protected branches",
			"control-implementations": [{"uuid": "1b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e", "source": "%s", "description": "Implementation",
				"implemented-requirements": [%s]}]
		}]
	}}`, source, strings.Join(requirements, ","))
}

func implementedFrameworkControlIDs(components []models.ComplianceComponent) []string {
	var ids []string
	for _, c := range components {
		for _, ic := range c.ImplementedControls {
			ids = append(ids, ic.FrameworkControlID)
		}
	}
	return ids
}

func TestParseComponentDefinition(t *testing.T) {
	data, err := os.ReadFile("testfiles/oscal/component-definition.json")
	require.NoError(t, err)
	documentID := "0d9a6c1e-2b7f-4e3a-9c8d-1f2e3d4c5b6a"

	t.Run("resolves the source by the document-id of the back-matter resource", func(t *testing.T) {
		catalogs := []models.Framework{
			testFramework("Renamed Catalog", &documentID, "C.1"),
			testFramework("Other Catalog", nil, "C.1", "C.2"),
		}

		components, err := ParseComponentDefinition(data, catalogs)
		require.NoError(t, err)

		require.Len(t, components, 1)
		assert.Equal(t, "8f7e6d5c-4b3a-4291-8f7e-6d5c4b3a2910", components[0].UUID.String())
		assert.Equal(t, "Branch Protection", components[0].Title)
		require.Len(t, components[0].ImplementedControls, 1)
		assert.Equal(t, "Renamed Catalog:C.1", components[0].ImplementedControls[0].FrameworkControlID)
		assert.Equal(t, "Enforce reviews", components[0].ImplementedControls[0].Description)
	})

	t.Run("falls back to the catalog containing the most implemented controls", func(t *testing.T) {
		catalogs := []models.Framework{
			testFramework("Small", nil, "C.1"),
			testFramework("Large", nil, "C.1", "C.2"),
		}

		components, err := ParseComponentDefinition(componentDefinitionWithRequirements("https://example.com/catalog.json", "C.1", "C.2"), catalogs)
		require.NoError(t, err)

		assert.Equal(t, []string{"Large:C.1", "Large:C.2"}, implementedFrameworkControlIDs(components))
	})

	t.Run("falls back to control overlap if no catalog carries the document-id", func(t *testing.T) {
		otherDocumentID := "another-document"
		catalogs := []models.Framework{testFramework("Test Catalog", &otherDocumentID, "C.1")}

		components, err := ParseComponentDefinition(data, catalogs)
		require.NoError(t, err)

		assert.Equal(t, []string{"Test Catalog:C.1"}, implementedFrameworkControlIDs(components))
	})

	t.Run("links all catalogs with the same overlap", func(t *testing.T) {
		catalogs := []models.Framework{
			testFramework("A", nil, "C.1"),
			testFramework("B", nil, "C.1"),
		}

		components, err := ParseComponentDefinition(componentDefinitionWithRequirements("#unknown", "C.1"), catalogs)
		require.NoError(t, err)

		assert.Equal(t, []string{"A:C.1", "B:C.1"}, implementedFrameworkControlIDs(components))
	})

	t.Run("keeps unresolvable requirements by source and control id", func(t *testing.T) {
		catalogs := []models.Framework{testFramework("A", nil, "C.1")}

		components, err := ParseComponentDefinition(componentDefinitionWithRequirements("#unknown", "C.1", "X.9"), catalogs)
		require.NoError(t, err)

		assert.Equal(t, []string{"A:C.1", "#unknown:X.9"}, implementedFrameworkControlIDs(components))
	})

	t.Run("deduplicates requirements resolving to the same control", func(t *testing.T) {
		catalogs := []models.Framework{
			testFramework("A", nil, "C.1"),
			testFramework("A", nil, "C.1"),
		}

		components, err := ParseComponentDefinition(componentDefinitionWithRequirements("#unknown", "C.1", "C.1"), catalogs)
		require.NoError(t, err)

		assert.Equal(t, []string{"A:C.1"}, implementedFrameworkControlIDs(components))
	})
}
