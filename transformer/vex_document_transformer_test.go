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

package transformer

import (
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/convert"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func documentStatementsToVEXRules(t *testing.T, dataset string, statements []schemas.VEXStatement) []models.VEXRule {
	datasetRules := DocumentStatementsToDatasetRules(uuid.New(), statements)
	rules := make([]models.VEXRule, 0, len(datasetRules))
	for _, datasetRule := range datasetRules {
		datasetRule.Dataset = models.VEXDataset{Name: dataset, AssetID: new(uuid.New())}
		rule, ok := DatasetVEXRuleToVEXRule(datasetRule)
		require.True(t, ok)
		rules = append(rules, rule)
	}
	return rules
}

func TestDocumentStatementsToDatasetRules_OpenVEX(t *testing.T) {
	document, err := os.ReadFile("testdata/test-openvex.json")
	require.NoError(t, err)
	statements, _, err := convert.Document(document)
	require.NoError(t, err)

	rules := documentStatementsToVEXRules(t, "test-openvex.json", statements)

	require.Len(t, rules, 1)
	assert.Equal(t, "test-openvex.json", rules[0].VexSource)
	assert.Equal(t, new("CVE-2020-8911"), rules[0].Vulnerability)
	assert.Equal(t, &schemas.PathPattern{"pkg:golang/github.com/traefik/traefik/v3@*", "*", "pkg:golang/github.com/aws/aws-sdk-go@v1.44.327"}, rules[0].PathPattern)
	assert.Equal(t, "pkg:golang/github.com/aws/aws-sdk-go", *rules[0].PurlWithoutVersion)
	assert.Equal(t, dtos.EventTypeFalsePositive, rules[0].EventType)
	assert.Equal(t, dtos.MechanicalJustificationType("vulnerable_code_not_present"), rules[0].MechanicalJustification)
	assert.Equal(t, "Govulncheck determined that the vulnerable code isn't called", rules[0].Justification)
}

func TestDocumentStatementsToDatasetRules_Statuses(t *testing.T) {
	statement := func(status schemas.Status) schemas.VEXStatement {
		return schemas.VEXStatement{Vulnerability: new("CVE-2026-1001"), PathPattern: schemas.PathPattern{"pkg:npm/lib@1.0.0"}, Status: status}
	}
	for status, expected := range map[schemas.Status]dtos.VulnEventType{
		schemas.StatusNotAffected: dtos.EventTypeFalsePositive,
		schemas.StatusFixed:       dtos.EventTypeFalsePositive,
		schemas.StatusAffected:    dtos.EventTypeComment,
	} {
		rules := documentStatementsToVEXRules(t, "document", []schemas.VEXStatement{statement(status)})
		require.Len(t, rules, 1, status)
		assert.Equal(t, expected, rules[0].EventType, status)
	}

	assert.Empty(t, documentStatementsToVEXRules(t, "document", []schemas.VEXStatement{statement(schemas.StatusUnderInvestigation)}))
	assert.NotEmpty(t, documentStatementsToVEXRules(t, "document", []schemas.VEXStatement{statement(schemas.StatusNotAffected)}), "a not affected statement needs no justification")
}
