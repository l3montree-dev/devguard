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

package hashmigrations

import (
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDocumentRuleOf(t *testing.T) {
	rule := func(eventType dtos.VulnEventType, pattern schemas.PathPattern) models.VEXRule {
		return models.VEXRule{ID: "old", AssetID: uuid.New(), VexSource: "vex.json", EventType: eventType, Justification: "we patched it", Vulnerability: new("CVE-2026-1"), PathPattern: &pattern}
	}

	t.Run("a rule a document can state becomes the copy of a rule of its dataset", func(t *testing.T) {
		datasetRule, copied := documentRuleOf(rule(dtos.EventTypeFalsePositive, schemas.PathPattern{"pkg:npm/lib"}))
		require.NotNil(t, datasetRule)
		assert.Equal(t, "vex.json", datasetRule.Dataset)
		assert.True(t, copied.WasRecommended)
		assert.Equal(t, "vex.json", copied.VexSource)
		assert.Equal(t, dtos.EventTypeFalsePositive, copied.EventType)
		assert.Equal(t, "we patched it", copied.Justification)
	})

	t.Run("an affected statement keeps the comment of the rule", func(t *testing.T) {
		datasetRule, copied := documentRuleOf(rule(dtos.EventTypeComment, schemas.PathPattern{"pkg:npm/lib"}))
		require.NotNil(t, datasetRule)
		assert.Equal(t, dtos.EventTypeComment, copied.EventType)
		assert.Equal(t, "we patched it", copied.Justification)
	})

	for _, tc := range []struct {
		name string
		rule models.VEXRule
	}{
		{"a rule of an event type no document states becomes a manual rule", rule(dtos.EventTypeAccepted, schemas.PathPattern{"pkg:npm/lib"})},
		{"a rule without package becomes a manual rule", rule(dtos.EventTypeFalsePositive, schemas.PathPattern{"*"})},
		{"a CEL rule becomes a manual rule", models.VEXRule{ID: "old", VexSource: "vex.json", EventType: dtos.EventTypeFalsePositive, CELExpression: new(`vuln.cveId == "CVE-2026-1"`)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			datasetRule, manual := documentRuleOf(tc.rule)
			assert.Nil(t, datasetRule)
			assert.Equal(t, models.AssetVEXRuleSourceManual, manual.VexSource)
			assert.Equal(t, tc.rule.EventType, manual.EventType)
			assert.NotEqual(t, "old", manual.ID)
		})
	}
}
