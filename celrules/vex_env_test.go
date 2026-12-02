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

package celrules

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIdentityOfRule(t *testing.T) {
	base := models.UpstreamVEXRule{CELExpression: `vuln.cve == "a" && vuln.severity == "high"`, EventType: dtos.EventTypeAccepted}

	tests := []struct {
		name      string
		other     models.UpstreamVEXRule
		wantEqual bool
	}{
		{"&& operand order swapped", models.UpstreamVEXRule{CELExpression: `vuln.severity == "high" && vuln.cve == "a"`, EventType: dtos.EventTypeAccepted}, true},
		{"identical rule", base, true},
		{"|| instead of &&", models.UpstreamVEXRule{CELExpression: `vuln.cve == "a" || vuln.severity == "high"`, EventType: dtos.EventTypeAccepted}, false},
		{"different literal", models.UpstreamVEXRule{CELExpression: `vuln.cve == "b" && vuln.severity == "high"`, EventType: dtos.EventTypeAccepted}, false},
		{"different event type", models.UpstreamVEXRule{CELExpression: base.CELExpression, EventType: dtos.EventTypeFalsePositive}, false},
	}

	baseID, err := IdentityOfRule(base)
	require.NoError(t, err)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			otherID, err := IdentityOfRule(tt.other)
			require.NoError(t, err)
			if tt.wantEqual {
				assert.Equal(t, baseID, otherID)
			} else {
				assert.NotEqual(t, baseID, otherID)
			}
		})
	}
}

func TestIdentityOfRuleInvalidExpression(t *testing.T) {
	_, err := IdentityOfRule(models.UpstreamVEXRule{CELExpression: `this is not cel`})
	assert.Error(t, err)
}

func TestIdentityOfRuleExpressionThatDoesNotTypeCheck(t *testing.T) {
	for _, expression := range []string{
		`matchesPatern(vuln, ["*"])`,      // misspelled function
		`matchesPattern(vuln)`,            // wrong number of arguments
		`vuln.cveId == "CVE-2025-1" && 1`, // operand is not a bool
	} {
		t.Run(expression, func(t *testing.T) {
			_, err := IdentityOfRule(models.UpstreamVEXRule{CELExpression: expression})
			assert.Error(t, err)
		})
	}
}

// evalRule reports whether rule matches vuln.
func evalRule(t *testing.T, rule models.UpstreamVEXRule, vuln models.DependencyVuln) bool {
	t.Helper()
	compiled, err := CompileVEXRules(context.Background(), []models.UpstreamVEXRule{rule})
	require.NoError(t, err)
	vulnMaps, err := PrepareVulnsForEval(context.Background(), []models.DependencyVuln{vuln})
	require.NoError(t, err)
	matches, err := EvalCompiledVEXRules(context.Background(), compiled, vulnMaps)
	require.NoError(t, err)
	for _, matchingRuleIDs := range matches {
		if slices.Contains(matchingRuleIDs, rule.ID) {
			return true
		}
	}
	return false
}

func TestNowFunctionComparesLastStateChangeAge(t *testing.T) {
	rule := models.UpstreamVEXRule{
		ID:            "stale-30-days",
		CELExpression: `now() - timestamp(vuln.lastStateChange) > duration("720h")`, // 720h == 30 days
	}
	assetID := uuid.New()

	newVuln := models.DependencyVuln{
		Vulnerability: models.Vulnerability{
			AssetID:         assetID,
			LastStateChange: time.Now().Add(-time.Hour),
		},
		AssetVersionName: "main",
		CVEID:            "CVE-2024-0001",
	}
	assert.False(t, evalRule(t, rule, newVuln), "a vuln whose state changed an hour ago should not be considered stale")

	staleVuln := models.DependencyVuln{
		Vulnerability: models.Vulnerability{
			AssetID:         assetID,
			LastStateChange: time.Now().Add(-31 * 24 * time.Hour),
		},
		AssetVersionName: "main",
		CVEID:            "CVE-2024-0001",
	}
	assert.True(t, evalRule(t, rule, staleVuln), "a vuln whose state changed 31 days ago should be considered stale")
}

func TestMatchByCWE(t *testing.T) {
	rule := models.UpstreamVEXRule{
		ID:            "xss",
		CELExpression: `"CWE-79" in vuln.cve.cwes`,
	}

	vulnWithCWEs := func(cwes *string) models.DependencyVuln {
		return models.DependencyVuln{
			AssetVersionName: "main",
			CVEID:            "CVE-2024-0001",
			CVE:              &models.CVE{CVE: "CVE-2024-0001", CWEs: cwes},
		}
	}
	ptr := func(s string) *string { return &s }

	assert.True(t, evalRule(t, rule, vulnWithCWEs(ptr("CWE-89,CWE-79"))))
	assert.True(t, evalRule(t, rule, vulnWithCWEs(ptr("CWE-89, CWE-79"))), "whitespace around the ids should be ignored")
	assert.False(t, evalRule(t, rule, vulnWithCWEs(ptr("CWE-790"))), "should not match on a prefix")
	assert.False(t, evalRule(t, rule, vulnWithCWEs(ptr(""))))
	assert.False(t, evalRule(t, rule, vulnWithCWEs(nil)))
}

func TestMatchesPatternWithEmptyVulnerabilityPath(t *testing.T) {
	rule := models.UpstreamVEXRule{
		ID:            "picomatch",
		CELExpression: `matchesPattern(vuln, ["ROOT", "*", "pkg:npm/picomatch@*"])`,
	}

	for _, path := range [][]string{nil, {}} {
		vuln := models.DependencyVuln{
			AssetVersionName:  "main",
			CVEID:             "CVE-2024-0001",
			VulnerabilityPath: path,
		}
		assert.False(t, evalRule(t, rule, vuln), "a vuln without a path must not match a pattern that requires one (path=%#v)", path)
	}
}
