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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvaluateTeam(t *testing.T) {
	tests := []struct {
		name      string
		rules     []TeamRule
		idtoken   map[string]any
		wantMatch bool
		wantRule  string
	}{
		{
			name:      "match",
			rules:     []TeamRule{{Name: "developers", Expr: `idtoken.claims.group == "developer"`}},
			idtoken:   map[string]any{"claims": map[string]any{"group": "developer"}},
			wantMatch: true,
			wantRule:  "developers",
		},
		{
			name:    "no match",
			rules:   []TeamRule{{Name: "developers", Expr: `idtoken.claims.group == "developer"`}},
			idtoken: map[string]any{"claims": map[string]any{"group": "admin"}},
		},
		{
			name:    "missing field",
			rules:   []TeamRule{{Name: "developers", Expr: `idtoken.claims.group == "developer"`}},
			idtoken: map[string]any{"sub": "123"},
		},
		{
			name:      "list contains",
			rules:     []TeamRule{{Name: "developers", Expr: `"developer" in idtoken.groups`}},
			idtoken:   map[string]any{"groups": []any{"admin", "developer"}},
			wantMatch: true,
			wantRule:  "developers",
		},
		{
			name: "second rule matches",
			rules: []TeamRule{
				{Name: "admins", Expr: `idtoken.claims.group == "admin"`},
				{Name: "developers", Expr: `idtoken.claims.group == "developer"`},
			},
			idtoken:   map[string]any{"claims": map[string]any{"group": "developer"}},
			wantMatch: true,
			wantRule:  "developers",
		},
		{
			name: "erroring rule does not stop evaluation",
			rules: []TeamRule{
				{Name: "missing", Expr: `idtoken.missing.field == "x"`},
				{Name: "developers", Expr: `idtoken.claims.group == "developer"`},
			},
			idtoken:   map[string]any{"claims": map[string]any{"group": "developer"}},
			wantMatch: true,
			wantRule:  "developers",
		},
		{
			name:    "no rules",
			idtoken: map[string]any{"claims": map[string]any{"group": "developer"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			compiledRules, err := CompileTeamRules(tt.rules)
			require.NoError(t, err)

			match, ruleName := EvaluateTeam(compiledRules, tt.idtoken)

			assert.Equal(t, tt.wantMatch, match)
			assert.Equal(t, tt.wantRule, ruleName)
		})
	}
}

func TestParseTeamRules(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantErr   bool
		wantRules int
	}{
		{
			name:  "empty string",
			input: "",
		},
		{
			name: "valid rules",
			input: `rules:
  - name: developers
    expr: idtoken.claims.group == "developer"
  - name: admins
    expr: '"admin" in idtoken.groups'
`,
			wantRules: 2,
		},
		{
			name:    "invalid yaml",
			input:   "rules: [",
			wantErr: true,
		},
		{
			name: "missing name",
			input: `rules:
  - expr: idtoken.claims.group == "developer"
`,
			wantErr: true,
		},
		{
			name: "missing expr",
			input: `rules:
  - name: developers
`,
			wantErr: true,
		},
		{
			name: "invalid cel",
			input: `rules:
  - name: broken
    expr: idtoken.==
`,
			wantErr: true,
		},
		{
			name: "non bool expression",
			input: `rules:
  - name: size
    expr: idtoken.size()
`,
			wantErr: true,
		},
		{
			name: "unknown variable",
			input: `rules:
  - name: pkg
    expr: pkg.name == "x"
`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules, err := ParseTeamRules(tt.input)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Len(t, rules, tt.wantRules)
		})
	}
}
