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

package vulndb

import (
	"context"
	"database/sql/driver"
	"fmt"
	"strings"
	"testing"

	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type capturedMaliciousLookupQuery struct {
	sql  string
	vars []any
}

func newMaliciousLookupQueryCapture(t *testing.T) (*gorm.DB, *[]capturedMaliciousLookupQuery) {
	t.Helper()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{DryRun: true})
	require.NoError(t, err)

	queries := make([]capturedMaliciousLookupQuery, 0, 2)
	err = db.Callback().Query().After("*").Register("test:capture-malicious-lookup", func(tx *gorm.DB) {
		if tx.Statement == nil {
			return
		}
		queries = append(queries, capturedMaliciousLookupQuery{
			sql:  tx.Statement.SQL.String(),
			vars: append([]any(nil), tx.Statement.Vars...),
		})
	})
	require.NoError(t, err)

	return db, &queries
}

func renderMaliciousLookupQuery(q capturedMaliciousLookupQuery) string {
	parts := []string{q.sql}
	for _, v := range q.vars {
		if valuer, ok := v.(driver.Valuer); ok {
			if value, err := valuer.Value(); err == nil {
				v = value
			}
		}
		parts = append(parts, fmt.Sprintf("%#v", v))
	}
	return strings.Join(parts, "\n")
}

func captureMaliciousLookup(t *testing.T, checker *MaliciousPackageChecker, queries *[]capturedMaliciousLookupQuery, ecosystem, packageName string) string {
	t.Helper()

	before := len(*queries)
	_, err := checker.GetMaliciousComponents(context.Background(), ecosystem, packageName)
	require.NoError(t, err)
	require.Len(t, (*queries)[before:], 1, "expected the checker to issue exactly one lookup query")
	return renderMaliciousLookupQuery((*queries)[before])
}

func TestGoMaliciousLookupUsesGolangPurlType(t *testing.T) {
	db, queries := newMaliciousLookupQueryCapture(t)
	checker, err := NewMaliciousPackageChecker(repositories.NewMaliciousPackageRepository(db))
	require.NoError(t, err)

	// npm's proxy name already equals its purl type, so this proves the capture harness works.
	control := captureMaliciousLookup(t, checker, queries, "npm", "fake-malicious-npm-package")
	require.Contains(t, control, "purl = ANY")
	require.Contains(t, control, "pkg:npm/fake-malicious-npm-package")

	actual := captureMaliciousLookup(t, checker, queries, "go", "github.com/fake-org/malicious-package")
	require.Contains(t, actual, "purl = ANY")
	require.Contains(t, actual, "pkg:golang/github.com/fake-org/malicious-package")
	require.NotContains(t, actual, "pkg:go/github.com/fake-org/malicious-package")
}

func TestFakeGoFixtureUsesGolangPurlType(t *testing.T) {
	_, comps, _ := buildFakePackages()
	found := false
	for _, c := range comps {
		if strings.Contains(c.PurlWithoutVersion, "github.com/fake-org/malicious-package") {
			found = true
			require.True(t, strings.HasPrefix(c.PurlWithoutVersion, "pkg:golang/"), c.PurlWithoutVersion)
		}
	}
	require.True(t, found)
}
