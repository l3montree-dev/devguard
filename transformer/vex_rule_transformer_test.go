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
	"testing"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/stretchr/testify/assert"
)

func TestGroupByVulnerability(t *testing.T) {
	rule := func(id string, vulnerability *string) models.VEXRule {
		return models.VEXRule{ID: id, Vulnerability: vulnerability}
	}
	id := func(r models.VEXRule) string { return r.ID }

	t.Run("groups consecutive rules of the same vulnerability", func(t *testing.T) {
		groups := GroupByVulnerability([]models.VEXRule{
			rule("a", nil),
			rule("b", new("CVE-1")),
			rule("c", new("CVE-1")),
			rule("d", new("CVE-2")),
		}, id)

		assert.Equal(t, []dtos.VEXRulesByVulnerability[string]{
			{Vulnerability: "", Rules: []string{"a"}},
			{Vulnerability: "CVE-1", Rules: []string{"b", "c"}},
			{Vulnerability: "CVE-2", Rules: []string{"d"}},
		}, groups)
	})
}
