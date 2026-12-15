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
	"os"
	"strings"
	"testing"

	"github.com/l3montree-dev/devguard-central-vex-exchange/artifact"
)

// this is just for debugging purposes.
// rename to _test.go
func TestX(t *testing.T) {
	// extract the vulndb.tar.gz

	if _, err := os.Stat("vulndb-temp"); os.IsNotExist(err) {
		artifact.UntarZst("vulndb.tar.zst", "vulndb-temp")
	}

	entries, _ := artifact.ReadAllGobItems[OSVEntry]("vulndb-temp/osv.gob")
	// check for the fake package ids
	for _, entry := range entries {
		if strings.HasPrefix(entry.OSV.ID, "MAL-FAKE") {
			t.Logf("found fake package: %s", entry.OSV.ID)

		}
	}
}
