// Copyright (C) 2024 Tim Bastin, l3montree GmbH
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
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package scan

import (
	"context"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/package-url/packageurl-go"
)

type sbomScanner struct {
	purlComparer comparer
}

// the vulnInPackage interface is used to abstract the different types of vulnerabilities
// it includes more than just the CVE ID to allow for more detailed information
// like the affected package version and fixed version

// comparer resolves the vulnerabilities for a whole set of purls at once.
type comparer interface {
	GetVulns(ctx context.Context, tx shared.DB, purls []packageurl.PackageURL) ([]models.VulnInPackage, error)
}

func NewSBOMScanner(purlComparer comparer) *sbomScanner {
	return &sbomScanner{
		purlComparer: purlComparer,
	}
}

// Scan looks up the vulnerabilities of all components in the forest. Callers which already run
// inside a transaction have to pass it: the lookup would otherwise take a second connection from
// the pool while the first one is held, and enough parallel scans then wait for each other forever.
func (s *sbomScanner) Scan(ctx context.Context, tx shared.DB, forest normalize.MerkleForest) ([]models.VulnInPackage, error) {
	// Collect all PURLs first
	var purls []packageurl.PackageURL
	for _, id := range forest.ComponentIDs() {
		parsed, err := packageurl.FromString(id)
		if err != nil {
			// slog.Warn("could not parse purl", "purl", id, "err", err) // this log spams the output and is not useful for the user. We can ignore it.
			continue
		}
		purls = append(purls, parsed)
	}

	if len(purls) == 0 {
		return []models.VulnInPackage{}, nil
	}

	return s.purlComparer.GetVulns(ctx, tx, purls)
}
