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
	"fmt"

	"github.com/Masterminds/semver"
	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/package-url/packageurl-go"
)

func PurlVersionMatches(patternPurl, pathPurl packageurl.PackageURL) (bool, error) {
	if patternPurl.Type != pathPurl.Type || patternPurl.Namespace != pathPurl.Namespace || patternPurl.Name != pathPurl.Name {
		return false, nil
	}

	// * stands for every version, also those that are no semver ranges match, like pre-releases, go pseudo
	// versions or digests
	if patternPurl.Version == "*" {
		return true, nil
	}

	constraint, err := semver.NewConstraint(patternPurl.Version)
	if err != nil {
		return false, fmt.Errorf("invalid pattern version constraint: %w", err)
	}
	version, err := semver.NewVersion(pathPurl.Version)
	if err != nil {
		return false, fmt.Errorf("invalid path version: %w", err)
	}
	return constraint.Check(version), nil
}

func purlLib() []cel.EnvOption {
	return []cel.EnvOption{cel.Function("matchesPurl",
		cel.Overload("matchesPurl_string_string", []*cel.Type{cel.StringType, cel.StringType}, cel.BoolType,
			cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
				purl, ok := lhs.Value().(string)
				if !ok {
					return types.NewErr("matchesPurl: invalid purl argument: %v", lhs)
				}
				pattern, ok := rhs.Value().(string)
				if !ok {
					return types.NewErr("matchesPurl: invalid pattern argument: %v", rhs)
				}
				purlObj, err := packageurl.FromString(purl)
				if err != nil {
					return types.NewErr("matchesPurl: invalid purl: %v", err)
				}
				patternObj, err := packageurl.FromString(pattern)
				if err != nil {
					return types.NewErr("matchesPurl: invalid pattern purl: %v", err)
				}

				matches, err := PurlVersionMatches(patternObj, purlObj)
				if err != nil {
					return types.NewErr("matchesPurl: %v", err)
				}

				return types.Bool(matches)
			}),
		),
	),
	}
}
