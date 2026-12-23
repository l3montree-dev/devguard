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
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Masterminds/semver"
	"github.com/google/cel-go/cel"
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
)

type Refs struct {
	celMaps []any
	index   map[uuid.UUID]int
}

func NewRefs(assetVersions []models.AssetVersion) Refs {
	refs := Refs{celMaps: make([]any, len(assetVersions)), index: make(map[uuid.UUID]int, len(assetVersions))}
	versions := make([]*semver.Version, len(assetVersions))
	var tags, semverTags, stableTags []int

	for i, assetVersion := range assetVersions {
		refs.index[assetVersion.ID] = i
		celMap := assetVersion.ToCELMap()
		for _, field := range latestFields {
			celMap[field] = false
		}
		refs.celMaps[i] = celMap

		if assetVersion.Type != models.AssetVersionTag {
			continue
		}
		tags = append(tags, i)
		version, err := semver.NewVersion(assetVersion.Name)
		if err != nil {
			continue
		}
		versions[i] = version
		semverTags = append(semverTags, i)
		if version.Prerelease() == "" {
			stableTags = append(stableTags, i)
		}
	}

	// ties are broken by name, otherwise the ranks would depend on the order the database returns the refs in
	byName := func(a, b int) int { return strings.Compare(assetVersions[a].Name, assetVersions[b].Name) }
	bySemverDesc := func(a, b int) int { return cmp.Or(versions[b].Compare(versions[a]), byName(a, b)) }
	slices.SortFunc(tags, func(a, b int) int {
		return cmp.Or(assetVersions[b].CreatedAt.Compare(assetVersions[a].CreatedAt), byName(a, b))
	})
	slices.SortFunc(semverTags, bySemverDesc)
	slices.SortFunc(stableTags, bySemverDesc)

	set := func(i int, field string, value any) { refs.celMaps[i].(map[string]any)[field] = value }
	if len(tags) > 0 {
		set(tags[0], "isLatestTagByCreatedAt", true)
	}
	if len(semverTags) > 0 {
		set(semverTags[0], "isLatestTagBySemverIncludingPrereleases", true)
	}
	if len(stableTags) > 0 {
		set(stableTags[0], "isLatestTagBySemverStable", true)
	}
	for rank, i := range tags {
		set(i, "tagRankByCreatedAt", int64(rank))
	}

	majorRanks := map[int64]int64{}
	minorRanks := map[[2]int64]int64{}
	for rank, i := range stableTags {
		set(i, "tagRankBySemverStable", int64(rank))
		version := versions[i]

		majorRank, seen := majorRanks[version.Major()]
		if !seen {
			majorRank = int64(len(majorRanks))
			majorRanks[version.Major()] = majorRank
			set(i, "isLatestTagBySemverInMajor", true)
		}
		set(i, "tagRankByMajor", majorRank)

		minor := [2]int64{version.Major(), version.Minor()}
		minorRank, seen := minorRanks[minor]
		if !seen {
			minorRank = int64(len(minorRanks))
			minorRanks[minor] = minorRank
			set(i, "isLatestTagBySemverInMinor", true)
		}
		set(i, "tagRankByMinor", minorRank)
	}
	return refs
}

var latestFields = []string{
	"isLatestTagBySemverIncludingPrereleases",
	"isLatestTagBySemverStable",
	"isLatestTagBySemverInMajor",
	"isLatestTagBySemverInMinor",
	"isLatestTagByCreatedAt",
}

func (r Refs) activationAt(i int) map[string]any {
	others := make([]any, 0, len(r.celMaps)-1)
	others = append(others, r.celMaps[:i]...)
	others = append(others, r.celMaps[i+1:]...)
	return map[string]any{"ref": r.celMaps[i], "otherRefs": others}
}

func (r Refs) Activation(assetVersionID uuid.UUID) (map[string]any, error) {
	i, ok := r.index[assetVersionID]
	if !ok {
		return nil, fmt.Errorf("asset version %s is not part of the refs", assetVersionID)
	}
	return r.activationAt(i), nil
}

func withRefs(env *cel.Env, err error) (*cel.Env, error) {
	if err != nil {
		return nil, err
	}
	return env.Extend(
		cel.Variable("ref", cel.AnyType),
		cel.Variable("otherRefs", cel.ListType(cel.AnyType)),
	)
}
