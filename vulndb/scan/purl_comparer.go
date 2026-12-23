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
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/utils"

	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/lib/pq"
	"github.com/package-url/packageurl-go"
	"github.com/pkg/errors"
	"gorm.io/gorm"
)

// existing behavior as the default preloads
var defaultPreloads = []func(*gorm.DB) *gorm.DB{
	func(db *gorm.DB) *gorm.DB {
		return db.Preload("CVE").Preload("CVE.Exploits").Preload("CVE.Relationships")
	},
}

type PurlComparer struct {
	db       shared.DB
	cache    *AffectedComponentsCache
	preloads []func(*gorm.DB) *gorm.DB
}

// WithPreloads replaces the default CVE preloads. Callers can customize what gets preloaded.
func WithPreloads(preloads ...func(*gorm.DB) *gorm.DB) func(*PurlComparer) {
	return func(comparer *PurlComparer) {
		comparer.preloads = preloads
	}
}

// cache Size is the maximum number of elements held at one time
// if 0 is provided the cache gets disabled
// if nil is provided the default is used
func NewPurlComparer(db shared.DB, eventBroker events.Broker, cacheSize *int, opts ...func(*PurlComparer)) *PurlComparer {
	comparer := &PurlComparer{
		db:       db,
		cache:    NewAffectedComponentsCache(cacheSize),
		preloads: defaultPreloads,
	}
	// apply all options to the comparer
	for _, opt := range opts {
		opt(comparer)
	}

	if err := eventBroker.Subscribe(events.VulnDBUpdated, events.NewSubscriptionHandler(func(ctx context.Context, _payload json.RawMessage) {
		comparer.cache.Flush()
		slog.Info("flushed purl comparer cache due to VulnDBUpdated event")
	}, nil)); err != nil {
		panic("could not subscribe to vulndb updated events (pub/sub)y")
	}

	return comparer
}

var _ comparer = (*PurlComparer)(nil) // Ensure PurlComparer implements comparer interface

// candidate is a purl we are looking for, together with everything we learned
// about it along the way. Carrying the results on the candidate itself keeps the
// input order intact without any index bookkeeping.
type candidate struct {
	Purl       packageurl.PackageURL
	matchCtx   *normalize.PurlMatchContext
	shape      queryShape
	Components []models.AffectedComponent
}

// helper function to unify candidate construction on all occurrences
func newCandidate(purl packageurl.PackageURL) *candidate {
	matchCtx := normalize.ParsePurlForMatching(purl)
	return &candidate{
		Purl:     purl,
		matchCtx: matchCtx,
		shape: queryShape{
			interpretation:   matchCtx.HowToInterpretVersionString,
			ecosystemPattern: repositories.QualifierEcosystemPattern(matchCtx.Qualifiers, matchCtx.Namespace, matchCtx.OriginalVersion),
		},
	}
}

// lookupKey identifies one row of the unnest join. The original version belongs
// in the key because the query matches ac.version against it as well.
func (c *candidate) lookupKey() string {
	return c.matchCtx.SearchPurl + "@" + c.matchCtx.NormalizedVersion + "@" + c.matchCtx.OriginalVersion
}

// builds the key for the cache from a candidate
func (c *candidate) cacheKey() string {
	return c.lookupKey() + "|" + string(c.shape.interpretation) + "|" + strings.Join(c.shape.ecosystemPattern, ",")
}

// queryShape identifies a set of candidates that can be matched by a single
// query: everything except the package and version itself is constant.
type queryShape struct {
	interpretation   normalize.VersionInterpretationType
	ecosystemPattern []string
}

// key groups shapes for the byShape map: queryShape itself isn't comparable
// since it carries a slice.
func (s queryShape) key() string {
	return string(s.interpretation) + "|" + strings.Join(s.ecosystemPattern, ",")
}

// GetAffectedComponents finds the affected components for a single software
// package.
func (comparer *PurlComparer) GetAffectedComponents(ctx context.Context, purl packageurl.PackageURL) ([]models.AffectedComponent, error) {
	candidates, err := comparer.resolveCandidates(ctx, nil, []packageurl.PackageURL{purl})
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return []models.AffectedComponent{}, nil // no version = no results
	}
	return candidates[0].Components, nil
}

// wrapper for calling resolve candidates itself with multiple purls
func (comparer *PurlComparer) GetAffectedComponentsBatch(ctx context.Context, purls []packageurl.PackageURL) ([]*candidate, error) {
	return comparer.resolveCandidates(ctx, nil, purls)
}

// GetVulns resolves the vulnerabilities for a set of purls. Callers looking at a
// single purl pass a one element slice. tx may be nil.
func (comparer *PurlComparer) GetVulns(ctx context.Context, tx shared.DB, purls []packageurl.PackageURL) ([]models.VulnInPackage, error) {
	candidates, err := comparer.resolveCandidates(ctx, tx, purls)
	if err != nil {
		return nil, err
	}

	vulns := make([]models.VulnInPackage, 0, len(candidates))
	for _, c := range candidates {
		vulns = append(vulns, VulnsFromAffectedComponents(c.Purl, c.Components)...)
	}
	return vulns, nil
}

func (comparer *PurlComparer) getDB(ctx context.Context, tx shared.DB) shared.DB {
	if tx != nil {
		return tx.WithContext(ctx)
	}
	return comparer.db.WithContext(ctx)
}

// flush cache externally (e.g. vulndb import)
func (comparer *PurlComparer) FlushCache() {
	comparer.cache.Flush()
}

type AffectedComponentsCache struct {
	disabled   bool
	generation int
	mutex      *sync.RWMutex
	cache      *expirable.LRU[string, []models.AffectedComponent]
}

const defaultCacheSize = 3000 // about 20% of all components (20/80 rule)

// cache Size is the maximum number of elements held at one time
// if 0 is provided the cache gets disabled
// if nil is provided the default is used
func NewAffectedComponentsCache(cacheSize *int) *AffectedComponentsCache {
	disabled := false
	if cacheSize == nil {
		cacheSize = new(defaultCacheSize) // nil used the default value
	} else if *cacheSize == 0 {
		disabled = true // 0 disables the cache
	}

	return &AffectedComponentsCache{
		disabled: disabled,
		mutex:    &sync.RWMutex{},
		cache:    expirable.NewLRU[string, []models.AffectedComponent](*cacheSize, nil, 0),
	}
}

func (acc *AffectedComponentsCache) Flush() {
	if acc.disabled {
		return
	}
	acc.mutex.Lock()
	defer acc.mutex.Unlock()
	acc.generation++
	acc.cache.Purge()
}

func (acc *AffectedComponentsCache) GetCurrentGeneration() int {
	if acc.disabled {
		return 0
	}
	acc.mutex.RLock()
	defer acc.mutex.RUnlock()
	return acc.generation
}

func (acc *AffectedComponentsCache) GetByCandidate(candidate *candidate) ([]models.AffectedComponent, bool) {
	if acc.disabled {
		return nil, false
	}
	return acc.cache.Get(candidate.cacheKey())
}

func (acc *AffectedComponentsCache) SetForCandidates(candidates []*candidate, candidatesGeneration int) {
	if acc.disabled {
		return
	}
	// avoid cache poisoning with outdated values
	acc.mutex.RLock()
	defer acc.mutex.RUnlock()
	if candidatesGeneration != acc.generation {
		return
	}

	for i := range candidates {
		acc.cache.Add(candidates[i].cacheKey(), candidates[i].Components)
	}
}

// resolveCandidates looks up the affected components for every purl that can
// match anything at all, in the order the purls were requested.
//
// Rather than querying per purl, the purls are grouped by "query shape" (how
// their version string has to be interpreted plus the ecosystem pattern their
// distro qualifier implies) and one lookup runs per shape. A container SBOM with
// a thousand packages typically collapses to a handful of queries.
func (comparer *PurlComparer) resolveCandidates(ctx context.Context, tx shared.DB, purls []packageurl.PackageURL) ([]*candidate, error) {
	candidates := make([]*candidate, 0, len(purls))
	if len(purls) == 0 {
		return candidates, nil
	}

	type shapeGroup struct {
		shape      queryShape
		candidates []*candidate
	}
	byShape := make(map[string]*shapeGroup)
	cacheUsage := 0

	// get the current generation of the cache to ensure consistency
	currentGeneration := comparer.cache.GetCurrentGeneration()

	for _, purl := range purls {
		c := newCandidate(purl)
		if c.matchCtx.HowToInterpretVersionString == normalize.EmptyVersion {
			continue // No version = no results
		}

		ac, ok := comparer.cache.GetByCandidate(c) // read from cache if possible
		if ok {
			cacheUsage++
			c.Components = ac
		}

		candidates = append(candidates, c)
		if !ok {
			key := c.shape.key()
			group, exists := byShape[key]
			if !exists {
				group = &shapeGroup{shape: c.shape}
				byShape[key] = group
			}
			group.candidates = append(group.candidates, c)
		}
	}

	// only non cached purls are now in the byShape map (if all were cached we skip the loop)
	for _, group := range byShape {
		componentsByKey, err := comparer.matchAffectedComponents(ctx, tx, group.shape, group.candidates)
		if err != nil {
			return nil, err
		}
		for _, c := range group.candidates {
			c.Components = componentsByKey[c.lookupKey()]
		}
	}

	// only cache after every shape is finished
	comparer.cache.SetForCandidates(candidates, currentGeneration)

	// the candidates are in request order, whereas byShape is not
	return candidates, nil
}

// matchAffectedComponents runs the lookup for one query shape and returns the
// matching affected components per candidate lookup key, with the same preloads
// GetAffectedComponents uses.
func (comparer *PurlComparer) matchAffectedComponents(ctx context.Context, tx shared.DB, shape queryShape, candidates []*candidate) (map[string][]models.AffectedComponent, error) {
	seen := make(map[string]struct{}, len(candidates))
	searchPurls := make([]string, 0, len(candidates))
	versions := make([]string, 0, len(candidates))
	originalVersions := make([]string, 0, len(candidates))
	semvers := make([][]byte, 0, len(candidates))
	for _, c := range candidates {
		key := c.lookupKey()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		searchPurls = append(searchPurls, c.matchCtx.SearchPurl)
		versions = append(versions, c.matchCtx.NormalizedVersion)
		originalVersions = append(originalVersions, c.matchCtx.OriginalVersion)

		// only semver shapes compare against the semver range columns
		var semver []byte
		if shape.interpretation == normalize.SemanticVersionString {
			var err error
			if semver, err = normalize.SemverToBytes(c.matchCtx.NormalizedVersion); err != nil {
				return nil, errors.Wrap(err, "could not encode semver")
			}
		}
		semvers = append(semvers, semver)
	}

	args := []any{searchPurls, versions, originalVersions, semvers}

	var ecosystemCondition string
	if len(shape.ecosystemPattern) > 0 {
		// numbered placeholder, so that GORM passes the arrays above through
		// verbatim instead of expanding the slices into one placeholder per element
		ecosystemCondition = fmt.Sprintf("ac.ecosystem LIKE ANY($%d)", len(args)+1)
		args = append(args, pq.Array(shape.ecosystemPattern))
	}

	// Selecting the ids plus the columns the ecosystem specific version check
	// needs keeps the joined result small - the rows are hydrated by a second
	// query using preloads AFTER filtering
	const selectList = `SELECT q.purl, q.version, q.original_version, ac.id,
			ac.purl AS component_purl,
			ac.version AS component_version,
			ac.version_introduced AS component_version_introduced,
			ac.version_fixed AS component_version_fixed
		FROM affected_components ac JOIN q ON ac.purl = q.purl`

	// One branch per version predicate, combined with UNION ALL. The predicates are
	// mutually exclusive, so this returns exactly the rows a single ORed WHERE would -
	// duplicates included - while letting each branch use its own index.
	branches := make([]string, 0, 2)
	for _, predicate := range repositories.BatchedVersionPredicates(shape.interpretation) {
		conditions := make([]string, 0, 2)
		if predicate != "" {
			conditions = append(conditions, predicate)
		}
		if ecosystemCondition != "" {
			conditions = append(conditions, ecosystemCondition)
		}

		branch := selectList
		if len(conditions) > 0 {
			branch += " WHERE " + strings.Join(conditions, " AND ")
		}
		branches = append(branches, branch)
	}

	// The wanted packages are unnested once in a CTE so every branch joins the same rows.
	query := `WITH q AS (
			SELECT unnest($1::text[]) AS purl, unnest($2::text[]) AS version, unnest($3::text[]) AS original_version, unnest($4::bytea[]) AS semver
		) ` + strings.Join(branches, " UNION ALL ")

	var matches []struct {
		Purl            string
		Version         string
		OriginalVersion string
		ID              int64

		// used for filtering
		ComponentPurl              string
		ComponentVersion           *string
		ComponentVersionIntroduced *string
		ComponentVersionFixed      *string
	}
	if err := comparer.getDB(ctx, tx).Raw(query, args...).Scan(&matches).Error; err != nil {
		slog.Error("error executing batched affected components query", "error", err, "interpretation", shape.interpretation)
		return nil, errors.Wrap(err, "could not match affected components")
	}

	// filter versions before preloading to keep the preload small
	if shape.interpretation == normalize.EcosystemSpecificVersion {
		narrowed := matches[:0]
		for _, match := range matches {
			if matchesEcosystemVersionRange(match.ComponentPurl, match.ComponentVersion, match.ComponentVersionIntroduced, match.ComponentVersionFixed, match.Version) {
				narrowed = append(narrowed, match)
			}
		}
		matches = narrowed
	}

	if len(matches) == 0 {
		return nil, nil
	}

	ids := make([]int64, 0, len(matches))
	for _, match := range matches {
		ids = append(ids, match.ID)
	}

	// build the hydration query using all preloads from purl comparer
	hydrateQuery := comparer.getDB(ctx, tx).Model(&models.AffectedComponent{}).
		Where("id = ANY(?)", pq.Array(ids))
	for _, preload := range comparer.preloads {
		hydrateQuery = preload(hydrateQuery)
	}

	var components []models.AffectedComponent
	if err := hydrateQuery.Find(&components).Error; err != nil {
		slog.Error("error loading affected components", "error", err)
		return nil, errors.Wrap(err, "could not load affected components")
	}

	componentsByID := make(map[int64]models.AffectedComponent, len(components))
	for _, component := range components {
		componentsByID[component.ID] = component
	}

	componentsByKey := make(map[string][]models.AffectedComponent, len(candidates))
	for _, match := range matches {
		if component, ok := componentsByID[match.ID]; ok {
			key := match.Purl + "@" + match.Version + "@" + match.OriginalVersion
			componentsByKey[key] = append(componentsByKey[key], component)
		}
	}
	return componentsByKey, nil
}

func VulnsFromAffectedComponents(purl packageurl.PackageURL, affectedComponents []models.AffectedComponent) []models.VulnInPackage {
	// Pre-allocate with estimated capacity
	vulnerabilities := make([]models.VulnInPackage, 0, len(affectedComponents))

	// transform the affected packages to the vulnInPackage struct
	for _, affectedComponent := range affectedComponents {
		for _, cve := range affectedComponent.CVE {
			// the daemon scan filters withdrawn cves as well
			if cve.Withdrawn != nil {
				continue
			}
			fixed := affectedComponent.SemverFixed.StringPtr()
			if fixed == nil {
				fixed = affectedComponent.VersionFixed
			}

			// append the cve to the vulnerabilities
			vulnerabilities = append(vulnerabilities, models.VulnInPackage{
				CVEID:        cve.CVE,
				Purl:         purl,
				CVE:          cve,
				FixedVersion: fixed,
			})
		}
	}

	return deduplicateByAlias(vulnerabilities)
}

// deduplicateByAlias removes duplicate vulnerabilities caused by CVE aliasing.
// When the same vulnerability is reported under multiple CVE IDs (aliases),
// this function keeps only the canonical one to avoid double-counting.
//
// Rules:
//   - If A --alias--> B exists, keep A (source) and remove B (target)
//   - If bidirectional (A --alias--> B and B --alias--> A), keep the lexicographically smaller one
func deduplicateByAlias(vulns []models.VulnInPackage) []models.VulnInPackage {
	if len(vulns) <= 1 {
		return vulns
	}

	// Build a map of CVE ID to its vuln for quick lookup
	vulnMap := make(map[string]models.VulnInPackage)
	for _, v := range vulns {
		vulnMap[v.CVEID] = v
	}

	// Build alias graph: source -> set of targets
	// A CVE "points to" its aliases (targets)
	aliasTargets := make(map[string]map[string]bool)
	for _, v := range vulns {
		for _, rel := range v.CVE.Relationships {
			if rel.RelationshipType == "alias" {
				if aliasTargets[rel.SourceCVE] == nil {
					aliasTargets[rel.SourceCVE] = make(map[string]bool)
				}
				aliasTargets[rel.SourceCVE][rel.TargetCVE] = true
			}
		}
	}

	// Determine which CVEs to exclude
	exclude := make(map[string]bool)
	for _, v := range vulns {
		cveID := v.CVEID

		// Skip if already marked for exclusion
		if exclude[cveID] {
			continue
		}

		// Check if any other CVE in our result set aliases to this one
		for otherCVE := range vulnMap {
			if otherCVE == cveID {
				continue
			}

			// Check if otherCVE --alias--> cveID
			if aliasTargets[otherCVE][cveID] {
				// Check for bidirectional alias
				if aliasTargets[cveID][otherCVE] {
					// Bidirectional: keep lexicographically smaller
					if cveID > otherCVE {
						exclude[cveID] = true
					}
				} else {
					// Unidirectional: cveID is a target, exclude it
					exclude[cveID] = true
				}
				break
			}
		}
	}

	// Build result excluding duplicates
	result := make([]models.VulnInPackage, 0, len(vulns)-len(exclude))
	for _, v := range vulns {
		if !exclude[v.CVEID] {
			result = append(result, v)
		}
	}

	return result
}

// apply ecosystem specific filter to an individual affected component
func matchesEcosystemVersionRange(purlWithoutVersion string, version, versionIntroduced, versionFixed *string, lookingForVersion string) bool {
	purl, err := packageurl.FromString(purlWithoutVersion)
	if err != nil {
		slog.Warn("invalid purl, skipping affected component")
		return false
	}
	match, err := normalize.CheckVersionInRange(version, versionIntroduced, versionFixed, lookingForVersion, purl.Type)
	if err != nil {
		slog.Warn("could not check version for affected component", "error", err, "lookingForVersion", lookingForVersion, "purl", purlWithoutVersion, "introduced", utils.OrDefault(versionIntroduced, "<nil>"), "fixed", utils.OrDefault(versionFixed, "<nil>"))
		return false
	}
	return match
}
