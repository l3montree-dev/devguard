package repositories

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/package-url/packageurl-go"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/shared"
)

type statisticsRepository struct {
	createBatchSize int
	db              *gorm.DB
}

func NewStatisticsRepository(db *gorm.DB) *statisticsRepository {
	return &statisticsRepository{
		db: db,
	}
}

var _ shared.StatisticsRepository = (*statisticsRepository)(nil)

func (r *statisticsRepository) GetDB(ctx context.Context, tx *gorm.DB) *gorm.DB {
	if tx != nil {
		return tx.Session(&gorm.Session{CreateBatchSize: r.createBatchSize})
	}
	return r.db.Session(&gorm.Session{Context: ctx, CreateBatchSize: r.createBatchSize})
}

var remediationEvents = []dtos.VulnEventType{
	dtos.EventTypeAccepted,
	dtos.EventTypeFixed,
	dtos.EventTypeFalsePositive,
}

var openEvents = []dtos.VulnEventType{
	dtos.EventTypeDetected,
	dtos.EventTypeReopened,
}

func (r *statisticsRepository) AverageFixingTimes(ctx context.Context, tx *gorm.DB, artifactID *uuid.UUID, assetVersionID uuid.UUID) (dtos.RemediationTimeAverages, error) {
	results := dtos.RemediationTimeAverages{}

	var err error

	if artifactID == nil {
		err = r.GetDB(ctx, tx).Raw(`
WITH events AS (
	SELECT
		dependency_vulns.risk_assessment,
		c.cvss,
		fe.type,
		fe.created_at,
		LAG(fe.type)       OVER (PARTITION BY dependency_vulns.id ORDER BY fe.created_at) AS prev_type,
		LAG(fe.created_at) OVER (PARTITION BY dependency_vulns.id ORDER BY fe.created_at) AS prev_created_at
	FROM dependency_vulns
	JOIN vuln_events fe ON fe.dependency_vuln_id = dependency_vulns.id OR fe.asset_signature = dependency_vulns.asset_signature
	LEFT JOIN cves c ON dependency_vulns.cve_id = c.cve
	WHERE fe.type = ANY (?)
	AND dependency_vulns.asset_version_id = ?
)
SELECT
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE risk_assessment >= 0  AND risk_assessment <  4)),0)  AS risk_avg_low,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE risk_assessment >= 4  AND risk_assessment <  7)),0)  AS risk_avg_medium,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE risk_assessment >= 7  AND risk_assessment <  9)),0)  AS risk_avg_high,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE risk_assessment >= 9  AND risk_assessment <= 10)),0) AS risk_avg_critical,

	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE cvss >= 0  AND cvss <  4)),0)  AS cvss_avg_low,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE cvss >= 4  AND cvss <  7)),0)  AS cvss_avg_medium,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE cvss >= 7  AND cvss <  9)),0)  AS cvss_avg_high,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE cvss >= 9  AND cvss <= 10)),0) AS cvss_avg_critical
FROM events
WHERE type = ANY (?) AND prev_type = ANY (?);`, pq.Array(append(remediationEvents, openEvents...)), assetVersionID, pq.Array(remediationEvents), pq.Array(openEvents)).Find(&results).Error
	} else {
		err = r.GetDB(ctx, tx).Raw(`
WITH events AS (
	SELECT
		dependency_vulns.risk_assessment,
		c.cvss,
		fe.type,
		fe.created_at,
		LAG(fe.type)       OVER (PARTITION BY dependency_vulns.id ORDER BY fe.created_at) AS prev_type,
		LAG(fe.created_at) OVER (PARTITION BY dependency_vulns.id ORDER BY fe.created_at) AS prev_created_at
	FROM dependency_vulns
	JOIN vuln_events fe ON fe.dependency_vuln_id = dependency_vulns.id OR fe.asset_signature = dependency_vulns.asset_signature
	LEFT JOIN cves c ON dependency_vulns.cve_id = c.cve
	JOIN (
		SELECT DISTINCT artifact_dependency_vulns.dependency_vuln_id
		FROM artifact_dependency_vulns
		WHERE artifact_dependency_vulns.artifact_id = ?
	) AS adv ON dependency_vulns.id = adv.dependency_vuln_id
	WHERE fe.type = ANY (?)
	AND dependency_vulns.asset_version_id = ?
)
SELECT
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE risk_assessment >= 0  AND risk_assessment <  4)),0)  AS risk_avg_low,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE risk_assessment >= 4  AND risk_assessment <  7)),0)  AS risk_avg_medium,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE risk_assessment >= 7  AND risk_assessment <  9)),0)  AS risk_avg_high,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE risk_assessment >= 9  AND risk_assessment <= 10)),0) AS risk_avg_critical,

	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE cvss >= 0  AND cvss <  4)),0)  AS cvss_avg_low,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE cvss >= 4  AND cvss <  7)),0)  AS cvss_avg_medium,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE cvss >= 7  AND cvss <  9)),0)  AS cvss_avg_high,
	COALESCE(EXTRACT(EPOCH FROM AVG(created_at - prev_created_at) FILTER (WHERE cvss >= 9  AND cvss <= 10)),0) AS cvss_avg_critical
FROM events
WHERE type = ANY (?) AND prev_type = ANY (?);`, *artifactID, pq.Array(append(remediationEvents, openEvents...)), assetVersionID, pq.Array(remediationEvents), pq.Array(openEvents)).Find(&results).Error
	}

	return results, err
}

func (r *statisticsRepository) CVESWithKnownExploitsInAssetVersion(ctx context.Context, tx *gorm.DB, assetVersion models.AssetVersion) ([]models.CVE, error) {
	var cves []models.CVE

	//Query to find all CVE in the vulnerabilities for which an exploit exists
	err := r.GetDB(ctx, tx).Raw("SELECT c.* FROM dependency_vulns d JOIN cves c ON d.cve_id = c.cve WHERE  EXISTS (SELECT id FROM exploits e WHERE d.cve_id = e.cve_id) AND d.asset_version_id = ?  AND d.state = 'open';", assetVersion.ID).Find(&cves).Error
	if err != nil {
		return cves, err
	}

	return cves, nil
}

// The sboms a malicious package query searches, as the scope is the only
// difference between the lists of some artifacts and the whole instance.
func sbomsOfArtifacts(artifactIDs []uuid.UUID) clause.Expr {
	return gorm.Expr("SELECT artifact_id, root_subtree_hash FROM sboms WHERE artifact_id = ANY (?)", pq.Array(artifactIDs))
}

func sbomsOfInstance() clause.Expr {
	return gorm.Expr("SELECT artifact_id, root_subtree_hash FROM sboms")
}

// The regexes of the malicious package queries spell "?" as \x3F and {0,1}: gorm binds every
// literal "?" in the SQL text as a positional placeholder, string literals included.

const maliciousSemverRangeCandidatesSQL = `
	WITH RECURSIVE scoped_sboms AS (
		@sboms
	), dependencies AS (
		SELECT e.direct_dependency_subtree_hash AS node_hash
		FROM sbom_merkle_edges e
		WHERE e.subtree_hash IN (SELECT root_subtree_hash FROM scoped_sboms)
		UNION
		SELECT e.direct_dependency_subtree_hash
		FROM dependencies d
		JOIN sbom_merkle_edges e ON e.subtree_hash = d.node_hash
	), purls AS (
		SELECT DISTINCT n.component_id
		FROM dependencies d
		JOIN sbom_merkle_nodes n ON n.node_hash = d.node_hash
	)
	SELECT n.component_id, m.malicious_package_id, m.semver_introduced, m.semver_fixed
	FROM purls n
	JOIN malicious_affected_components m
		-- the purl without its version, qualifiers and subpath
		ON m.purl = regexp_replace(n.component_id, '@[^@/\x3F#]*([\x3F#].*){0,1}$', '')
	WHERE m.version IS NULL
	AND (m.semver_introduced IS NOT NULL OR m.semver_fixed IS NOT NULL)`

// The semver range matches cannot be computed in SQL because components carry no
// encoded semver, so they are resolved in Go (see findMaliciousSemverRangeMatches) and
// passed in as two parallel arrays.
const maliciousPackagesSQL = `
	WITH RECURSIVE scoped_sboms AS (
		@sboms
	), dependencies AS (
		SELECT e.direct_dependency_subtree_hash AS node_hash
		FROM sbom_merkle_edges e
		WHERE e.subtree_hash IN (SELECT root_subtree_hash FROM scoped_sboms)
		UNION
		SELECT e.direct_dependency_subtree_hash
		FROM dependencies d
		JOIN sbom_merkle_edges e ON e.subtree_hash = d.node_hash
	), dependency_nodes AS (
		SELECT n.node_hash, n.component_id
		FROM dependencies d
		JOIN sbom_merkle_nodes n ON n.node_hash = d.node_hash
	), purls AS (
		SELECT DISTINCT component_id FROM dependency_nodes
	), malicious AS (
		SELECT n.component_id, m.malicious_package_id
		FROM purls n
		JOIN malicious_affected_components m
			-- the purl without its version, qualifiers and subpath
			ON m.purl = regexp_replace(n.component_id, '@[^@/\x3F#]*([\x3F#].*){0,1}$', '')
			AND (
				-- exactly the version of the purl is affected
				m.version = substring(n.component_id FROM '@([^@/\x3F#]*)([\x3F#].*){0,1}$')
				-- or all versions are
				OR (
					m.version IS NULL
					AND m.semver_introduced IS NULL
					AND m.semver_fixed IS NULL
					AND m.version_introduced IS NULL
					AND m.version_fixed IS NULL
				)
			)
		UNION
		SELECT component_id, malicious_package_id
		FROM unnest(CAST(@rangeComponentIDs AS text[]), CAST(@rangeMaliciousPackageIDs AS text[])) AS r(component_id, malicious_package_id)
	), containing AS (
		-- walks from the malicious components up to the roots of the sboms
		SELECT component_id, node_hash AS ancestor_hash
		FROM dependency_nodes
		WHERE component_id IN (SELECT component_id FROM malicious)
		UNION
		SELECT c.component_id, e.subtree_hash
		FROM containing c
		JOIN sbom_merkle_edges e ON e.direct_dependency_subtree_hash = c.ancestor_hash
	)
	SELECT DISTINCT
		m.malicious_package_id,
		m.component_id AS component,
		o.slug AS org_slug,
		art.id AS artifact_id,
		art.artifact_name,
		av.name AS asset_version_name,
		av.slug AS asset_version_slug,
		av.type AS asset_version_type,
		a.id AS asset_id,
		a.name AS asset_name,
		a.slug AS asset_slug,
		p.id AS project_id,
		p.slug AS project_slug
	FROM malicious m
	JOIN containing c ON c.component_id = m.component_id
	JOIN scoped_sboms s ON s.root_subtree_hash = c.ancestor_hash
	JOIN artifacts art ON art.id = s.artifact_id
	JOIN asset_versions av ON av.id = art.asset_version_id
	JOIN assets a ON a.id = art.asset_id
	JOIN projects p ON p.id = a.project_id
	JOIN organizations o ON o.id = p.organization_id`

type maliciousSemverRangeCandidate struct {
	ComponentID        string
	MaliciousPackageID string
	SemverIntroduced   *normalize.Semver
	SemverFixed        *normalize.Semver
}

func (r *statisticsRepository) findMaliciousSemverRangeMatches(ctx context.Context, tx *gorm.DB, sboms clause.Expr) (componentIDs []string, maliciousPackageIDs []string, err error) {
	var candidates []maliciousSemverRangeCandidate
	if err := r.GetDB(ctx, tx).Raw(maliciousSemverRangeCandidatesSQL, map[string]any{"sboms": sboms}).Scan(&candidates).Error; err != nil {
		return nil, nil, err
	}

	componentIDs = []string{}
	maliciousPackageIDs = []string{}
	for _, c := range candidates {
		if componentInSemverRange(c.ComponentID, c.SemverIntroduced, c.SemverFixed) {
			componentIDs = append(componentIDs, c.ComponentID)
			maliciousPackageIDs = append(maliciousPackageIDs, c.MaliciousPackageID)
		}
	}
	return componentIDs, maliciousPackageIDs, nil
}

// Unlike the dependency firewall, an unparseable version is not counted as
// malicious: the dashboard would otherwise list false positives.
func componentInSemverRange(componentID string, introduced, fixed *normalize.Semver) bool {
	purl, err := packageurl.FromString(componentID)
	if err != nil || purl.Version == "" {
		return false
	}
	inRange, err := normalize.SemverInRange(purl.Version, introduced, fixed)
	return err == nil && inRange
}

func (r *statisticsRepository) GetArtifactSummary(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, scannedSince time.Time) (dtos.ArtifactSummary, error) {
	summary := dtos.ArtifactSummary{}
	err := r.GetDB(ctx, tx).Raw(`
	WITH scope AS (
		SELECT art.id, art.asset_id, art.asset_version_id, a.project_id
		FROM artifacts art
		JOIN assets a ON a.id = art.asset_id
		WHERE art.id = ANY (@artifactIDs)
	), structure AS (
		SELECT
			COUNT(DISTINCT project_id) AS num_projects,
			COUNT(DISTINCT asset_id) AS num_assets,
			COUNT(DISTINCT asset_version_id) AS num_asset_versions,
			COUNT(*) AS num_artifacts,
			COUNT(*) FILTER (WHERE EXISTS (SELECT 1 FROM sboms s WHERE s.artifact_id = scope.id AND s.updated_at >= @scannedSince)) AS scanned_artifacts
		FROM scope
	), contacts AS (
		SELECT COUNT(contact.label) AS assets_with_contact
		FROM assets a
		JOIN projects p ON p.id = a.project_id
		LEFT JOIN LATERAL (@contactOfAsset) contact ON true
		WHERE a.id IN (SELECT asset_id FROM scope)
	), vulns AS (
		SELECT
			COUNT(*) FILTER (WHERE coalesce(dv.component_fixed_version, '') <> '') AS fixable,
			COUNT(*) FILTER (WHERE coalesce(dv.component_fixed_version, '') <> '' AND coalesce(dv.direct_dependency_fixed_version, '') <> '') AS quick_fixable
		FROM artifact_dependency_vulns adv
		JOIN dependency_vulns dv ON dv.id = adv.dependency_vuln_id
		WHERE adv.artifact_id = ANY (@artifactIDs)
		AND dv.state = 'open'
	)
	SELECT * FROM structure, contacts, vulns`, map[string]any{
		"artifactIDs":    pq.Array(artifactIDs),
		"scannedSince":   scannedSince,
		"contactOfAsset": gorm.Expr(assetContactSQL),
	}).Scan(&summary).Error
	return summary, err
}

const maxRiskAggregates = "MAX(risk) AS max_risk, MAX(cvss) AS max_cvss"

// Below a single CVE the CVSS is always the same, so only the risk is sortable.
var riskTreeSortColumns = map[string]string{"maxRisk": "max_risk"}

// The rows are packages, an artifact is sorted by its highest risk like the levels above.
var riskTreeItemSortColumns = map[string]string{"maxRisk": "MAX(risk) OVER (PARTITION BY artifact_name)"}

var artifactTreeSortColumns = map[string]string{
	"critical":            "critical_risk",
	"criticalCvss":        "critical_cvss",
	"knownExploitedVulns": "known_exploited_vulns",
	"fixable":             "fixable",
	"quickFixable":        "quick_fixable",
}

func (r *statisticsRepository) GetArtifactTreeLevel(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, parentID *uuid.UUID, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[dtos.ArtifactTreeNode], error) {
	return findProjectTreeLevel[dtos.ArtifactTreeNode](r.GetDB(ctx, tx), artifactIDs, parentID, func(artifactIDs []uuid.UUID) *gorm.DB {
		return r.artifactStatisticsQuery(ctx, tx, artifactIDs, search)
	}, `
		SUM(open_vulns) AS open_vulns,
		SUM(known_exploited_vulns) AS known_exploited_vulns,
		SUM(fixable) AS fixable,
		SUM(quick_fixable) AS quick_fixable,
		SUM(low_risk) AS low_risk,
		SUM(medium_risk) AS medium_risk,
		SUM(high_risk) AS high_risk,
		SUM(critical_risk) AS critical_risk,
		SUM(low_cvss) AS low_cvss,
		SUM(medium_cvss) AS medium_cvss,
		SUM(high_cvss) AS high_cvss,
		SUM(critical_cvss) AS critical_cvss`, pageInfo, searchOrder(sort, artifactTreeSortColumns, "open_vulns DESC, name ASC, id ASC"))
}

func (r *statisticsRepository) GetAssetVersionsForAsset(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, assetPath string, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[dtos.GroupWithItems[dtos.ArtifactStatistics]], error) {
	return findAssetVersionsPaged(r.GetDB(ctx, tx), artifactIDs, assetPath, func(artifactIDs []uuid.UUID) *gorm.DB {
		return r.artifactStatisticsQuery(ctx, tx, artifactIDs, search)
	}, `
		SUM(open_vulns) AS open_vulns,
		SUM(critical_risk) AS critical_risk,
		SUM(critical_cvss) AS critical_cvss,
		SUM(known_exploited_vulns) AS known_exploited_vulns,
		SUM(fixable) AS fixable,
		SUM(quick_fixable) AS quick_fixable`,
		pageInfo,
		searchOrder(sort, artifactTreeSortColumns, "open_vulns DESC, group_key ASC"),
		searchOrder(sort, artifactTreeSortColumns, "open_vulns DESC, artifact_name ASC"),
		func(artifact dtos.ArtifactStatistics) string { return artifact.AssetVersionSlug })
}

func (r *statisticsRepository) artifactStatisticsQuery(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, search string) *gorm.DB {
	query := r.GetDB(ctx, tx).Raw(`
	WITH vulns AS (
		SELECT adv.artifact_id,
			COUNT(*) AS open_vulns,
			COUNT(*) FILTER (WHERE c.cisa_exploit_add IS NOT NULL OR c.euvd_exploit_add IS NOT NULL) AS known_exploited_vulns,
			COUNT(*) FILTER (WHERE coalesce(dv.component_fixed_version, '') <> '') AS fixable,
			COUNT(*) FILTER (WHERE coalesce(dv.component_fixed_version, '') <> '' AND coalesce(dv.direct_dependency_fixed_version, '') <> '') AS quick_fixable,
			COUNT(*) FILTER (WHERE dv.risk_assessment >= 0 AND dv.risk_assessment < 4) AS low_risk,
			COUNT(*) FILTER (WHERE dv.risk_assessment >= 4 AND dv.risk_assessment < 7) AS medium_risk,
			COUNT(*) FILTER (WHERE dv.risk_assessment >= 7 AND dv.risk_assessment < 9) AS high_risk,
			COUNT(*) FILTER (WHERE dv.risk_assessment >= 9 AND dv.risk_assessment <= 10) AS critical_risk,
			COUNT(*) FILTER (WHERE c.cvss >= 0 AND c.cvss < 4) AS low_cvss,
			COUNT(*) FILTER (WHERE c.cvss >= 4 AND c.cvss < 7) AS medium_cvss,
			COUNT(*) FILTER (WHERE c.cvss >= 7 AND c.cvss < 9) AS high_cvss,
			COUNT(*) FILTER (WHERE c.cvss >= 9 AND c.cvss <= 10) AS critical_cvss
		FROM artifact_dependency_vulns adv
		JOIN dependency_vulns dv ON dv.id = adv.dependency_vuln_id
		LEFT JOIN cves c ON c.cve = dv.cve_id
		WHERE adv.artifact_id = ANY (@artifactIDs)
		AND dv.state = 'open'
		GROUP BY adv.artifact_id
	)
	SELECT
		art.id AS artifact_id,
		art.artifact_name,
		av.name AS asset_version_name,
		av.slug AS asset_version_slug,
		av.type AS asset_version_type,
		a.id AS asset_id,
		a.name AS asset_name,
		a.slug AS asset_slug,
		p.id AS project_id,
		p.slug AS project_slug,
		COALESCE(v.open_vulns, 0) AS open_vulns,
		COALESCE(v.known_exploited_vulns, 0) AS known_exploited_vulns,
		COALESCE(v.fixable, 0) AS fixable,
		COALESCE(v.quick_fixable, 0) AS quick_fixable,
		COALESCE(v.low_risk, 0) AS low_risk,
		COALESCE(v.medium_risk, 0) AS medium_risk,
		COALESCE(v.high_risk, 0) AS high_risk,
		COALESCE(v.critical_risk, 0) AS critical_risk,
		COALESCE(v.low_cvss, 0) AS low_cvss,
		COALESCE(v.medium_cvss, 0) AS medium_cvss,
		COALESCE(v.high_cvss, 0) AS high_cvss,
		COALESCE(v.critical_cvss, 0) AS critical_cvss
	FROM artifacts art
	JOIN asset_versions av ON av.id = art.asset_version_id
	JOIN assets a ON a.id = art.asset_id
	JOIN projects p ON p.id = a.project_id
	LEFT JOIN vulns v ON v.artifact_id = art.id
	WHERE art.id = ANY (@artifactIDs)`, map[string]any{"artifactIDs": pq.Array(artifactIDs)})

	return searchSubquery(r.GetDB(ctx, tx), query, search, "artifact_name", "asset_name", "asset_version_name")
}

// One row per artifact, CVE and component: a dependency vuln exists once per
// path, the highest risk path represents them.
func (r *statisticsRepository) knownExploitedVulnsQuery(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, search string) *gorm.DB {
	query := r.GetDB(ctx, tx).Raw(`
	SELECT DISTINCT ON (adv.artifact_id, dv.cve_id, dv.component_purl)
		art.id AS artifact_id,
		art.artifact_name,
		av.name AS asset_version_name,
		av.slug AS asset_version_slug,
		av.type AS asset_version_type,
		a.id AS asset_id,
		a.name AS asset_name,
		a.slug AS asset_slug,
		p.id AS project_id,
		p.slug AS project_slug,
		dv.id,
		dv.cve_id,
		COALESCE(c.cvss, 0) AS cvss,
		COALESCE(dv.risk_assessment, 0) AS risk,
		dv.component_purl
	FROM artifact_dependency_vulns adv
	JOIN dependency_vulns dv ON dv.id = adv.dependency_vuln_id
	JOIN cves c ON c.cve = dv.cve_id
	JOIN artifacts art ON art.id = adv.artifact_id
	JOIN asset_versions av ON av.id = art.asset_version_id
	JOIN assets a ON a.id = art.asset_id
	JOIN projects p ON p.id = a.project_id
	WHERE adv.artifact_id = ANY (?)
	AND dv.state = 'open'
	AND (c.cisa_exploit_add IS NOT NULL OR c.euvd_exploit_add IS NOT NULL)
	ORDER BY adv.artifact_id, dv.cve_id, dv.component_purl, dv.risk_assessment DESC NULLS LAST, dv.id`, pq.Array(artifactIDs))

	return searchSubquery(r.GetDB(ctx, tx), query, search, "cve_id", "component_purl", "artifact_name")
}

func (r *statisticsRepository) GetKnownExploitedCVEsForArtifacts(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[dtos.Group], error) {
	return findGroupsPaged(r.knownExploitedVulnsQuery(ctx, tx, artifactIDs, search), grouping{
		key:   "cve_id",
		total: "COUNT(DISTINCT artifact_id)",
		extra: maxRiskAggregates,
	}, pageInfo, searchOrder(sort, map[string]string{
		"maxRisk": "max_risk",
		"maxCvss": "max_cvss",
	}, "max_risk DESC, group_key ASC"))
}

func (r *statisticsRepository) GetKnownExploitedCVETreeLevel(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, cveID string, parentID *uuid.UUID, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[dtos.KnownExploitedTreeNode], error) {
	return findProjectTreeLevel[dtos.KnownExploitedTreeNode](r.GetDB(ctx, tx), artifactIDs, parentID, func(artifactIDs []uuid.UUID) *gorm.DB {
		return r.knownExploitedVulnsQuery(ctx, tx, artifactIDs, search).Where("cve_id = ?", cveID)
	}, maxRiskAggregates, pageInfo, searchOrder(sort, riskTreeSortColumns, "max_risk DESC, name ASC, id ASC"))
}

func (r *statisticsRepository) GetAssetVersionsForKnownExploitedCVE(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, cveID string, assetPath string, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[dtos.GroupWithItems[dtos.KnownExploitedVuln]], error) {
	return findAssetVersionsPaged(r.GetDB(ctx, tx), artifactIDs, assetPath, func(artifactIDs []uuid.UUID) *gorm.DB {
		return r.knownExploitedVulnsQuery(ctx, tx, artifactIDs, search).Where("cve_id = ?", cveID)
	}, maxRiskAggregates, pageInfo,
		searchOrder(sort, riskTreeSortColumns, "max_risk DESC, group_key ASC"),
		searchOrder(sort, riskTreeItemSortColumns, "risk DESC, artifact_name ASC, component_purl ASC"),
		func(vuln dtos.KnownExploitedVuln) string { return vuln.AssetVersionSlug })
}

// The semver range matches are resolved once for all artifactIDs, the returned
// query can be built several times for any of them.
func (r *statisticsRepository) maliciousComponentsQuery(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, search string) (artifactRows, error) {
	rangeComponentIDs, rangeMaliciousPackageIDs, err := r.findMaliciousSemverRangeMatches(ctx, tx, sbomsOfArtifacts(artifactIDs))
	if err != nil {
		return nil, fmt.Errorf("could not resolve malicious semver range matches: %w", err)
	}
	return func(artifactIDs []uuid.UUID) *gorm.DB {
		query := r.GetDB(ctx, tx).Raw(maliciousPackagesSQL, map[string]any{
			"sboms":                    sbomsOfArtifacts(artifactIDs),
			"rangeComponentIDs":        pq.Array(rangeComponentIDs),
			"rangeMaliciousPackageIDs": pq.Array(rangeMaliciousPackageIDs),
		})
		return searchSubquery(r.GetDB(ctx, tx), query, search, "component", "malicious_package_id", "artifact_name", "asset_name")
	}, nil
}

func (r *statisticsRepository) GetMaliciousPackagesForArtifacts(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.Group], error) {
	components, err := r.maliciousComponentsQuery(ctx, tx, artifactIDs, search)
	if err != nil {
		return shared.Paged[dtos.Group]{}, err
	}
	return findGroupsPaged(components(artifactIDs), grouping{
		key:   "malicious_package_id",
		total: "COUNT(DISTINCT artifact_id)",
	}, pageInfo, "group_key ASC")
}

func (r *statisticsRepository) GetMaliciousPackageTreeLevel(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, maliciousPackageID string, parentID *uuid.UUID, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.ProjectTreeNode], error) {
	components, err := r.maliciousComponentsQuery(ctx, tx, artifactIDs, search)
	if err != nil {
		return shared.Paged[dtos.ProjectTreeNode]{}, err
	}
	return findProjectTreeLevel[dtos.ProjectTreeNode](r.GetDB(ctx, tx), artifactIDs, parentID, func(artifactIDs []uuid.UUID) *gorm.DB {
		return components(artifactIDs).Where("malicious_package_id = ?", maliciousPackageID)
	}, "COUNT(DISTINCT artifact_id) AS num_artifacts", pageInfo, "name ASC, id ASC")
}

func (r *statisticsRepository) GetAssetVersionsForMaliciousPackage(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, maliciousPackageID string, assetPath string, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.GroupWithItems[dtos.MaliciousComponent]], error) {
	components, err := r.maliciousComponentsQuery(ctx, tx, artifactIDs, search)
	if err != nil {
		return shared.Paged[dtos.GroupWithItems[dtos.MaliciousComponent]]{}, err
	}
	return findAssetVersionsPaged(r.GetDB(ctx, tx), artifactIDs, assetPath, func(artifactIDs []uuid.UUID) *gorm.DB {
		return components(artifactIDs).Where("malicious_package_id = ?", maliciousPackageID)
	}, "", pageInfo, "group_key ASC", "artifact_name ASC, component ASC",
		func(component dtos.MaliciousComponent) string { return component.AssetVersionSlug })
}

func (r *statisticsRepository) GetOutdatedArtifacts(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string) (shared.Paged[dtos.OutdatedArtifact], error) {
	query := r.GetDB(ctx, tx).Raw(`
	SELECT
		art.artifact_name,
		a.name AS asset_name,
		p.slug AS project_slug,
		a.slug AS asset_slug,
		av.slug AS asset_version_slug,
		av.name AS asset_version_name,
		s.last_sbom_at
	FROM artifacts art
	JOIN asset_versions av ON av.id = art.asset_version_id
	JOIN assets a ON a.id = art.asset_id
	JOIN projects p ON p.id = a.project_id
	LEFT JOIN (
		SELECT artifact_id, MAX(updated_at) AS last_sbom_at
		FROM sboms
		WHERE artifact_id = ANY (@artifactIDs)
		GROUP BY artifact_id
	) s ON s.artifact_id = art.id
	WHERE art.id = ANY (@artifactIDs)
	AND (s.last_sbom_at IS NULL OR s.last_sbom_at < NOW() - INTERVAL '30 days')`, map[string]any{"artifactIDs": pq.Array(artifactIDs)})

	return findPaged[dtos.OutdatedArtifact](searchSubquery(r.GetDB(ctx, tx), query, search, "artifact_name", "asset_name"), pageInfo, "last_sbom_at ASC NULLS FIRST, artifact_name ASC, asset_name ASC")
}

func (r *statisticsRepository) GetDependencyInsightsForArtifacts(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID) (dtos.DependencyAverages, []dtos.EcosystemUsage, error) {
	averages := dtos.DependencyAverages{}
	ecosystems := []dtos.EcosystemUsage{}

	if err := r.GetDB(ctx, tx).Raw(`
	WITH RECURSIVE scoped_sboms AS (
		SELECT artifact_id, root_subtree_hash FROM sboms WHERE artifact_id = ANY (@artifactIDs)
	), dependencies AS (
		SELECT e.direct_dependency_subtree_hash AS node_hash
		FROM sbom_merkle_edges e
		WHERE e.subtree_hash IN (SELECT root_subtree_hash FROM scoped_sboms)
		UNION
		SELECT e.direct_dependency_subtree_hash
		FROM dependencies d
		JOIN sbom_merkle_edges e ON e.subtree_hash = d.node_hash
	), purls AS (
		SELECT DISTINCT n.component_id
		FROM dependencies d
		JOIN sbom_merkle_nodes n ON n.node_hash = d.node_hash
	)
	SELECT
		COALESCE(EXTRACT(EPOCH FROM AVG(NOW() - c.published)), 0) AS average_age_seconds,
		COALESCE(AVG(cp.score_card_score), 0) AS average_scorecard_score,
		COUNT(*) AS num_dependencies,
		COUNT(c.published) AS num_dependencies_with_age,
		COUNT(cp.score_card_score) AS num_dependencies_with_scorecard
	FROM purls
	LEFT JOIN components c ON c.id = purls.component_id
	LEFT JOIN component_projects cp ON cp.project_key = c.project_key`, map[string]any{"artifactIDs": pq.Array(artifactIDs)}).Scan(&averages).Error; err != nil {
		return averages, ecosystems, err
	}

	err := r.GetDB(ctx, tx).Raw(`
	WITH RECURSIVE scoped_sboms AS (
		SELECT artifact_id, root_subtree_hash FROM sboms WHERE artifact_id = ANY (@artifactIDs)
	), dependencies AS (
		SELECT e.direct_dependency_subtree_hash AS node_hash
		FROM sbom_merkle_edges e
		WHERE e.subtree_hash IN (SELECT root_subtree_hash FROM scoped_sboms)
		UNION
		SELECT e.direct_dependency_subtree_hash
		FROM dependencies d
		JOIN sbom_merkle_edges e ON e.subtree_hash = d.node_hash
	), purls AS (
		SELECT DISTINCT n.component_id
		FROM dependencies d
		JOIN sbom_merkle_nodes n ON n.node_hash = d.node_hash
	)
	SELECT ecosystem, COUNT(*) AS absolute, COUNT(*) * 100.0 / SUM(COUNT(*)) OVER () AS percentage
	FROM (
		SELECT split_part(split_part(component_id, ':', 2), '/', 1) AS ecosystem
		FROM purls
		WHERE component_id LIKE 'pkg:%'
	) purl_ecosystems
	WHERE ecosystem ~ '^[a-z][a-z0-9+-\.]+$'
	GROUP BY ecosystem
	ORDER BY COUNT(*) DESC`, map[string]any{"artifactIDs": pq.Array(artifactIDs)}).Find(&ecosystems).Error
	return averages, ecosystems, err
}

func (r *statisticsRepository) GetInstanceUsageStatistics(ctx context.Context, tx *gorm.DB) (dtos.InstanceUsageStatistics, error) {
	var instanceStatistics dtos.InstanceUsageStatistics

	err := r.GetDB(ctx, tx).Raw(`
    SELECT
        (SELECT COUNT(*) FROM public.organizations) AS number_of_organizations,
        (SELECT COUNT(*) FROM public.projects
            WHERE EXISTS (SELECT FROM assets WHERE assets.project_id = projects.id)) AS number_of_projects,
        (SELECT COUNT(*) FROM public.asset_versions) AS number_of_asset_versions,
        (SELECT COUNT(*) FROM public.projects
            WHERE external_entity_id IS NOT NULL
            AND external_entity_provider_id IN ('gitlab','opencode')) AS number_of_projects_with_gitlab_integration,
		(SELECT COUNT(*) FROM public.assets
        	WHERE EXISTS (SELECT FROM sboms WHERE sboms.asset_id = assets.id) 
			AND assets.state = 'active') AS number_of_assets_with_sbom
	`).First(&instanceStatistics).Error
	if err != nil {
		return instanceStatistics, fmt.Errorf("could not fetch instance usage statistics: %w", err)
	}

	instanceStatistics.NumberOfTicketSyncedProjects = instanceStatistics.NumberOfProjectsWithGitlabIntegration // not yet clear what that statistic should represent

	return instanceStatistics, nil
}

func (r *statisticsRepository) GetTopCVEsAcrossInstance(ctx context.Context, tx *gorm.DB, limit int) ([]dtos.CVEOccurrence, error) {
	topCVEs := make([]dtos.CVEOccurrence, 0, limit)
	err := r.GetDB(ctx, tx).Raw(`
	SELECT a.cve_id, 
	MAX(cves.cvss) as cvss,
	COUNT(DISTINCT (a.asset_id)) AS total_amount
	FROM dependency_vulns a
	JOIN cves ON cves.cve = a.cve_id
	JOIN asset_versions av ON av.id = a.asset_version_id
	WHERE av.default_branch
	GROUP BY a.cve_id
	ORDER BY total_amount DESC, cvss DESC
	LIMIT ?;`, limit).Find(&topCVEs).Error
	return topCVEs, err
}

func (r *statisticsRepository) GetTopComponentsAcrossInstance(ctx context.Context, tx *gorm.DB, limit int) ([]dtos.ComponentOccurrenceAcrossInstance, error) {
	components := make([]dtos.ComponentOccurrenceAcrossInstance, 0, limit)
	err := r.GetDB(ctx, tx).Raw(`
	WITH RECURSIVE default_branch_sboms AS (
		SELECT s.asset_id, s.root_subtree_hash
		FROM sboms s
		JOIN artifacts art ON art.id = s.artifact_id
		JOIN asset_versions av ON av.id = art.asset_version_id
		WHERE av.default_branch
	), dependencies AS (
		SELECT e.subtree_hash AS root_hash, e.direct_dependency_subtree_hash AS node_hash
		FROM sbom_merkle_edges e
		WHERE e.subtree_hash IN (SELECT root_subtree_hash FROM default_branch_sboms)
		UNION
		SELECT d.root_hash, e.direct_dependency_subtree_hash
		FROM dependencies d
		JOIN sbom_merkle_edges e ON e.subtree_hash = d.node_hash
	), component_roots AS (
		SELECT n.component_id, array_agg(DISTINCT d.root_hash) AS roots
		FROM dependencies d
		JOIN sbom_merkle_nodes n ON n.node_hash = d.node_hash
		WHERE n.component_id LIKE 'pkg:%'
		GROUP BY n.component_id
	), root_sets AS MATERIALIZED (
		SELECT roots, (SELECT COUNT(DISTINCT asset_id) FROM default_branch_sboms WHERE root_subtree_hash = ANY (roots)) AS total_amount
		FROM (SELECT DISTINCT roots FROM component_roots) distinct_roots
	)
	SELECT cr.component_id AS purl,
		rs.total_amount,
		COALESCE(1.0 * rs.total_amount / NULLIF((SELECT COUNT(DISTINCT asset_id) FROM default_branch_sboms), 0), 0) AS relative_amount
	FROM component_roots cr
	JOIN root_sets rs ON rs.roots = cr.roots
	ORDER BY rs.total_amount DESC, cr.component_id ASC
	LIMIT ?;`, limit).Find(&components).Error
	return components, err
}

func (r *statisticsRepository) FindMaliciousPackagesAcrossInstance(ctx context.Context, tx *gorm.DB, pageInfo shared.PageInfo) (shared.Paged[dtos.MaliciousPackage], error) {
	rangeComponentIDs, rangeMaliciousPackageIDs, err := r.findMaliciousSemverRangeMatches(ctx, tx, sbomsOfInstance())
	if err != nil {
		return shared.Paged[dtos.MaliciousPackage]{}, err
	}
	query := r.GetDB(ctx, tx).Raw(maliciousPackagesSQL, map[string]any{
		"sboms":                    sbomsOfInstance(),
		"rangeComponentIDs":        pq.Array(rangeComponentIDs),
		"rangeMaliciousPackageIDs": pq.Array(rangeMaliciousPackageIDs),
	})
	// the query lists a component once per artifact, the instance wide list once per ref
	perRef := r.GetDB(ctx, tx).Table("(?) AS per_artifact", query).Distinct("malicious_package_id", "component", "org_slug", "project_slug", "asset_slug", "asset_name", "asset_version_name")
	return findPaged[dtos.MaliciousPackage](r.GetDB(ctx, tx).Table("(?) AS sub", perRef), pageInfo, "component ASC, org_slug ASC, project_slug ASC, asset_name ASC, asset_version_name ASC")
}

func (r *statisticsRepository) GetAvgOpenCodeRisksAcrossInstance(ctx context.Context, tx *gorm.DB) (float32, error) {
	var average float32
	err := r.GetDB(ctx, tx).Raw(`
	SELECT COALESCE( -- add division by 0 guards
    	((SELECT COUNT(*) FROM first_party_vulnerabilities WHERE state = 'open') * 1.0) /
    	NULLIF((SELECT COUNT(*) FROM projects), 0)
	, 0);`).Find(&average).Error
	return average, err
}

func (r *statisticsRepository) GetMostVulnerableProjectsAcrossInstance(ctx context.Context, tx *gorm.DB, limit int) ([]dtos.ProjectVulnDistribution, error) {
	projects := []dtos.ProjectVulnDistribution{}
	err := r.GetDB(ctx, tx).Raw(`
	SELECT sub.pslug, sub.pname,
		COUNT(*) as total,
		COUNT(*) FILTER (WHERE sub.risk_assessment >= 0 AND sub.risk_assessment < 4) AS low_risk,
		COUNT(*) FILTER (WHERE sub.risk_assessment >= 4 AND sub.risk_assessment < 7) AS medium_risk,
		COUNT(*) FILTER (WHERE sub.risk_assessment >= 7 AND sub.risk_assessment < 9) AS high_risk,
		COUNT(*) FILTER (WHERE sub.risk_assessment >= 9 AND sub.risk_assessment <= 10) AS critical_risk,
		COUNT(*) FILTER (WHERE sub.cvss >= 0 AND sub.cvss < 4) AS low_cvss,
		COUNT(*) FILTER (WHERE sub.cvss >= 4 AND sub.cvss < 7) AS medium_cvss,
		COUNT(*) FILTER (WHERE sub.cvss >= 7 AND sub.cvss < 9) AS high_cvss,
		COUNT(*) FILTER (WHERE sub.cvss >= 9 AND sub.cvss <= 10) AS critical_cvss
	FROM (
		SELECT DISTINCT ON (dv.component_purl, dv.cve_id, p.id)
			dv.risk_assessment, cves.cvss, p.id as pid, p.name as pname, p.slug as pslug
		FROM dependency_vulns dv
		JOIN cves ON cves.cve = dv.cve_id
		JOIN assets a ON dv.asset_id = a.id
		JOIN projects p ON a.project_id = p.id
		AND dv.state = 'open'
		ORDER BY p.id, dv.component_purl, dv.cve_id, dv.risk_assessment DESC
	) sub
	GROUP BY sub.pid, sub.pslug,sub.pname
	ORDER BY total DESC
	LIMIT ?;`, limit).Find(&projects).Error
	return projects, err
}

func (r *statisticsRepository) GetAverageOpenVulnsPerOrgAcrossInstance(ctx context.Context, tx *gorm.DB) (dtos.OrgVulnAverage, error) {
	average := dtos.OrgVulnAverage{}
	err := r.GetDB(ctx, tx).Raw(`
	SELECT
		COALESCE(1.0 * COUNT(*) FILTER (WHERE sub.risk_assessment >= 0 AND sub.risk_assessment < 4) / NULLIF((SELECT COUNT(*) FROM organizations), 0), 0) AS risk_avg_low,
		COALESCE(1.0 * COUNT(*) FILTER (WHERE sub.risk_assessment >= 4 AND sub.risk_assessment < 7) / NULLIF((SELECT COUNT(*) FROM organizations), 0), 0) AS risk_avg_medium,
		COALESCE(1.0 * COUNT(*) FILTER (WHERE sub.risk_assessment >= 7 AND sub.risk_assessment < 9) / NULLIF((SELECT COUNT(*) FROM organizations), 0), 0) AS risk_avg_high,
		COALESCE(1.0 * COUNT(*) FILTER (WHERE sub.risk_assessment >= 9 AND sub.risk_assessment <= 10) / NULLIF((SELECT COUNT(*) FROM organizations), 0), 0) AS risk_avg_critical,
		COALESCE(1.0 * COUNT(*) FILTER (WHERE sub.cvss >= 0 AND sub.cvss < 4) / NULLIF((SELECT COUNT(*) FROM organizations), 0), 0) AS cvss_avg_low,
		COALESCE(1.0 * COUNT(*) FILTER (WHERE sub.cvss >= 4 AND sub.cvss < 7) / NULLIF((SELECT COUNT(*) FROM organizations), 0), 0) AS cvss_avg_medium,
		COALESCE(1.0 * COUNT(*) FILTER (WHERE sub.cvss >= 7 AND sub.cvss < 9) / NULLIF((SELECT COUNT(*) FROM organizations), 0), 0) AS cvss_avg_high,
		COALESCE(1.0 * COUNT(*) FILTER (WHERE sub.cvss >= 9 AND sub.cvss <= 10) / NULLIF((SELECT COUNT(*) FROM organizations), 0), 0) AS cvss_avg_critical
	FROM (
		SELECT DISTINCT ON (p.organization_id,dv.asset_id, dv.component_purl, dv.cve_id)	-- count each component_purl + cve_id once per org -> take the highest risk score
			dv.risk_assessment, c.cvss
		FROM dependency_vulns dv
		LEFT JOIN cves c ON c.cve = dv.cve_id
		JOIN assets a ON dv.asset_id = a.id
		JOIN projects p ON a.project_id = p.id
		WHERE dv.state = 'open'
		ORDER BY p.organization_id,dv.asset_id, dv.component_purl, dv.cve_id, dv.risk_assessment DESC
	) sub;`).Find(&average).Error
	return average, err
}
