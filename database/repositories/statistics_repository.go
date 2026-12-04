package repositories

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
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

const artifactSbomWalkCTE = `
WITH RECURSIVE walk AS (
	SELECT s.artifact_id, e.direct_dependency_subtree_hash AS node_hash
	FROM sboms s
	JOIN sbom_merkle_edges e ON e.subtree_hash = s.root_subtree_hash
	WHERE s.artifact_id = ANY (?)
	UNION
	SELECT w.artifact_id, e.direct_dependency_subtree_hash
	FROM walk w
	JOIN sbom_merkle_edges e ON e.subtree_hash = w.node_hash
)`

func (r *statisticsRepository) GetArtifactStatistics(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID) ([]dtos.ArtifactStatistics, error) {
	artifacts := []dtos.ArtifactStatistics{}
	err := r.GetDB(ctx, tx).Raw(`
	WITH RECURSIVE project_chain AS ( -- every project of the artifacts together with all of its ancestors (itself included at depth 0)
		SELECT p.id AS project_id, p.id AS ancestor_id, p.parent_id, 0 AS depth
		FROM projects p
		WHERE p.id IN (SELECT a.project_id FROM artifacts art JOIN assets a ON a.id = art.asset_id WHERE art.id = ANY (@artifactIDs))
		UNION
		SELECT pc.project_id, p.id, p.parent_id, pc.depth + 1
		FROM project_chain pc
		JOIN projects p ON p.id = pc.parent_id
	), vulns AS (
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
	), sbom_updates AS ( -- an artifact can have one sbom per source
		SELECT artifact_id, MAX(updated_at) AS last_sbom_at
		FROM sboms
		WHERE artifact_id = ANY (@artifactIDs)
		GROUP BY artifact_id
	)
	SELECT
		p.id AS project_id,
		a.id AS asset_id,
		art.asset_version_id,
		art.artifact_name,
		av.name AS asset_version_name,
		a.name AS asset_name,
		a.slug AS asset_slug,
		p.slug AS project_slug,
		su.last_sbom_at,
		( -- the contact which applies: the asset wins over its project, a project over its parents and those over the org
			SELECT l.label FROM labels l
			LEFT JOIN project_chain pc ON pc.project_id = p.id AND pc.ancestor_id = l.project_id AND l.asset_id IS NULL
			WHERE l.organization_id = p.organization_id
			AND l.label LIKE 'contact=%'
			AND (
				l.asset_id = a.id -- defined on the asset
				OR pc.ancestor_id IS NOT NULL -- on the project or a parent project
				OR (l.asset_id IS NULL AND l.project_id IS NULL) -- on the org
			)
			ORDER BY (l.asset_id IS NOT NULL) DESC, pc.depth ASC NULLS LAST, l.created_at DESC
			LIMIT 1
		) AS contact,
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
	LEFT JOIN sbom_updates su ON su.artifact_id = art.id
	WHERE art.id = ANY (@artifactIDs)
	ORDER BY open_vulns DESC, art.artifact_name ASC;`, map[string]any{"artifactIDs": pq.Array(artifactIDs)}).Find(&artifacts).Error
	return artifacts, err
}

func (r *statisticsRepository) GetKnownExploitedVulnsForArtifacts(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID) ([]dtos.KnownExploitedVuln, error) {
	vulns := []dtos.KnownExploitedVuln{}
	err := r.GetDB(ctx, tx).Raw(`
	SELECT
		dv.id,
		p.slug AS project_slug,
		a.slug AS asset_slug,
		av.slug AS asset_version_slug,
		dv.cve_id,
		COALESCE(c.cvss, 0) AS cvss,
		COALESCE(dv.risk_assessment, 0) AS risk,
		dv.component_purl,
		art.artifact_name,
		a.name AS asset_name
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
	ORDER BY risk DESC, dv.cve_id ASC;`, pq.Array(artifactIDs)).Find(&vulns).Error
	return vulns, err
}

func (r *statisticsRepository) GetDependencyInsightsForArtifacts(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID) (dtos.DependencyAverages, []dtos.EcosystemUsage, []dtos.MaliciousPackageInOrg, error) {
	averages := dtos.DependencyAverages{}
	ecosystems := []dtos.EcosystemUsage{}
	packages := []dtos.MaliciousPackageInOrg{}

	err := r.GetDB(ctx, tx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`CREATE TEMP TABLE artifact_dependencies ON COMMIT DROP AS`+artifactSbomWalkCTE+`
		SELECT artifact_id, node_hash FROM walk;`, pq.Array(artifactIDs)).Error; err != nil {
			return err
		}

		if err := tx.Raw(`
		SELECT
			COALESCE(EXTRACT(EPOCH FROM AVG(NOW() - c.published)), 0) AS average_age_seconds,
			COALESCE(AVG(cp.score_card_score), 0) AS average_scorecard_score,
			COUNT(*) AS num_dependencies,
			COUNT(c.published) AS num_dependencies_with_age,
			COUNT(cp.score_card_score) AS num_dependencies_with_scorecard
		FROM (
			SELECT DISTINCT n.component_id
			FROM artifact_dependencies w
			JOIN sbom_merkle_nodes n ON n.node_hash = w.node_hash) AS dep
		LEFT JOIN components c ON c.id = dep.component_id
		LEFT JOIN component_projects cp ON cp.project_key = c.project_key;`).Scan(&averages).Error; err != nil {
			return err
		}

		if err := tx.Raw(`
		SELECT ecosystem, COUNT(*) as absolute, COUNT(*) * 100.0 / SUM(COUNT(*)) OVER () as percentage
		FROM (
			SELECT split_part(split_part(n.component_id, ':', 2), '/', 1) AS ecosystem 	-- extract the ecosystem from the pURL
			FROM artifact_dependencies w
			JOIN sbom_merkle_nodes n ON n.node_hash = w.node_hash
			WHERE n.component_id LIKE 'pkg:%'	-- pre filter only for valid purls
		) sub
		WHERE ecosystem ~ '^[a-z][a-z0-9+-\.]+$' 	-- lastly filter out any invalid ecosystems (using the official regex)
		GROUP BY ecosystem
		ORDER BY count(*) DESC;`).Find(&ecosystems).Error; err != nil {
			return err
		}

		return tx.Raw(`
		SELECT DISTINCT
			m.malicious_package_id,
			n.component_id AS component,
			p.name AS project_name,
			a.name AS asset_name,
			av.name AS asset_version_name
		FROM malicious_affected_components m
		JOIN sbom_merkle_nodes n ON n.component_id = m.purl
		JOIN artifact_dependencies w ON w.node_hash = n.node_hash
		JOIN artifacts art ON art.id = w.artifact_id
		JOIN asset_versions av ON av.id = art.asset_version_id
		JOIN assets a ON a.id = art.asset_id
		JOIN projects p ON p.id = a.project_id;`).Find(&packages).Error
	})
	return averages, ecosystems, packages, err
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
	GROUP BY a.cve_id
	ORDER BY total_amount DESC, cvss DESC
	LIMIT ?;`, limit).Find(&topCVEs).Error
	return topCVEs, err
}

func (r *statisticsRepository) GetTopComponentsAcrossInstance(ctx context.Context, tx *gorm.DB, limit int) ([]dtos.ComponentOccurrenceAcrossInstance, error) {
	components := make([]dtos.ComponentOccurrenceAcrossInstance, 0, limit)
	err := r.GetDB(ctx, tx).Raw(`
	WITH RECURSIVE walk AS (
		SELECT s.asset_id, e.direct_dependency_subtree_hash AS node_hash
		FROM sboms s
		JOIN sbom_merkle_edges e ON e.subtree_hash = s.root_subtree_hash
		UNION
		SELECT w.asset_id, e.direct_dependency_subtree_hash
		FROM walk w
		JOIN sbom_merkle_edges e ON e.subtree_hash = w.node_hash
	)
	SELECT n.component_id as purl,
	COUNT(DISTINCT (w.asset_id)) AS total_amount,
  	COALESCE(1.0 * COUNT(DISTINCT (w.asset_id)) / NULLIF((SELECT COUNT(*) FROM assets), 0), 0) as relative_amount
	FROM walk w
	JOIN sbom_merkle_nodes n ON n.node_hash = w.node_hash
	WHERE n.component_id LIKE 'pkg:%'   -- filter out ids that are not purls, e.g. a file path
	GROUP BY n.component_id
	ORDER BY total_amount DESC, n.component_id ASC
	LIMIT ?;`, limit).Find(&components).Error
	return components, err
}

func (r *statisticsRepository) FindMaliciousPackagesAcrossInstance(ctx context.Context, tx *gorm.DB) ([]dtos.MaliciousPackage, error) {
	packages := []dtos.MaliciousPackage{}
	err := r.GetDB(ctx, tx).Raw(`
	WITH RECURSIVE walk AS (
		SELECT s.asset_id, ar.asset_version_id, e.direct_dependency_subtree_hash AS node_hash
		FROM sboms s
		JOIN artifacts ar ON ar.id = s.artifact_id
		JOIN sbom_merkle_edges e ON e.subtree_hash = s.root_subtree_hash
		UNION
		SELECT w.asset_id, w.asset_version_id, e.direct_dependency_subtree_hash
		FROM walk w
		JOIN sbom_merkle_edges e ON e.subtree_hash = w.node_hash
	)
	SELECT DISTINCT
		mac.malicious_package_id,
		n.component_id as component,
		o.slug as org_slug,
		p.slug as project_slug,
		a.slug as asset_slug,
		a.name as asset_name,
		av.name as asset_version_name
	FROM
		malicious_affected_components mac
	JOIN
		sbom_merkle_nodes n ON n.component_id = mac.purl
	JOIN
		walk w ON w.node_hash = n.node_hash
	JOIN
		asset_versions av ON av.id = w.asset_version_id
	JOIN
		assets a ON w.asset_id = a.id
	JOIN
		projects p ON a.project_id = p.id
	JOIN
		organizations o ON p.organization_id = o.id;`).Find(&packages).Error
	return packages, err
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
