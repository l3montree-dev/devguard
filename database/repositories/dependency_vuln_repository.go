package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"iter"
	"log/slog"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/statemachine"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type dependencyVulnRepository struct {
	db *gorm.DB
	VulnerabilityRepository[models.DependencyVuln]
}

var _ shared.DependencyVulnRepository = (*dependencyVulnRepository)(nil)

func NewDependencyVulnRepository(db *gorm.DB) *dependencyVulnRepository {
	return &dependencyVulnRepository{
		db:                      db,
		VulnerabilityRepository: *NewVulnerabilityRepository[models.DependencyVuln](db),
	}
}

func (repository *dependencyVulnRepository) ApplyAndSave(ctx context.Context, tx *gorm.DB, dependencyVuln *models.DependencyVuln, vulnEvent *models.VulnEvent) error {
	if tx == nil {
		// we are not part of a parent transaction - create a new one
		return repository.Transaction(ctx, func(d *gorm.DB) error {
			_, err := repository.applyAndSave(ctx, d, dependencyVuln, vulnEvent)
			return err
		})
	}

	_, err := repository.applyAndSave(ctx, tx, dependencyVuln, vulnEvent)
	return err
}

func (repository *dependencyVulnRepository) applyAndSave(ctx context.Context, tx *gorm.DB, dependencyVuln *models.DependencyVuln, ev *models.VulnEvent) (models.VulnEvent, error) {
	// apply the event on the dependencyVuln
	statemachine.Apply(dependencyVuln, *ev)

	// run the updates in the transaction to keep a valid state
	err := repository.Save(ctx, tx, dependencyVuln)
	if err != nil {
		return models.VulnEvent{}, err
	}
	if err := repository.GetDB(ctx, tx).Save(ev).Error; err != nil {
		return models.VulnEvent{}, err
	}
	dependencyVuln.Events = append(dependencyVuln.Events, *ev)
	return *ev, nil
}

// events[i] is applied to vulns[i]
func (repository *dependencyVulnRepository) ApplyAndSaveBatch(ctx context.Context, tx *gorm.DB, vulns []models.DependencyVuln, events []models.VulnEvent) error {
	if len(vulns) != len(events) {
		return fmt.Errorf("got %d vulns but %d events", len(vulns), len(events))
	}
	if len(vulns) == 0 {
		return nil
	}
	for i := range vulns {
		statemachine.Apply(&vulns[i], events[i])
	}
	// the preloaded events include the group events of the signature, saving them as associations would attach them
	// to the vuln. Chunked because a single statement is limited to 65535 parameters.
	for chunk := range slices.Chunk(vulns, 1000) {
		if err := repository.GetDB(ctx, tx).Omit(clause.Associations).Save(&chunk).Error; err != nil {
			return err
		}
	}
	return repository.GetDB(ctx, tx).CreateInBatches(events, 1000).Error
}

func (repository *dependencyVulnRepository) GetByAssetID(ctx context.Context, tx *gorm.DB, assetID uuid.UUID) ([]models.DependencyVuln, error) {
	var dependencyVulns = []models.DependencyVuln{}
	err := repository.Repository.GetDB(ctx, tx).Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Preload("CVE").Preload("CVE.Exploits").Where("asset_id = ?", assetID).Find(&dependencyVulns).Error
	if err != nil {
		return nil, err
	}
	return dependencyVulns, nil
}

func (repository *dependencyVulnRepository) GetByVexRuleID(ctx context.Context, tx *gorm.DB, vexRuleID string) ([]models.DependencyVuln, error) {
	return repository.GetByVexRuleIDs(ctx, tx, []string{vexRuleID})
}

func (repository *dependencyVulnRepository) GetByVexRuleIDs(ctx context.Context, tx *gorm.DB, vexRuleIDs []string) ([]models.DependencyVuln, error) {
	if len(vexRuleIDs) == 0 {
		return nil, nil
	}
	var dependencyVulns = []models.DependencyVuln{}
	err := repository.Repository.GetDB(ctx, tx).Model(&models.VulnEvent{}).Select("DISTINCT dependency_vulns.*").
		Joins("JOIN dependency_vulns ON vuln_events.dependency_vuln_id = dependency_vulns.id OR (vuln_events.asset_signature IS NOT NULL AND vuln_events.asset_signature = dependency_vulns.asset_signature)").
		Where("vuln_events.vex_rule_id = ANY (?)", pq.Array(vexRuleIDs)).Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Preload("Events.VexRule").Preload("Artifacts").Find(&dependencyVulns).Error
	if err != nil {
		return nil, err
	}
	if err := repository.AttachGroupEvents(ctx, tx, dependencyVulns, nil); err != nil {
		return nil, err
	}
	return dependencyVulns, nil
}

func (repository *dependencyVulnRepository) AttachGroupEvents(ctx context.Context, tx *gorm.DB, vulns []models.DependencyVuln, cutoff *time.Time) error {
	if len(vulns) == 0 {
		return nil
	}

	seen := make(map[int64]bool, len(vulns))
	signatures := make([]int64, 0, len(vulns))
	for _, vuln := range vulns {
		if !seen[vuln.AssetSignature] {
			seen[vuln.AssetSignature] = true
			signatures = append(signatures, vuln.AssetSignature)
		}
	}

	q := repository.Repository.GetDB(ctx, tx).Preload("VexRule").Where("asset_signature = ANY (?)", pq.Array(signatures))
	if cutoff != nil {
		q = q.Where("created_at <= ?", *cutoff)
	}

	var groupEvents []models.VulnEvent
	if err := q.Order("created_at ASC").Find(&groupEvents).Error; err != nil {
		return err
	}
	if len(groupEvents) == 0 {
		return nil
	}

	eventsBySignature := make(map[int64][]models.VulnEvent, len(signatures))
	for _, ev := range groupEvents {
		eventsBySignature[*ev.AssetSignature] = append(eventsBySignature[*ev.AssetSignature], ev)
	}

	for i := range vulns {
		extra, ok := eventsBySignature[vulns[i].AssetSignature]
		if !ok {
			continue
		}
		vulns[i].Events = append(vulns[i].Events, extra...)
		sort.Slice(vulns[i].Events, func(a, b int) bool {
			return vulns[i].Events[a].CreatedAt.Before(vulns[i].Events[b].CreatedAt)
		})
	}
	return nil
}

func (repository *dependencyVulnRepository) GetDependencyVulnsByAssetVersion(ctx context.Context, tx *gorm.DB, assetVersionID uuid.UUID, artifactID *uuid.UUID) ([]models.DependencyVuln, error) {

	var dependencyVulns = []models.DependencyVuln{}
	q := repository.Repository.GetDB(ctx, tx).Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Preload("CVE").Preload("CVE.Exploits").Preload("Artifacts").Where("dependency_vulns.asset_version_id = ?", assetVersionID)

	if artifactID != nil {
		q = q.Where(`EXISTS (
        SELECT 1 FROM artifact_dependency_vulns adv 
        WHERE adv.dependency_vuln_id = dependency_vulns.id 
            AND adv.artifact_id = ?
    	)`, *artifactID)
	}

	if err := q.Find(&dependencyVulns).Error; err != nil {
		return nil, err
	}
	if err := repository.AttachGroupEvents(ctx, tx, dependencyVulns, nil); err != nil {
		return nil, err
	}
	return dependencyVulns, nil
}

// otherAssetVersionsBatchSize bounds how many rows GetDependencyVulnsByOtherAssetVersions
// materializes per round trip.
//
// GORM resolves a Preload with a single `... IN (?, ?, ...)` carrying one bind parameter
// per parent row already fetched - the same behaviour getAllOpenVulns documents above.
// Postgres' extended protocol caps a statement at 65535 bind parameters, so an asset whose
// other versions hold more vulns than that fails with "extended protocol limited to 65535
// parameters" inside the Events preload, not in the Where below. Batching the parents
// bounds every preload issued for them.
const otherAssetVersionsBatchSize = 1000

func (repository *dependencyVulnRepository) GetDependencyVulnsByOtherAssetVersions(ctx context.Context, tx *gorm.DB, assetVersionID uuid.UUID, assetID uuid.UUID, assetSignatures []int64) ([]models.DependencyVuln, error) {
	var dependencyVulns = []models.DependencyVuln{}

	// nothing to match against - every row would be discarded by the caller
	if len(assetSignatures) == 0 {
		return dependencyVulns, nil
	}

	q := repository.Repository.GetDB(ctx, tx).Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Preload("CVE").Preload("CVE.Exploits").
		Where("dependency_vulns.asset_version_id != ? AND dependency_vulns.asset_id = ?", assetVersionID, assetID).
		Where("dependency_vulns.state != ?", dtos.VulnStateFixed).
		Where("dependency_vulns.asset_signature = ANY (?)", pq.Array(assetSignatures))

	var batch []models.DependencyVuln
	if err := q.FindInBatches(&batch, otherAssetVersionsBatchSize, func(*gorm.DB, int) error {
		dependencyVulns = append(dependencyVulns, batch...)
		return nil
	}).Error; err != nil {
		return nil, err
	}

	return dependencyVulns, nil
}

func (repository *dependencyVulnRepository) GetDependencyVulnsByDefaultAssetVersion(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, artifactName *string) ([]models.DependencyVuln, error) {
	subQuery := repository.Repository.GetDB(ctx, tx).Model(&models.AssetVersion{}).Select("id").Where("asset_id = ? AND default_branch = ?", assetID, true)

	var dependencyVulns = []models.DependencyVuln{}
	q := repository.Repository.GetDB(ctx, tx).Preload("CVE").Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Preload("CVE.Exploits").Where("dependency_vulns.asset_version_id = ANY (?)", subQuery)

	if artifactName != nil {
		q = q.Joins("JOIN artifact_dependency_vulns ON artifact_dependency_vulns.dependency_vuln_id = dependency_vulns.id").Joins("JOIN artifacts ON artifact_dependency_vulns.artifact_id = artifacts.id").Where("artifacts.artifact_name = ?", artifactName)
	}

	if err := q.Find(&dependencyVulns).Error; err != nil {
		return nil, err
	}

	return dependencyVulns, nil
}

func (repository *dependencyVulnRepository) ListByAssetAndAssetVersionWithoutEvents(ctx context.Context, tx *gorm.DB, assetVersionID uuid.UUID) ([]models.DependencyVuln, error) {
	var dependencyVulns = []models.DependencyVuln{}
	// Events are deliberately not preloaded here. This is the scan path, and preloading
	// them fans out to every event of every vuln on the asset version - ~90k rows for a
	// large one - while the scan diff only ever reads Artifacts, State and the hash.
	if err := repository.Repository.GetDB(ctx, tx).Preload("Artifacts").Preload("CVE").Preload("CVE.Exploits").Where("asset_version_id = ?", assetVersionID).Find(&dependencyVulns).Error; err != nil {
		return nil, err
	}
	return dependencyVulns, nil
}

func (repository *dependencyVulnRepository) ListUnfixedByAssetAndAssetVersion(ctx context.Context, tx *gorm.DB, assetVersionID uuid.UUID, artifactID *uuid.UUID) ([]models.DependencyVuln, error) {
	var dependencyVulns = []models.DependencyVuln{}
	q := repository.Repository.GetDB(ctx, tx).Preload("Artifacts").Preload("CVE").Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Preload("CVE.Exploits").Where("dependency_vulns.asset_version_id = ? AND dependency_vulns.state != ?", assetVersionID, dtos.VulnStateFixed)

	if artifactID != nil {
		q = q.Joins("JOIN artifact_dependency_vulns ON artifact_dependency_vulns.dependency_vuln_id = dependency_vulns.id").Where("artifact_dependency_vulns.artifact_id = ?", *artifactID)
	}

	if err := q.Find(&dependencyVulns).Error; err != nil {
		return nil, err
	}
	if err := repository.AttachGroupEvents(ctx, tx, dependencyVulns, nil); err != nil {
		return nil, err
	}
	return dependencyVulns, nil
}

func (repository *dependencyVulnRepository) ListUnfixedByAssetID(ctx context.Context, tx *gorm.DB, assetID uuid.UUID) ([]models.DependencyVuln, error) {
	var dependencyVulns = []models.DependencyVuln{}
	if err := repository.Repository.GetDB(ctx, tx).Preload("Artifacts").Preload("CVE").Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Preload("CVE.Exploits").Where("dependency_vulns.asset_id = ? AND dependency_vulns.state != ?", assetID, dtos.VulnStateFixed).Find(&dependencyVulns).Error; err != nil {
		return nil, err
	}
	if err := repository.AttachGroupEvents(ctx, tx, dependencyVulns, nil); err != nil {
		return nil, err
	}
	return dependencyVulns, nil
}

// FindByCVEAndComponentPurl finds all dependency vulnerabilities in an asset with the
// specified CVE and component PURL (regardless of path). This is used for applying
// status changes to all instances of a CVE+component combination.
func (repository *dependencyVulnRepository) FindByCVEAndComponentPurl(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, cveID string, componentPurl string) ([]models.DependencyVuln, error) {
	var vulns []models.DependencyVuln
	err := repository.Repository.GetDB(ctx, tx).
		Preload("Events", func(db *gorm.DB) *gorm.DB {
			return db.Order("created_at ASC")
		}).
		Preload("Artifacts").
		Preload("CVE").
		Where("asset_id = ? AND LOWER(cve_id) = LOWER(?) AND component_purl = ?", assetID, cveID, componentPurl).
		Find(&vulns).Error
	return vulns, err
}

const cveAliasSearchSQL = `dependency_vulns.cve_id ILIKE @search OR dependency_vulns.cve_id IN (
	SELECT target_cve FROM cve_relationships WHERE relationship_type = 'alias' AND source_cve ILIKE @search
	UNION
	SELECT source_cve FROM cve_relationships WHERE relationship_type = 'alias' AND target_cve ILIKE @search)`

// Mirrors isDirectDependencyUpdateAvailable of the frontend, the ecosystems are
// the ones it can render an upgrade command for.
const dependencyVulnFixableSQL = `dependency_vulns.state <> 'fixed'
	AND jsonb_array_length(dependency_vulns.vulnerability_path) > 0
	AND COALESCE(dependency_vulns.direct_dependency_fixed_version,
		CASE WHEN dependency_vulns.component_fixed_version IS NOT NULL AND jsonb_array_length(dependency_vulns.vulnerability_path) = 1
			THEN dependency_vulns.vulnerability_path->>0 END) ~ '^pkg:(npm|golang|pypi|cargo|nuget|apk|deb)/'`

const dependencyVulnFlagsSQL = `array_remove(ARRAY[
	CASE WHEN bool_or(exploited) THEN '` + dtos.GroupFlagExploited + `' END,
	CASE WHEN bool_or(fixable) THEN '` + dtos.GroupFlagFixable + `' END], NULL) AS flags`

var dependencyVulnPackageGrouping = grouping{
	key:   "component_purl",
	total: "COUNT(DISTINCT cve_id)",
	extra: "MAX(risk_assessment) AS max_risk, MAX(cvss) AS max_cvss, " + dependencyVulnFlagsSQL,
}

var dependencyVulnCVEGrouping = grouping{
	key:   "cve_id",
	total: "COUNT(*)",
	extra: "MAX(risk_assessment) AS max_risk, MAX(cvss) AS max_cvss, " + dependencyVulnFlagsSQL,
}

// One row per vuln: the artifact join is only there for the artifact filter and
// would otherwise repeat a vuln once per artifact.
func (repository *dependencyVulnRepository) dependencyVulnRows(ctx context.Context, tx *gorm.DB, assetVersionID uuid.UUID, search string, filter []shared.FilterQuery) *gorm.DB {
	q := repository.GetDB(ctx, tx).Table("dependency_vulns").
		Select(`DISTINCT dependency_vulns.id, dependency_vulns.component_purl, dependency_vulns.cve_id, dependency_vulns.state,
			dependency_vulns.risk_assessment, "CVE".cvss,
			("CVE".cisa_exploit_add IS NOT NULL OR "CVE".euvd_exploit_add IS NOT NULL) AS exploited,
			(`+dependencyVulnFixableSQL+`) AS fixable`).
		Joins("LEFT JOIN artifact_dependency_vulns ON artifact_dependency_vulns.dependency_vuln_id = dependency_vulns.id").
		Joins(`INNER JOIN cves "CVE" ON dependency_vulns.cve_id = "CVE".cve`).
		Where("dependency_vulns.asset_version_id = ?", assetVersionID)
	for _, f := range filter {
		q = f.Where(q)
	}
	if len(search) > 2 {
		q = q.Where(`("CVE".description ILIKE @search OR dependency_vulns.component_purl ILIKE @search OR `+cveAliasSearchSQL+")", sql.Named("search", "%"+search+"%"))
	}
	return q
}

func (repository *dependencyVulnRepository) GetPackagesByAssetVersionPaged(ctx context.Context, tx *gorm.DB, assetVersionID uuid.UUID, pageInfo shared.PageInfo, search string, filter []shared.FilterQuery, sort []shared.SortQuery) (shared.Paged[dtos.Group], error) {
	return findGroupsPaged(repository.dependencyVulnRows(ctx, tx, assetVersionID, search, filter), dependencyVulnPackageGrouping, pageInfo, searchOrder(sort, map[string]string{
		"key":     "group_key",
		"total":   "total",
		"maxRisk": "max_risk",
		"maxCvss": "max_cvss",
	}, "max_risk DESC NULLS LAST, group_key ASC"))
}

func (repository *dependencyVulnRepository) GetByPackageAndAssetVersionPaged(ctx context.Context, tx *gorm.DB, assetVersionID uuid.UUID, packageName string, pageInfo shared.PageInfo, search string, filter []shared.FilterQuery) (shared.Paged[dtos.GroupWithItems[models.DependencyVuln]], error) {
	rows := func() *gorm.DB {
		return repository.dependencyVulnRows(ctx, tx, assetVersionID, search, filter).Where("dependency_vulns.component_purl = ?", packageName)
	}
	return findGroupItemsPaged(rows(), dependencyVulnCVEGrouping, pageInfo, "max_risk DESC NULLS LAST, group_key ASC", func(cveIDs []string) ([]models.DependencyVuln, error) {
		var vulns []models.DependencyVuln
		// nosemgrep: sql-use-of-where-in -- subquery, not a slice; renders as 2 bind params
		err := repository.GetDB(ctx, tx).Model(&models.DependencyVuln{}).Preload("Artifacts").Joins("CVE").
			Where("dependency_vulns.id IN (?)", repository.GetDB(ctx, tx).Table("(?) AS vulns", rows()).Select("id").Where("cve_id = ANY (?)", pq.Array(cveIDs))).
			Order("dependency_vulns.risk_assessment DESC NULLS LAST, dependency_vulns.id").
			Find(&vulns).Error
		return vulns, err
	}, func(vuln models.DependencyVuln) string { return vuln.CVEID })
}

// Selecting a package selects what the list shows of it, so the filters and the
// search of the list apply.
func (repository *dependencyVulnRepository) GetSelectableIDsByPackages(ctx context.Context, tx *gorm.DB, assetVersionID uuid.UUID, packages []string, search string, filter []shared.FilterQuery) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := repository.GetDB(ctx, tx).Table("(?) AS vulns", repository.dependencyVulnRows(ctx, tx, assetVersionID, search, filter)).
		Where("component_purl = ANY (?) AND state <> ?", pq.Array(packages), dtos.VulnStateFixed).
		Pluck("id", &ids).Error
	return ids, err
}

func (repository *dependencyVulnRepository) GetDependencyVulnsByAssetVersionPagedAndFlat(ctx context.Context, tx *gorm.DB, assetVersionID uuid.UUID, pageInfo shared.PageInfo, search string, filter []shared.FilterQuery, sort []shared.SortQuery) (shared.Paged[models.DependencyVuln], error) {
	return repository.GetDependencyVulnsPaged(ctx, tx, assetVersionID, pageInfo, search, filter, sort)
}

func (repository dependencyVulnRepository) Read(ctx context.Context, tx *gorm.DB, id uuid.UUID) (models.DependencyVuln, error) {
	var t models.DependencyVuln
	db := withOwnershipScope(ctx, repository.GetDB(ctx, tx).Where("dependency_vulns.id = ?", id), t)
	err := db.Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Preload("Events.VexRule").Joins("CVE").Preload("CVE.Exploits").Preload("CVE.Relationships").Preload("Artifacts").First(&t).Error
	if err != nil {
		return t, err
	}

	vulns := []models.DependencyVuln{t}
	if err := repository.AttachGroupEvents(ctx, tx, vulns, nil); err != nil {
		return t, err
	}
	return vulns[0], nil
}

func (repository *dependencyVulnRepository) GetDependencyVulnsByPurl(ctx context.Context, tx *gorm.DB, purl []string) ([]models.DependencyVuln, error) {

	var dependencyVulns = []models.DependencyVuln{}
	if len(purl) == 0 {
		return dependencyVulns, nil
	}

	if err := repository.Repository.GetDB(ctx, tx).Preload("Artifacts").Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Joins("CVE").Where("component_purl = ANY (?)", pq.Array(purl)).Find(&dependencyVulns).Error; err != nil {
		return nil, err
	}

	return dependencyVulns, nil
}

func (repository *dependencyVulnRepository) GetDependencyVulnsPaged(ctx context.Context, tx *gorm.DB, assetVersionID uuid.UUID, pageInfo shared.PageInfo, search string, filter []shared.FilterQuery, sort []shared.SortQuery) (shared.Paged[models.DependencyVuln], error) {
	var dependencyVulns = []models.DependencyVuln{}

	q := repository.Repository.GetDB(ctx, tx).Model(&models.DependencyVuln{}).Preload("Artifacts").Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Joins("left join artifact_dependency_vulns ON artifact_dependency_vulns.dependency_vuln_id = dependency_vulns.id").Joins("CVE").Where("dependency_vulns.asset_version_id = ?", assetVersionID).Distinct()

	// apply filters
	for _, f := range filter {
		q = f.Where(q)
	}
	if search != "" && len(search) > 2 {
		q = q.Where("(\"CVE\".description ILIKE ?  OR dependency_vulns.cve_id ILIKE ? OR component_purl ILIKE ?)", "%"+search+"%", "%"+search+"%", "%"+search+"%")
	}

	// apply sorting
	if len(sort) > 0 {
		for _, s := range sort {
			q = s.Order(q)
		}
	} else {
		q = q.Order("dependency_vulns.cve_id DESC")
	}

	var count int64

	err := q.Count(&count).Error
	if err != nil {
		return shared.Paged[models.DependencyVuln]{}, err
	}

	err = q.Limit(pageInfo.PageSize).Offset((pageInfo.Page - 1) * pageInfo.PageSize).Find(&dependencyVulns).Error

	if err != nil {
		return shared.Paged[models.DependencyVuln]{}, err
	}
	if err := repository.AttachGroupEvents(ctx, tx, dependencyVulns, nil); err != nil {
		return shared.Paged[models.DependencyVuln]{}, err
	}

	return shared.NewPaged(pageInfo, count, dependencyVulns), nil
}

// One row per artifact, CVE and component: a dependency vuln exists once per
// path, the highest risk path represents them.
func dependencyVulnInArtifactMatchesSQL(search, cveID string) string {
	filter := ""
	if search != "" {
		filter += " AND (" + cveAliasSearchSQL + ")"
	}
	if cveID != "" {
		filter += " AND dependency_vulns.cve_id = @cve"
	}
	return `
	WITH matches AS (
		SELECT DISTINCT ON (adv.artifact_id, dependency_vulns.cve_id, dependency_vulns.component_purl)
			dependency_vulns.id, dependency_vulns.cve_id, dependency_vulns.component_purl, dependency_vulns.state,
			COALESCE(dependency_vulns.risk_assessment, 0) AS risk, adv.artifact_id
		FROM artifact_dependency_vulns adv
		JOIN dependency_vulns ON dependency_vulns.id = adv.dependency_vuln_id
		WHERE adv.artifact_id = ANY (@artifactIDs)` + filter + `
		ORDER BY adv.artifact_id, dependency_vulns.cve_id, dependency_vulns.component_purl, dependency_vulns.risk_assessment DESC NULLS LAST
	)`
}

func (repository *dependencyVulnRepository) SearchDependencyVulnCVEsByArtifacts(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[dtos.Group], error) {
	var rows []struct {
		dtos.Group
		TotalCount int64
	}
	order := searchOrder(sort, map[string]string{
		"key":     "group_key",
		"total":   "total",
		"maxRisk": "max_risk",
		"maxCvss": "max_cvss",
	}, "max_risk DESC NULLS LAST, group_key ASC")
	matches := dependencyVulnInArtifactMatchesSQL(search, "")
	args := map[string]any{
		"artifactIDs": pq.Array(artifactIDs),
		"search":      "%" + search + "%",
		"limit":       pageInfo.PageSize,
		"offset":      (pageInfo.Page - 1) * pageInfo.PageSize,
	}
	db := repository.GetDB(ctx, tx)
	err := db.Raw(matches+`
	SELECT m.cve_id AS group_key, COUNT(*) AS total, MAX(m.risk) AS max_risk, MAX(c.cvss) AS max_cvss,
		COUNT(*) OVER () AS total_count
	FROM matches m
	LEFT JOIN cves c ON c.cve = m.cve_id
	GROUP BY m.cve_id
	ORDER BY `+order+`
	LIMIT @limit OFFSET @offset`, args).Scan(&rows).Error
	if err != nil {
		return shared.Paged[dtos.Group]{}, err
	}

	groups := make([]dtos.Group, 0, len(rows))
	var total int64
	for _, row := range rows {
		groups = append(groups, row.Group)
		total = row.TotalCount
	}
	if len(rows) == 0 && pageInfo.Page > 1 {
		if err := db.Raw(matches+` SELECT COUNT(DISTINCT cve_id) FROM matches`, args).Scan(&total).Error; err != nil {
			return shared.Paged[dtos.Group]{}, err
		}
	}
	return shared.NewPaged(pageInfo, total, groups), nil
}

func (repository *dependencyVulnRepository) SearchDependencyVulnsByArtifacts(ctx context.Context, tx *gorm.DB, artifactIDs []uuid.UUID, cveID string, pageInfo shared.PageInfo, search string, sort []shared.SortQuery) (shared.Paged[dtos.DependencyVulnInArtifact], error) {
	var rows []struct {
		dtos.DependencyVulnInArtifact
		TotalCount int64
	}
	order := searchOrder(sort, map[string]string{
		"cveID":        "m.cve_id",
		"artifactName": "art.artifact_name",
		"contact":      "ct.contact",
		"state":        "m.state",
	}, "m.risk DESC, m.cve_id ASC, art.artifact_name ASC, m.artifact_id ASC, m.component_purl ASC")
	matches := dependencyVulnInArtifactMatchesSQL(search, cveID)
	args := map[string]any{
		"artifactIDs": pq.Array(artifactIDs),
		"search":      "%" + search + "%",
		"cve":         cveID,
		"limit":       pageInfo.PageSize,
		"offset":      (pageInfo.Page - 1) * pageInfo.PageSize,
	}
	db := repository.GetDB(ctx, tx)
	err := db.Raw(matches+`, contacts AS (`+assetContactsSQL("SELECT asset_id FROM artifacts WHERE id IN (SELECT artifact_id FROM matches)")+`)
	SELECT m.id, m.cve_id, m.component_purl, m.state, m.risk, COALESCE(c.cvss, 0) AS cvss,
		art.artifact_name, a.name AS asset_name, p.slug AS project_slug, a.slug AS asset_slug,
		av.name AS asset_version_name, av.slug AS asset_version_slug,
		ct.contact, ct.contact_description,
		COUNT(*) OVER () AS total_count
	FROM matches m
	JOIN artifacts art ON art.id = m.artifact_id
	JOIN asset_versions av ON av.id = art.asset_version_id
	JOIN assets a ON a.id = art.asset_id
	JOIN projects p ON p.id = a.project_id
	LEFT JOIN contacts ct ON ct.asset_id = a.id
	LEFT JOIN cves c ON c.cve = m.cve_id
	ORDER BY `+order+`
	LIMIT @limit OFFSET @offset`, args).Scan(&rows).Error
	if err != nil {
		return shared.Paged[dtos.DependencyVulnInArtifact]{}, err
	}

	vulns := make([]dtos.DependencyVulnInArtifact, 0, len(rows))
	var total int64
	for _, row := range rows {
		vulns = append(vulns, row.DependencyVulnInArtifact)
		total = row.TotalCount
	}
	if len(rows) == 0 && pageInfo.Page > 1 {
		if err := db.Raw(matches+` SELECT COUNT(*) FROM matches`, args).Scan(&total).Error; err != nil {
			return shared.Paged[dtos.DependencyVulnInArtifact]{}, err
		}
	}
	return shared.NewPaged(pageInfo, total, vulns), nil
}

func (repository *dependencyVulnRepository) GetDependencyVulnAssetIDByDependencyVulnID(ctx context.Context, tx *gorm.DB, dependencyVulnID uuid.UUID) (string, error) {
	var dependencyVulnAssetID string
	if err := repository.Repository.GetDB(ctx, tx).Model(&models.DependencyVuln{}).Select("dependency_vuln_asset_id").Where("id = ?", dependencyVulnID).Row().Scan(&dependencyVulnAssetID); err != nil {
		return "", err
	}
	return dependencyVulnAssetID, nil
}

func (repository *dependencyVulnRepository) GetOrgFromVulnID(ctx context.Context, tx *gorm.DB, dependencyVulnID uuid.UUID) (models.Org, error) {
	var org models.Org
	if err := repository.GetDB(ctx, tx).Raw("SELECT organizations.* from organizations left join projects p on organizations.id = p.organization_id left join assets a on p.id = a.project_id left join dependency_vulns f on a.id = f.asset_id where f.id = ?", dependencyVulnID).First(&org).Error; err != nil {
		return models.Org{}, err
	}
	return org, nil
}

func (repository *dependencyVulnRepository) FindByTicketID(ctx context.Context, tx *gorm.DB, ticketID string) (models.DependencyVuln, error) {
	var vuln models.DependencyVuln
	if err := repository.Repository.GetDB(ctx, tx).Preload("Artifacts").Preload("CVE").Preload("CVE.Exploits").Where("ticket_id = ?", ticketID).First(&vuln).Error; err != nil {
		return vuln, err
	}
	return vuln, nil
}

func (repository *dependencyVulnRepository) GetHintsInOrganizationForVuln(ctx context.Context, tx *gorm.DB, orgID uuid.UUID, pURL string, cveID string) (dtos.DependencyVulnHints, error) {
	type stateCount struct {
		State string `json:"state"`
		Count int    `json:"count"`
	}
	var hints dtos.DependencyVulnHints
	stateCounts := make([]stateCount, 0, 7)

	err := repository.GetDB(ctx, tx).Raw(`SELECT state, COUNT(*) as "count" FROM (
	SELECT DISTINCT d.asset_id, d.state as "state"
    FROM dependency_vulns d
    WHERE d.asset_id IN (
        SELECT id FROM assets WHERE project_id IN (
            SELECT id FROM projects WHERE organization_id = ?
        )
    )
    AND LOWER(d.cve_id) = LOWER(?)
    AND d.component_purl = ?
	) AS distinct_deps GROUP BY state`, orgID, cveID, pURL).Scan(&stateCounts).Error
	if err != nil {
		return hints, err
	}
	// convert information from query to hints struct
	for _, state := range stateCounts {
		//maybe use VulnStates for this, needs conversion then
		switch state.State {
		case "open":
			hints.AmountOpen += state.Count
		case "fixed":
			hints.AmountFixed += state.Count
		case "accepted":
			hints.AmountAccepted += state.Count
		case "falsePositive":
			hints.AmountFalsePositive += state.Count
		case "markedForTransfer":
			hints.AmountMarkedForTransfer += state.Count
		default:
			slog.Error("invalid state", "state", state.State) //debug for now, can be removed later
			return hints, fmt.Errorf("invalid state")
		}
	}
	return hints, nil
}

func (repository *dependencyVulnRepository) GetAllOpenVulnsByAssetVersionID(ctx context.Context, tx *gorm.DB, artifactID *uuid.UUID, assetVersionID uuid.UUID) ([]models.DependencyVuln, error) {
	var vulns = []models.DependencyVuln{}

	if artifactID != nil {
		if err := repository.Repository.GetDB(ctx, tx).Preload("CVE").Where("asset_version_id = ? AND state = ? AND EXISTS(SELECT 1 from artifact_dependency_vulns adv WHERE adv.dependency_vuln_id = dependency_vulns.id AND adv.artifact_id = ?)", assetVersionID, dtos.VulnStateOpen, *artifactID).Find(&vulns).Error; err != nil {
			return nil, err
		}
		return vulns, nil
	} else {
		if err := repository.Repository.GetDB(ctx, tx).Preload("CVE").Preload("Artifacts").Where("asset_version_id = ? AND state = ?", assetVersionID, dtos.VulnStateOpen).Find(&vulns).Error; err != nil {
			return nil, err
		}
		return vulns, nil
	}

}

// GetAllOpenVulnsByAssetID preloads Events, needed by CEL VEX rule matching to
// tell whether a rule's outcome was already applied to a vuln.
func (repository *dependencyVulnRepository) GetAllOpenVulnsByAssetID(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, batchSize int) iter.Seq2[[]models.DependencyVuln, error] {
	return repository.GetVulnsWithCveAndArtifacts(ctx, tx, batchSize,
		func(db *gorm.DB) *gorm.DB { return db.Where("state = ?", dtos.VulnStateOpen) },
		func(db *gorm.DB) *gorm.DB { return db.Where("asset_id = ?", assetID) },
		func(db *gorm.DB) *gorm.DB { return db.Preload("Events") },
	)
}

// GetAllOpenVulnsByAssetIDWithoutEvents skips the Events preload for callers
// that don't need it, such as the crowdsourced-vexing recommendation response.
func (repository *dependencyVulnRepository) GetAllOpenVulnsByAssetIDWithoutEvents(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, batchSize int) iter.Seq2[[]models.DependencyVuln, error] {
	return repository.GetVulnsWithCveAndArtifacts(ctx, tx, batchSize,
		func(db *gorm.DB) *gorm.DB { return db.Where("state = ?", dtos.VulnStateOpen) },
		func(db *gorm.DB) *gorm.DB { return db.Where("asset_id = ?", assetID) },
	)
}

// ApplyGroupEventsAndSave applies group events to every vuln sharing their asset signature:
// one UPDATE covering every touched asset signature and one bulk INSERT for all the
// events. Returns the asset signatures it
// touched, so the caller can look up the vulns it affected (e.g. via
// GetVulnsByAssetSignatures) without duplicating this loop at every call site.
func (repository *dependencyVulnRepository) ApplyGroupEventsAndSave(ctx context.Context, tx *gorm.DB, events []models.VulnEvent) ([]int64, error) {
	if len(events) == 0 {
		return nil, nil
	}

	assetSignatures := make([]int64, 0, len(events))
	var changedSignatures []int64
	var states []string
	for i := range events {
		ev := &events[i]
		if ev.AssetSignature == nil {
			continue
		}
		assetSignatures = append(assetSignatures, *ev.AssetSignature)
		scratch := &models.DependencyVuln{}
		statemachine.Apply(scratch, *ev)
		// a comment sets no state, the vulns keep theirs
		if scratch.GetState() != "" {
			changedSignatures = append(changedSignatures, *ev.AssetSignature)
			states = append(states, string(scratch.GetState()))
		}
	}
	if len(assetSignatures) == 0 {
		return nil, nil
	}

	if len(changedSignatures) > 0 {
		if err := repository.GetDB(ctx, tx).Exec(`
			UPDATE dependency_vulns dv
			SET state = v.state, last_state_change = now()
			FROM (SELECT unnest($1::bigint[]) AS asset_signature, unnest($2::text[]) AS state) v
			WHERE dv.asset_signature = v.asset_signature AND dv.state != $3 AND dv.state != v.state
		`, changedSignatures, states, dtos.VulnStateFixed).Error; err != nil {
			return nil, err
		}
	}

	if err := repository.GetDB(ctx, tx).Create(&events).Error; err != nil {
		return nil, err
	}

	return assetSignatures, nil
}

func (repository *dependencyVulnRepository) GetVulnsDistinctBySignature(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, assetVersionID *uuid.UUID, state dtos.VulnState) ([]models.DependencyVuln, error) {
	var vulns = []models.DependencyVuln{}
	q := repository.Repository.GetDB(ctx, tx).Preload("CVE", func(db *gorm.DB) *gorm.DB {
		return db.Omit("Description", "References")
	}).Select("DISTINCT ON (signature) *").
		Where("asset_id = ? AND state = ?", assetID, state)

	if assetVersionID != nil {
		q = q.Where("asset_version_id = ?", assetVersionID)
	}

	if err := q.Order("signature ASC, id ASC").
		Find(&vulns).Error; err != nil {
		return nil, err
	}
	return vulns, nil
}

func (repository *dependencyVulnRepository) GetVulnsDistinctBySignatureWithEvents(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, assetVersionID *uuid.UUID, state dtos.VulnState) ([]models.DependencyVuln, error) {
	vulns, err := repository.GetVulnsDistinctBySignature(ctx, tx, assetID, assetVersionID, state)
	if err != nil {
		return nil, err
	}
	if err := repository.AttachGroupEvents(ctx, tx, vulns, nil); err != nil {
		return nil, err
	}
	return vulns, nil
}

func (repository *dependencyVulnRepository) GetVulnsByAssetSignatures(ctx context.Context, tx *gorm.DB, assetSignatures []int64) ([]models.DependencyVuln, error) {
	var vulns = []models.DependencyVuln{}
	if len(assetSignatures) == 0 {
		return vulns, nil
	}
	if err := repository.Repository.GetDB(ctx, tx).Preload("CVE", func(db *gorm.DB) *gorm.DB {
		return db.Omit("Description", "References")
	}).Preload("Artifacts").Where("asset_signature = ANY (?)", pq.Array(assetSignatures)).Find(&vulns).Error; err != nil {
		return nil, err
	}
	return vulns, nil
}

// Pages by cve, so the vulns of a page share few cves and the dataset rules of a cve are loaded about once. Without cve
// ids every open vuln is returned. The artifacts are not loaded, a VEX rule only needs them for
// some vulns, see GetArtifactsByVulnIDs.
//
// The cve ids are paged in small chunks: the statement is prepared, after five executions postgres switches to a
// generic plan that bitmap scans all vulns of the given cves and sorts them, for every page. With a thousand cves that
// took seconds per page.
func (repository *dependencyVulnRepository) GetOpenVulns(ctx context.Context, tx *gorm.DB, cveIDs []string, batchSize int) iter.Seq2[[]models.DependencyVuln, error] {
	return func(yield func([]models.DependencyVuln, error) bool) {
		if cveIDs == nil {
			repository.pageOpenVulns(ctx, tx, nil, batchSize, yield)
			return
		}
		for chunk := range slices.Chunk(cveIDs, 20) {
			if !repository.pageOpenVulns(ctx, tx, chunk, batchSize, yield) {
				return
			}
		}
	}
}

// Returns false once the caller stopped or an error was yielded.
func (repository *dependencyVulnRepository) pageOpenVulns(ctx context.Context, tx *gorm.DB, cveIDs []string, batchSize int, yield func([]models.DependencyVuln, error) bool) bool {
	db := repository.GetDB(ctx, tx)
	var last *models.DependencyVuln
	for {
		query := db.Preload("CVE", func(db *gorm.DB) *gorm.DB {
			return db.Omit("Description", "References")
		}).Where("state = ?", dtos.VulnStateOpen)
		if cveIDs != nil {
			query = query.Where("cve_id = ANY (?)", pq.Array(cveIDs))
		}
		if last != nil {
			query = query.Where("(cve_id, id) > (?, ?)", last.CVEID, last.ID)
		}
		var vulns []models.DependencyVuln
		if err := query.Order("cve_id, id").Limit(batchSize).Find(&vulns).Error; err != nil {
			yield(nil, err)
			return false
		}
		if len(vulns) == 0 {
			return true
		}
		if !yield(vulns, nil) {
			return false
		}
		if len(vulns) < batchSize {
			return true
		}
		last = &vulns[len(vulns)-1]
	}
}

func (repository *dependencyVulnRepository) GetVulnsWithCveAndArtifacts(ctx context.Context, tx *gorm.DB, batchSize int, scopes ...func(*gorm.DB) *gorm.DB) iter.Seq2[[]models.DependencyVuln, error] {
	return func(yield func([]models.DependencyVuln, error) bool) {
		db := repository.GetDB(ctx, tx)
		offset := 0
		for {
			query := db.Preload("CVE", func(db *gorm.DB) *gorm.DB {
				return db.Omit("Description", "References")
			}).Scopes(scopes...)

			var vulns = []models.DependencyVuln{}
			if err := query.Order("cve_id, vulnerability_path, created_at ASC").Limit(batchSize).Offset(offset).Find(&vulns).Error; err != nil {
				yield(nil, err)
				return
			}

			if len(vulns) == 0 {
				return
			}

			openIDs := db.Table("dependency_vulns").
				Select("id").
				Scopes(scopes...)

			type artifactRow struct {
				models.Artifact
				DependencyVulnID uuid.UUID
			}
			var rows []artifactRow
			// nosemgrep: sql-use-of-where-in
			if err := db.Table("artifact_dependency_vulns AS adv").
				Select("artifacts.*, adv.dependency_vuln_id").
				Joins("JOIN artifacts ON adv.artifact_id = artifacts.id").
				Where("adv.dependency_vuln_id IN (?)", openIDs).
				Find(&rows).Error; err != nil {
				yield(nil, err)
				return
			}

			artifactsByVulnID := make(map[uuid.UUID][]models.Artifact, len(vulns))
			for _, r := range rows {
				artifactsByVulnID[r.DependencyVulnID] = append(artifactsByVulnID[r.DependencyVulnID], r.Artifact)
			}
			for i := range vulns {
				vulns[i].Artifacts = artifactsByVulnID[vulns[i].ID]
			}

			if !yield(vulns, nil) {
				return
			}

			// batchSize <= 0 means "no limit" (GORM treats Limit(-1) as unlimited) -
			// the query above already returned everything there is, so stop instead
			// of issuing a second, pointless round trip.
			if batchSize <= 0 || len(vulns) < batchSize {
				return
			}

			offset += len(vulns)
		}
	}
}

// Override the base GetAllVulnsByAssetID method to preload artifacts
func (repository *dependencyVulnRepository) GetAllVulnsByAssetID(ctx context.Context, tx *gorm.DB, assetID uuid.UUID) ([]models.DependencyVuln, error) {
	var vulns = []models.DependencyVuln{}
	if err := repository.Repository.GetDB(ctx, tx).Preload("CVE").Preload("Artifacts").Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Where("asset_id = ?", assetID).Find(&vulns).Error; err != nil {
		return nil, err
	}
	if err := repository.AttachGroupEvents(ctx, tx, vulns, nil); err != nil {
		return nil, err
	}
	return vulns, nil
}

func (repository *dependencyVulnRepository) GetAllVulnsByAssetIDWithTicketIDs(ctx context.Context, tx *gorm.DB, assetID uuid.UUID) ([]models.DependencyVuln, error) {
	var vulns = []models.DependencyVuln{}
	err := repository.Repository.GetDB(ctx, tx).Raw("SELECT * FROM dependency_vulns WHERE asset_id = ? AND ticket_id IS NOT NULL AND state = ?", assetID.String(), dtos.VulnStateOpen).Find(&vulns).Error
	if err != nil {
		return nil, err
	}
	return vulns, nil
}

func (repository *dependencyVulnRepository) GetAllVulnsByArtifact(
	ctx context.Context,
	tx *gorm.DB,
	artifact models.Artifact,
) ([]models.DependencyVuln, error) {

	var vulns []models.DependencyVuln

	err := repository.Repository.GetDB(ctx, tx).
		Model(&models.DependencyVuln{}).
		Where(`
			EXISTS (
				SELECT 1
				FROM artifact_dependency_vulns adv
				WHERE adv.dependency_vuln_id = dependency_vulns.id
				  AND adv.artifact_id = ?
			)
		`,
			artifact.ID,
		).
		Preload("Artifacts").
		Preload("CVE").
		Find(&vulns).Error

	return vulns, err
}

func (repository *dependencyVulnRepository) GetAllVulnsForTagsAndDefaultBranchInAsset(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, excludedStates []dtos.VulnState) ([]models.DependencyVuln, error) {
	var vulns []models.DependencyVuln
	var err error
	// choose which states we want to include
	if len(excludedStates) == 0 {
		err = repository.Repository.GetDB(ctx, tx).Raw(`SELECT vulns.* FROM dependency_vulns vulns 
		LEFT JOIN asset_versions av ON vulns.asset_version_id = av.id
		WHERE vulns.asset_id = ? AND (av.default_branch = true OR av.type = 'tag');`, assetID).Preload("Events", func(db *gorm.DB) *gorm.DB {
			return db.Order("created_at ASC")
		}).Preload("Artifacts").Find(&vulns).Error
	} else {
		err = repository.Repository.GetDB(ctx, tx).Raw(`SELECT vulns.* FROM dependency_vulns vulns 
		LEFT JOIN asset_versions av ON vulns.asset_version_id = av.id
		WHERE vulns.asset_id = ? AND vulns.state <> ALL (?) AND (av.default_branch = true OR av.type = 'tag');`, assetID, pq.Array(excludedStates)).Preload("Events", func(db *gorm.DB) *gorm.DB {
			return db.Order("created_at ASC")
		}).Preload("Artifacts").Find(&vulns).Error
	}
	if err != nil {
		return nil, err
	}
	return vulns, nil
}

func (repository *dependencyVulnRepository) GetDependencyVulnByCVEIDAndAssetID(ctx context.Context, tx *gorm.DB, cveID string, assetID uuid.UUID) ([]models.DependencyVuln, error) {
	var vuln []models.DependencyVuln
	err := repository.Repository.GetDB(ctx, tx).Preload("Events", func(db *gorm.DB) *gorm.DB {
		return db.Order("created_at ASC")
	}).Preload("Artifacts").Preload("CVE").Where("LOWER(cve_id) = LOWER(?) AND asset_id = ?", cveID, assetID).Find(&vuln).Error
	if err != nil {
		return nil, err
	}
	if err := repository.AttachGroupEvents(ctx, tx, vuln, nil); err != nil {
		return nil, err
	}
	return vuln, nil
}
func (repository *dependencyVulnRepository) GetArtifactsByVulnIDs(ctx context.Context, tx *gorm.DB, vulnIDs []uuid.UUID) (map[uuid.UUID][]models.Artifact, error) {
	type artifactOfVuln struct {
		DependencyVulnID uuid.UUID
		models.Artifact
	}
	result := make(map[uuid.UUID][]models.Artifact, len(vulnIDs))
	for chunk := range slices.Chunk(vulnIDs, 10_000) {
		var rows []artifactOfVuln
		if err := repository.GetDB(ctx, tx).Table("artifact_dependency_vulns").
			Select("artifact_dependency_vulns.dependency_vuln_id, artifacts.*").
			Joins("JOIN artifacts ON artifacts.id = artifact_dependency_vulns.artifact_id").
			Where("artifact_dependency_vulns.dependency_vuln_id = ANY (?)", pq.Array(chunk)).
			Scan(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			result[row.DependencyVulnID] = append(result[row.DependencyVulnID], row.Artifact)
		}
	}
	return result, nil
}
