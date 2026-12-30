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

package shared

import (
	"context"
	"errors"
	"io"
	"iter"
	"net/http"
	"time"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/gocsaf/csaf/v3/csaf"
	"github.com/google/uuid"
	toto "github.com/in-toto/in-toto-golang/in_toto"
	"pault.ag/go/debian/control"

	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/dtos/sarif"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/statemachine"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"

	"github.com/openvex/go-vex/pkg/vex"
	"github.com/package-url/packageurl-go"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type DaemonRunner interface {
	RunDaemonPipelineForAsset(ctx context.Context, assetID uuid.UUID) error
	RunAssetPipeline(ctx context.Context, forceAll bool)
	AssetPipelineStatus(ctx context.Context, assetID uuid.UUID) (dtos.AssetPipelineDTO, error)
	UpdateFixedVersions(ctx context.Context) error
	UpdateVulnDB(ctx context.Context) error
	UpdateOpenSourceInsightInformation(ctx context.Context) error
	RunCrowdsourcedVexingDaemon(ctx context.Context) error
	RunVEXRuleRecommendationDaemon(ctx context.Context) error
	RunVEXRuleRecommendationApplyDaemon(ctx context.Context) error
	RunExploitabilityExchangeSubmitDaemon(ctx context.Context) error
	RunExploitabilityExchangeFetchDaemon(ctx context.Context) error
	CollectSBOMGarbage(ctx context.Context) error
	CollectExternalEntityGarbage(ctx context.Context) error
	ScanAllAssets(ctx context.Context) error

	RegisterJobs(schedule bool) error
	StartBenchmarkJobs(ctx context.Context, stages []string)
}

// Known outcomes of ResolveFixedVersions - every other error is an actual failure (network, decoding, ...)
var (
	// ErrNoFixedVersionAvailable - the path was analyzed, but no upgrade of the direct dependency fixes the vulnerability
	ErrNoFixedVersionAvailable = errors.New("no fixed version available")
	// ErrFixedVersionResolutionUnsupported - the path cannot be analyzed, e.g. unsupported ecosystem or unparsable versions
	ErrFixedVersionResolutionUnsupported = errors.New("fixed version resolution unsupported")
)

type FixedVersionResolver interface {
	ResolveFixedVersions(path []packageurl.PackageURL, fixedVersion string) (string, error)
}

type ReleaseService interface {
	ListByProject(ctx context.Context, projectID uuid.UUID) ([]models.Release, error)
	ListByProjectPaged(ctx context.Context, projectID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[models.Release], error)
	Read(ctx context.Context, id uuid.UUID) (models.Release, error)
	ReadRecursive(ctx context.Context, id uuid.UUID) (models.Release, error)
	Create(ctx context.Context, r *models.Release) error
	Update(ctx context.Context, r *models.Release) error
	Delete(ctx context.Context, id uuid.UUID) error
	AddItem(ctx context.Context, item *models.ReleaseItem) error
	RemoveItem(ctx context.Context, id uuid.UUID) error
	ListCandidates(ctx context.Context, projectID uuid.UUID, releaseID *uuid.UUID) ([]models.Artifact, []models.Release, error)
	FindOrCreate(ctx context.Context, projectID uuid.UUID, name string) (models.Release, error)
}

type Authorizer interface {
	VerifyRequestSignature(ctx context.Context, req *http.Request) (AuthSession, error)
	VerifyAdminRequest(req *http.Request) (bool, error)
	VerifyAPIToken(ctx context.Context, token string) (AuthSession, error)
}
type PersonalAccessTokenService interface {
	Authorizer
	RevokeByPrivateKey(ctx context.Context, privKey string) error
	// ToModel builds a PAT from the request. For symmetric PATs the cleartext bearer token is
	// returned as the second value — it must be shown to the user once and is never stored.
	ToModel(ctx context.Context, request dtos.PatCreateRequest, owner dtos.TokenOwner) (models.PAT, string, error)
	CheckForValidTokenByFingerprint(ctx context.Context, fingerprint string) (models.PAT, bool)
}

type CSAFService interface {
	GetVexFromCsafProvider(ctx context.Context, url string) ([]csaf.Advisory, error)
	GetVexFromCsafAdvisoryURL(ctx context.Context, url string) (csaf.Advisory, error)

	GenerateCSAFReport(ctx context.Context, orgName string, assetID uuid.UUID, assetName string, cveID string) (csaf.Advisory, error)
	GenerateCSAFReportForVulns(ctx context.Context, orgName string, title *string, vulns []models.DependencyVuln) (csaf.Advisory, error)
	GetOldestVulnPerUniqueCVE(ctx context.Context, assetID uuid.UUID) ([]models.DependencyVuln, error)
	GetAllAdvisories(ctx context.Context, assetID uuid.UUID) ([]models.Advisory, error)
	GenerateCSAFReportForAdvisory(ctx context.Context, advisory *models.Advisory, orgName string, assetID uuid.UUID, assetName string) (csaf.Advisory, error)
}

type SBOMScanner interface {
	Scan(ctx context.Context, tx DB, forest normalize.MerkleForest) ([]models.VulnInPackage, error)
}
type ProjectRepository interface {
	Read(ctx context.Context, tx DB, projectID uuid.UUID) (models.Project, error)
	ReadWithoutErrorLog(ctx context.Context, tx *gorm.DB, id uuid.UUID) (models.Project, error)
	ReadBySlug(ctx context.Context, tx DB, organizationID uuid.UUID, slug string) (models.Project, error)
	ReadBySlugUnscoped(ctx context.Context, tx DB, organizationID uuid.UUID, slug string) (models.Project, error)
	Update(ctx context.Context, tx DB, project *models.Project) error
	Delete(ctx context.Context, tx DB, projectID uuid.UUID) error
	Create(ctx context.Context, tx DB, project *models.Project) error
	Activate(ctx context.Context, tx DB, projectID uuid.UUID) error
	RecursivelyGetChildProjects(ctx context.Context, tx DB, projectID uuid.UUID) ([]models.Project, error)
	GetAncestors(ctx context.Context, tx DB, projectID uuid.UUID) ([]models.Project, error)
	GetDirectChildProjects(ctx context.Context, tx DB, projectID uuid.UUID) ([]models.Project, error)
	GetDirectChildProjectsWithProviderID(ctx context.Context, tx DB, parentID uuid.UUID, providerID string) ([]models.Project, error)
	GetChildProjectsForParents(ctx context.Context, tx DB, parentIDs []uuid.UUID, providerID string) ([]models.Project, error)
	GetByOrgID(ctx context.Context, tx DB, organizationID uuid.UUID) ([]models.Project, error)
	GetProjectByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) (models.Project, error)
	GetOrgProjectSlugsByProjectID(ctx context.Context, tx DB, projectID uuid.UUID) (string, string, error)
	GetByProjectIDs(ctx context.Context, tx DB, projectIDs []uuid.UUID) ([]models.Project, error)
	List(ctx context.Context, tx DB, idSlice []uuid.UUID, parentID *uuid.UUID, organizationID uuid.UUID) ([]models.Project, error)
	ListPaged(ctx context.Context, tx DB, projectIDs []uuid.UUID, parentID *uuid.UUID, orgID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[models.Project], error)
	Upsert(ctx context.Context, tx DB, projects *[]*models.Project, conflictingColumns []clause.Column, toUpdate []string) error
	UpsertSplit(ctx context.Context, tx DB, externalProviderID string, projects []*models.Project) ([]*models.Project, []*models.Project, error)
	ListSubProjectsAndAssets(ctx context.Context, tx DB, allowedAssetIDs []string, allowedProjectIDs []uuid.UUID, parentID *uuid.UUID, orgID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[dtos.ProjectAsset], error)
	SearchProjectsWithSubProjectsAndAssetsPaged(ctx context.Context, tx DB, allowedAssetIDs []string, allowedProjectIDs []string, parentID *uuid.UUID, orgID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[dtos.Project], error)
	All(ctx context.Context, tx DB) ([]models.Project, error)
	CleanupExternalProjectAssetVersion(ctx context.Context, tx DB, organizationID uuid.UUID, providerID string, projectExternalEntityID string, assetExternalEntityID string, assetVersionName string, artifactName string) error
}
type TeamRepository interface {
	utils.Repository[uuid.UUID, models.Team, DB]
	GetByOrgID(ctx context.Context, tx DB, orgID uuid.UUID) ([]models.Team, error)
}
type DependencyProxySecretRepository interface {
	utils.Repository[uuid.UUID, models.DependencyProxySecret, DB]
	GetOrCreateByOrgID(ctx context.Context, tx DB, orgID uuid.UUID) (models.DependencyProxySecret, error)
	GetOrCreateByProjectID(ctx context.Context, tx DB, projectID uuid.UUID) (models.DependencyProxySecret, error)
	GetOrCreateByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) (models.DependencyProxySecret, error)
	UpdateSecret(ctx context.Context, tx DB, proxy models.DependencyProxySecret) (models.DependencyProxySecret, error)
	GetBySecret(ctx context.Context, tx DB, secret uuid.UUID) (models.DependencyProxySecret, error)
	GetSigningKey(ctx context.Context, tx DB, secret uuid.UUID) (privateKey, publicKey string, err error)
	BackfillSigningKeys(ctx context.Context, tx DB) (updated int, err error)
}

type DependencyProxySecretService interface {
	GetOrCreateByOrgID(ctx context.Context, orgID uuid.UUID) (models.DependencyProxySecret, error)
	GetOrCreateByProjectID(ctx context.Context, projectID uuid.UUID) (models.DependencyProxySecret, error)
	GetOrCreateByAssetID(ctx context.Context, assetID uuid.UUID) (models.DependencyProxySecret, error)
	UpdateSecret(ctx context.Context, proxy models.DependencyProxySecret) (models.DependencyProxySecret, error)
	GetModelBySecret(ctx context.Context, secret uuid.UUID) (string, uuid.UUID, error)
	GetSigningKey(ctx context.Context, secret uuid.UUID) (privateKey, publicKey string, err error)
	BackfillSigningKeys(ctx context.Context) (updated int, err error)
}

type DBEncryptionService interface {
	LoadDBEncryptionKey()
	MaybeDecryptData(data string) (string, error)
	EncryptAndWrapData(data string) (string, error)
}

type AssetRepository interface {
	utils.Repository[uuid.UUID, models.Asset, DB]
	GetAllowedAssetsByProjectID(ctx context.Context, tx DB, allowedAssetIDs []string, projectID uuid.UUID) ([]models.Asset, error)
	GetByProjectID(ctx context.Context, tx DB, projectID uuid.UUID) ([]models.Asset, error)
	GetByProjectIDs(ctx context.Context, tx DB, projectIDs []uuid.UUID) ([]models.Asset, error)
	GetAssetIDs(ctx context.Context, tx DB, orgID uuid.UUID, projectID *uuid.UUID) ([]uuid.UUID, error)
	GetByProjectIDsWithProviderID(ctx context.Context, tx DB, projectIDs []uuid.UUID, providerID string) ([]models.Asset, error)
	GetByOrgID(ctx context.Context, tx DB, organizationID uuid.UUID) ([]models.Asset, error)
	FindByName(ctx context.Context, tx DB, name string) (models.Asset, error)
	FindAssetByExternalProviderID(ctx context.Context, tx DB, externalEntityProviderID string, externalEntityID string) (*models.Asset, error)
	GetFQNByID(ctx context.Context, tx DB, id uuid.UUID) (string, error)
	ReadBySlug(ctx context.Context, tx DB, projectID uuid.UUID, slug string) (models.Asset, error)
	GetAssetIDBySlug(ctx context.Context, tx DB, projectID uuid.UUID, slug string) (uuid.UUID, error)
	Update(ctx context.Context, tx DB, asset *models.Asset) error
	ReadBySlugUnscoped(ctx context.Context, tx DB, projectID uuid.UUID, slug string) (models.Asset, error)
	GetAllAssetsFromDB(ctx context.Context, tx DB) ([]models.Asset, error)
	ReadWithAssetVersions(ctx context.Context, tx DB, assetID uuid.UUID) (models.Asset, error)
	GetAssetsWithVulnSharingEnabled(ctx context.Context, tx DB, orgID uuid.UUID) ([]models.Asset, error)
	Upsert(ctx context.Context, tx DB, assets *[]*models.Asset, conflictingColumns []clause.Column, updateOnly []string) error
	UpsertSplit(ctx context.Context, tx DB, externalProviderID string, assets []*models.Asset) ([]*models.Asset, []*models.Asset, error)
	ReadWithProject(ctx context.Context, tx *gorm.DB, id uuid.UUID) (models.Asset, error)
	ReadWithProjects(ctx context.Context, tx *gorm.DB, id []uuid.UUID) ([]models.Asset, error)
	ReadWithoutErrorLog(ctx context.Context, tx *gorm.DB, id uuid.UUID) (models.Asset, error)
	ReadInProjectTree(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, rootProjectID uuid.UUID) (models.Asset, error)
	GetOrgProjectAssetSlugsByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) (string, string, string, error)
	RemoveRepositoryConnectionByPrefix(ctx context.Context, tx DB, repositoryIDPrefix string) error
}

type AttestationRepository interface {
	utils.Repository[string, models.Attestation, DB]
	GetByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.Attestation, error)
	GetByAssetVersionID(ctx context.Context, tx DB, assetVersionID uuid.UUID) ([]models.Attestation, error)
}

type ArtifactRepository interface {
	utils.Repository[uuid.UUID, models.Artifact, DB]
	GetByAssetVersionID(ctx context.Context, tx DB, assetVersionID uuid.UUID) ([]models.Artifact, error)
	FindOrCreate(ctx context.Context, tx DB, artifact *models.Artifact) error
	ReadArtifact(ctx context.Context, tx DB, name string, assetVersionID uuid.UUID) (models.Artifact, error)
	DeleteArtifact(ctx context.Context, tx DB, assetVersionID uuid.UUID, artifactName string) error
	GetAllArtifactAffectedByDependencyVuln(ctx context.Context, tx DB, vulnID uuid.UUID) ([]models.Artifact, error)
	GetByAssetVersionIDs(ctx context.Context, tx DB, assetVersionIDs []uuid.UUID) ([]models.Artifact, error)
	CleanupOrphanedRecords(ctx context.Context) error
	GetByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.Artifact, error)
	GetByAssetIDs(ctx context.Context, tx DB, assetIDs []uuid.UUID) ([]models.Artifact, error)
	GetArtifactIDsByLabels(ctx context.Context, tx DB, orgID uuid.UUID, projectID, assetID *uuid.UUID, labels []string) ([]uuid.UUID, error)
}

type ReleaseRepository interface {
	utils.Repository[uuid.UUID, models.Release, DB]
	GetByProjectID(ctx context.Context, tx DB, projectID uuid.UUID) ([]models.Release, error)
	ReadWithItems(ctx context.Context, tx DB, id uuid.UUID) (models.Release, error)
	ReadRecursive(ctx context.Context, tx DB, id uuid.UUID) (models.Release, error)
	GetByProjectIDPaged(ctx context.Context, tx DB, projectID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[models.Release], error)
	CreateReleaseItem(ctx context.Context, tx DB, item *models.ReleaseItem) error
	DeleteReleaseItem(ctx context.Context, tx DB, id uuid.UUID) error
	GetCandidateItemsForRelease(ctx context.Context, tx DB, projectID uuid.UUID, releaseID *uuid.UUID) ([]models.Artifact, []models.Release, error)
	FindOrCreate(ctx context.Context, tx DB, projectID uuid.UUID, name string) (models.Release, error)
}

type CveRepository interface {
	utils.Repository[string, models.CVE, DB]
	FindByID(ctx context.Context, tx DB, id string) (models.CVE, error)
	GetLastModDate(ctx context.Context, tx DB) (time.Time, error)
	GetAllCVEsID(ctx context.Context, tx DB) ([]string, error)
	SaveCveAffectedComponents(ctx context.Context, tx DB, cveID string, affectedComponentHashes []int64) error
	FindCVE(ctx context.Context, tx DB, id string) (models.CVE, error)
	FindCVEs(ctx context.Context, tx DB, ids []string) ([]models.CVE, error)
	FindAllListPaged(ctx context.Context, tx DB, pageInfo PageInfo, filter []FilterQuery, sort []SortQuery) (Paged[models.CVE], error)
	CreateCVEWithConflictHandling(ctx context.Context, tx DB, cve *models.CVE) error
	CreateCVEAffectedComponentsEntries(ctx context.Context, tx DB, cve *models.CVE, components []models.AffectedComponent) error
	UpdateEpssBatch(ctx context.Context, tx DB, batch []models.CVE) error
	GetAllRelatedCVEsForCVE(ctx context.Context, tx DB, cveID string) (map[dtos.RelationshipType][]models.CVE, error)
}

type EPSService interface {
	Fetch(ctx context.Context) (map[string]dtos.EPSS, error)
}

type CweRepository interface {
	GetAllCWEsID(ctx context.Context, tx DB) ([]string, error)
	SaveBatch(ctx context.Context, tx DB, cwes []models.CWE) error
}

type ExploitRepository interface {
	GetAllExploitsID(ctx context.Context, tx DB) ([]string, error)
	SaveBatch(ctx context.Context, tx DB, exploits []models.Exploit) error
	Begin(ctx context.Context) DB
}

type AffectedComponentRepository interface {
	utils.Repository[string, models.AffectedComponent, DB]
}

type MaliciousPackageChecker interface {
	GetMaliciousComponents(ctx context.Context, ecosystem, packageName string) ([]models.MaliciousAffectedComponent, error)
	GetMaliciousPackage(ctx context.Context, id string) (models.MaliciousPackage, error)
}

type ComponentRepository interface {
	utils.Repository[string, models.Component, DB]
	LoadComponentsWithProject(ctx context.Context, tx DB, overwrittenLicenses []models.LicenseRisk, assetVersion models.AssetVersion, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[models.ComponentDependency], error)
	SearchImpact(ctx context.Context, tx DB, artifactIDs []uuid.UUID, pageInfo PageInfo, search string, sort []SortQuery) (Paged[dtos.Group], error)
	GetImpactTreeLevel(ctx context.Context, tx DB, artifactIDs []uuid.UUID, key string, parentID *uuid.UUID, pageInfo PageInfo, sort []SortQuery) (Paged[dtos.ImpactTreeNode], error)
	GetImpactAssetVersions(ctx context.Context, tx DB, artifactIDs []uuid.UUID, key string, assetPath string, pageInfo PageInfo, sort []SortQuery) (Paged[dtos.GroupWithItems[dtos.ImpactOccurrence]], error)
	FindByIDs(ctx context.Context, tx DB, ids []string) ([]models.Component, error)
	FindDueForEnrichment(ctx context.Context, tx DB, afterID string, limit int) ([]models.Component, error)
	SyncWithSBOMs(ctx context.Context, tx DB) (inserted int64, deleted int64, err error)
}

// SBOMRepository stores SBOMs as content-addressed merkle trees. Scanning an
// asset version means fetching its SBOMs here and loading the trees they point
// at - there is no per-asset-version graph to assemble.
type SBOMRepository interface {
	utils.Repository[string, models.SBOM, DB]

	SaveTree(ctx context.Context, tx DB, sbom models.SBOM, tree *normalize.MerkleTree) error
	FindByAssetVersion(ctx context.Context, tx DB, assetVersionID uuid.UUID) ([]models.SBOM, error)
	FindByArtifact(ctx context.Context, tx DB, assetVersionID uuid.UUID, artifactName string) ([]models.SBOM, error)
	FindBySource(ctx context.Context, tx DB, assetVersionID uuid.UUID, artifactName, source string) ([]models.SBOM, error)
	LoadTree(ctx context.Context, tx DB, rootSubtreeHash uuid.UUID) (*normalize.MerkleTree, error)
	FindSBOMsContainingComponent(ctx context.Context, tx DB, componentID string) ([]models.SBOM, error)
	DeleteByArtifact(ctx context.Context, tx DB, assetVersionID uuid.UUID, artifactName string) error
	DeleteBySource(ctx context.Context, tx DB, assetVersionID uuid.UUID, artifactName, source string) error
	CollectGarbage(ctx context.Context, tx DB) (int64, error)
}

type DependencyVulnRepository interface {
	utils.Repository[uuid.UUID, models.DependencyVuln, DB]

	GetByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.DependencyVuln, error)
	GetAllVulnsByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.DependencyVuln, error)
	GetAllOpenVulnsByAssetIDWithoutEvents(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, batchSize int) iter.Seq2[[]models.DependencyVuln, error]
	GetAllOpenVulnsByAssetID(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, batchSize int) iter.Seq2[[]models.DependencyVuln, error]
	GetVulnsDistinctBySignature(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, assetVersionID *uuid.UUID, state dtos.VulnState) ([]models.DependencyVuln, error)
	GetVulnsDistinctBySignatureWithEvents(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, assetVersionID *uuid.UUID, state dtos.VulnState) ([]models.DependencyVuln, error)
	GetVulnsByAssetSignatures(ctx context.Context, tx *gorm.DB, assetSignatures []int64) ([]models.DependencyVuln, error)
	GetOpenVulns(ctx context.Context, tx *gorm.DB, cveIDs []string, batchSize int) iter.Seq2[[]models.DependencyVuln, error]
	GetOpenVulnsChangedSince(ctx context.Context, tx *gorm.DB, since time.Time, batchSize int) iter.Seq2[[]models.DependencyVuln, error]
	GetArtifactsByVulnIDs(ctx context.Context, tx *gorm.DB, vulnIDs []uuid.UUID) (map[uuid.UUID][]models.Artifact, error)

	GetAllVulnsByAssetIDWithTicketIDs(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.DependencyVuln, error)
	GetDependencyVulnByCVEIDAndAssetID(ctx context.Context, tx DB, cveID string, assetID uuid.UUID) ([]models.DependencyVuln, error)
	GetAllOpenVulnsByAssetVersionID(ctx context.Context, tx DB, artifactID *uuid.UUID, assetVersionID uuid.UUID) ([]models.DependencyVuln, error)
	GetDependencyVulnsByAssetVersion(ctx context.Context, tx DB, assetVersionID uuid.UUID, artifactID *uuid.UUID) ([]models.DependencyVuln, error)
	GetPackagesByAssetVersionPaged(ctx context.Context, tx DB, assetVersionID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[dtos.Group], error)
	GetByPackageAndAssetVersionPaged(ctx context.Context, tx DB, assetVersionID uuid.UUID, packageName string, pageInfo PageInfo, search string, filter []FilterQuery) (Paged[dtos.GroupWithItems[models.DependencyVuln]], error)
	GetSelectableIDsByPackages(ctx context.Context, tx DB, assetVersionID uuid.UUID, packages []string, search string, filter []FilterQuery) ([]uuid.UUID, error)
	GetDependencyVulnsByAssetVersionPagedAndFlat(ctx context.Context, tx DB, assetVersionID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[models.DependencyVuln], error)
	ListByAssetAndAssetVersionWithoutEvents(ctx context.Context, tx DB, assetVersionID uuid.UUID) ([]models.DependencyVuln, error)
	GetDependencyVulnsByPurl(ctx context.Context, tx DB, purls []string) ([]models.DependencyVuln, error)
	ApplyAndSave(ctx context.Context, tx DB, dependencyVuln *models.DependencyVuln, vulnEvent *models.VulnEvent) error
	ApplyGroupEventsAndSave(ctx context.Context, tx DB, events []models.VulnEvent) ([]int64, error)
	GetDependencyVulnsByDefaultAssetVersion(ctx context.Context, tx DB, assetID uuid.UUID, artifactName *string) ([]models.DependencyVuln, error)
	ListUnfixedByAssetAndAssetVersion(ctx context.Context, tx DB, assetVersionID uuid.UUID, artifactID *uuid.UUID) ([]models.DependencyVuln, error)
	ListUnfixedByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.DependencyVuln, error)
	GetHintsInOrganizationForVuln(ctx context.Context, tx DB, orgID uuid.UUID, pURL string, cveID string) (dtos.DependencyVulnHints, error)
	GetAllByAssetIDAndState(ctx context.Context, tx DB, assetID uuid.UUID, state dtos.VulnState, durationSinceStateChange time.Duration) ([]models.DependencyVuln, error)
	GetDependencyVulnsByOtherAssetVersions(ctx context.Context, tx DB, assetVersionID uuid.UUID, assetID uuid.UUID, assetSignatures []int64) ([]models.DependencyVuln, error)
	GetAllVulnsByArtifact(ctx context.Context, tx DB, artifact models.Artifact) ([]models.DependencyVuln, error)
	GetAllVulnsForTagsAndDefaultBranchInAsset(ctx context.Context, tx DB, assetID uuid.UUID, excludedStates []dtos.VulnState) ([]models.DependencyVuln, error)
	// regardless of path. Used for applying status changes to all instances of a CVE+component combination.
	FindByCVEAndComponentPurl(ctx context.Context, tx DB, assetID uuid.UUID, cveID string, componentPurl string) ([]models.DependencyVuln, error)
	GetByVexRuleID(ctx context.Context, tx DB, vexRuleID string) ([]models.DependencyVuln, error)
	GetByVexRuleIDs(ctx context.Context, tx DB, vexRuleIDs []string) ([]models.DependencyVuln, error)
	ApplyAndSaveBatch(ctx context.Context, tx DB, vulns []models.DependencyVuln, events []models.VulnEvent) error
	AttachGroupEvents(ctx context.Context, tx *gorm.DB, vulns []models.DependencyVuln, cutoff *time.Time) error
}

type FirstPartyVulnRepository interface {
	utils.Repository[uuid.UUID, models.FirstPartyVuln, DB]
	GetDefaultFirstPartyVulnsByProjectIDPaged(ctx context.Context, tx DB, projectID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[models.FirstPartyVuln], error)
	GetDefaultFirstPartyVulnsByOrgIDPaged(ctx context.Context, tx DB, userAllowedProjectIds []string, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[models.FirstPartyVuln], error)
	GetByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.FirstPartyVuln, error)
	GetByAssetVersionPaged(ctx context.Context, tx DB, assetVersionID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[models.FirstPartyVuln], map[string]int, error)
	ListByScanner(ctx context.Context, tx DB, assetVersionID uuid.UUID, scannerID string) ([]models.FirstPartyVuln, error)
	ApplyAndSave(ctx context.Context, tx DB, dependencyVuln *models.FirstPartyVuln, vulnEvent *models.VulnEvent) error
	GetByAssetVersion(ctx context.Context, tx DB, assetVersionID uuid.UUID) ([]models.FirstPartyVuln, error)
	GetOpenByAssetVersion(ctx context.Context, tx DB, assetVersionID uuid.UUID) ([]models.FirstPartyVuln, error)
	GetFirstPartyVulnsByOtherAssetVersions(ctx context.Context, tx DB, assetVersionID uuid.UUID, assetID uuid.UUID, scannerID string) ([]models.FirstPartyVuln, error)
	ListUnfixedByAssetAndAssetVersionAndScanner(ctx context.Context, tx DB, assetVersionID uuid.UUID, scannerID string) ([]models.FirstPartyVuln, error)
}

type LicenseRiskRepository interface {
	utils.Repository[uuid.UUID, models.LicenseRisk, DB]
	GetByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.LicenseRisk, error)
	GetAllLicenseRisksForAssetVersionPaged(ctx context.Context, tx DB, assetVersionID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[models.LicenseRisk], error)
	GetAllLicenseRisksForAssetVersion(ctx context.Context, tx DB, assetVersionID uuid.UUID) ([]models.LicenseRisk, error)
	GetLicenseRisksByOtherAssetVersions(ctx context.Context, tx DB, assetVersionID uuid.UUID, assetID uuid.UUID) ([]models.LicenseRisk, error)
	GetAllOverwrittenLicensesForAssetVersion(ctx context.Context, tx DB, assetVersionID uuid.UUID) ([]models.LicenseRisk, error)
	MaybeGetLicenseOverwriteForComponent(ctx context.Context, tx DB, assetVersionID uuid.UUID, pURL packageurl.PackageURL) (models.LicenseRisk, error)
	DeleteByComponentPurl(ctx context.Context, tx DB, assetVersionID uuid.UUID, purl packageurl.PackageURL) error
	ListByArtifactName(ctx context.Context, tx DB, assetVersionID uuid.UUID, artifactName string) ([]models.LicenseRisk, error)
	ApplyAndSave(ctx context.Context, tx DB, licenseRisk *models.LicenseRisk, vulnEvent *models.VulnEvent) error
}

type InTotoLinkRepository interface {
	utils.Repository[uuid.UUID, models.InTotoLink, DB]
	FindByAssetAndSupplyChainID(ctx context.Context, tx DB, assetID uuid.UUID, supplyChainID string) ([]models.InTotoLink, error)
	FindBySupplyChainID(ctx context.Context, tx DB, supplyChainID string) ([]models.InTotoLink, error)
}

type PersonalAccessTokenRepository interface {
	utils.Repository[uuid.UUID, models.PAT, DB]
	ReadUnscoped(ctx context.Context, tx DB, id uuid.UUID) (models.PAT, error)
	DeleteUnscoped(ctx context.Context, tx DB, id uuid.UUID) error
	GetByFingerprint(ctx context.Context, tx DB, fingerprint string) (models.PAT, error)
	GetByBearerTokenHash(ctx context.Context, tx DB, tokenHash string) (models.PAT, error)
	FindByUserIDs(ctx context.Context, tx DB, userID []uuid.UUID) ([]models.PAT, error)
	ListByUserID(ctx context.Context, tx DB, userID string) ([]models.PAT, error)
	ListByOrgID(ctx context.Context, tx DB, orgID uuid.UUID) ([]models.PAT, error)
	ListByProjectID(ctx context.Context, tx DB, projectID uuid.UUID) ([]models.PAT, error)
	ListByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.PAT, error)
	DeleteByFingerprint(ctx context.Context, tx DB, fingerprint string) error
	MarkAsLastUsedNowByID(ctx context.Context, tx DB, id uuid.UUID) error
}

type SupplyChainRepository interface {
	utils.Repository[uuid.UUID, models.SupplyChain, DB]
	FindByDigest(ctx context.Context, tx DB, digest string) ([]models.SupplyChain, error)
	FindBySupplyChainID(ctx context.Context, tx DB, supplyChainID string) ([]models.SupplyChain, error)
	PercentageOfVerifiedSupplyChains(ctx context.Context, tx DB, assetID uuid.UUID) (float64, error)
}

type VEXRuleRepository interface {
	GetDB(ctx context.Context, db DB) DB
	All(ctx context.Context, tx DB) ([]models.VEXRule, error)
	FindByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.VEXRule, error)
	FindByAssetIDs(ctx context.Context, tx DB, assetIDs []uuid.UUID) ([]models.VEXRule, error)
	CreateIfNotExists(ctx context.Context, tx DB, rules []models.VEXRule) error
	FindRecommendedByAssetIDs(ctx context.Context, tx DB, assetIDs []uuid.UUID) ([]models.VEXRule, error)
	MarkAsRecommended(ctx context.Context, tx DB, assetID uuid.UUID, datasets []string) error
	FindDatasetRuleOwners(ctx context.Context, tx DB, assetIDs []uuid.UUID) (map[uuid.UUID][]uuid.UUID, error)
	FindDatasetRulesOfOwners(ctx context.Context, tx DB, ownerIDs []uuid.UUID, datasets []string, vulnerabilities []string) ([]models.DatasetVEXRule, error)
	UpsertDataset(ctx context.Context, tx DB, dataset *models.VEXDataset) error
	ReplaceDatasetRules(ctx context.Context, tx DB, datasetID uuid.UUID, rules []models.DatasetVEXRule) error
	DeleteUploadedDataset(ctx context.Context, tx DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID, datasetID uuid.UUID) error
	FindOpenVexRulesByAssetIDs(ctx context.Context, tx DB, assetIDs []uuid.UUID) ([]models.VEXRule, error)
	FindByAssetIDPaged(ctx context.Context, tx DB, assetID uuid.UUID, pageInfo PageInfo, search string, filterQuery []FilterQuery, sortQuery []SortQuery) (Paged[models.VEXRule], error)
	FindPackagesByAssetIDPaged(ctx context.Context, tx DB, assetID uuid.UUID, pageInfo PageInfo, search string, filterQuery []FilterQuery) (Paged[dtos.Group], error)
	FindByAssetIDAndPackagePaged(ctx context.Context, tx DB, assetID uuid.UUID, packageName string, pageInfo PageInfo, search string, filterQuery []FilterQuery) (Paged[dtos.GroupWithItems[models.VEXRule]], error)
	FindByID(ctx context.Context, tx DB, id string) (models.VEXRule, error)
	FindByAssetAndVexSource(ctx context.Context, tx DB, assetID uuid.UUID, vexSource string) ([]models.VEXRule, error)
	FindDatasetRuleCandidates(ctx context.Context, tx DB, ownerIDs []uuid.UUID, vulnerabilities []string, firstElements []string) ([]models.DatasetVEXRule, error)
	FindVulnerabilitiesOfChangedDatasetRules(ctx context.Context, tx DB, changedSince time.Time) ([]string, error)
	ListDatasets(ctx context.Context, tx DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID) ([]dtos.VEXDataset, error)
	FindDatasetPackagesPaged(ctx context.Context, tx DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID, datasetID uuid.UUID, pageInfo PageInfo, search string) (Paged[dtos.Group], error)
	FindDatasetRulesByPackagePaged(ctx context.Context, tx DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID, datasetID uuid.UUID, packageName string, pageInfo PageInfo, search string) (Paged[dtos.GroupWithItems[models.DatasetVEXRule]], error)
	Create(ctx context.Context, tx DB, rule *models.VEXRule) error
	Upsert(ctx context.Context, tx DB, rule *models.VEXRule) error
	UpsertBatch(ctx context.Context, tx DB, rules []models.VEXRule) error
	Update(ctx context.Context, tx DB, rule *models.VEXRule) error
	Delete(ctx context.Context, tx DB, rule models.VEXRule) error
	DeleteBatch(ctx context.Context, tx DB, rules []models.VEXRule) error
	DeleteByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) error
	Begin(ctx context.Context) DB
}

type VEXRuleRecommendationRepository interface {
	utils.Repository[string, models.VEXRuleRecommendation, DB]
	FindByDependencyVulnID(ctx context.Context, tx DB, dependencyVulnID uuid.UUID) (models.VEXRuleRecommendation, error)
	FindByIDAndAssetID(ctx context.Context, tx DB, id string, assetID uuid.UUID) (models.VEXRuleRecommendation, error)
	FindByDependencyVulnIDsAndVexRuleIDs(ctx context.Context, tx DB, dependencyVulnIDs []uuid.UUID, vexRuleIDs []string, ids, packages, excludedIDs []string, search string, filterQuery []FilterQuery) ([]models.VEXRuleRecommendation, error)
	FindByDependencyVulnIDsAndVexRuleIDsPaged(ctx context.Context, tx DB, dependencyVulnIDs []uuid.UUID, vexRuleIDs []string, pageInfo PageInfo, search string, filterQuery []FilterQuery, sortQuery []SortQuery) (Paged[models.VEXRuleRecommendation], error)
	FindPackagesByDependencyVulnIDsAndVexRuleIDsPaged(ctx context.Context, tx DB, dependencyVulnIDs []uuid.UUID, vexRuleIDs []string, pageInfo PageInfo, search string, filterQuery []FilterQuery) (Paged[dtos.Group], error)
	FindByDependencyVulnIDsAndVexRuleIDsAndPackagePaged(ctx context.Context, tx DB, dependencyVulnIDs []uuid.UUID, vexRuleIDs []string, packageName string, pageInfo PageInfo, search string, filterQuery []FilterQuery) (Paged[dtos.GroupWithItems[models.VEXRuleRecommendation]], error)
	ReplaceByDependencyVulnIDs(ctx context.Context, tx DB, dependencyVulnIDs []uuid.UUID, recommendations []models.VEXRuleRecommendation) error
	DeleteByClosedDependencyVulns(ctx context.Context, tx DB) error
	ReplaceByAssetID(ctx context.Context, tx DB, assetID uuid.UUID, recommendations []models.VEXRuleRecommendation) error
	FindAutoApplicable(ctx context.Context, tx DB, assetID uuid.UUID, threshold float64) ([]models.VEXRuleRecommendation, error)
	DeleteByAssetIDAndDatasetVEXRuleIDs(ctx context.Context, tx DB, assetID uuid.UUID, datasetVEXRuleIDs []string) error
}

type OrganizationRepository interface {
	utils.Repository[uuid.UUID, models.Org, DB]
	ReadBySlug(ctx context.Context, tx DB, slug string) (models.Org, error)
	Update(ctx context.Context, tx DB, organization *models.Org) error
	ContentTree(ctx context.Context, tx DB, orgID uuid.UUID, projects []string) []any // returns project dtos as values - including fetched assets
	GetOrgByID(ctx context.Context, tx DB, id uuid.UUID) (models.Org, error)
	GetOrgsWithVulnSharingAssets(ctx context.Context, tx DB) ([]models.Org, error)
	GetOrgByIDs(ctx context.Context, tx DB, ids []uuid.UUID) ([]models.Org, error)
}

type OrgService interface {
	CreateOrganization(ctx Context, organization *models.Org) error
	ReadBySlug(ctx context.Context, slug string) (*models.Org, error)
}

type InvitationRepository interface {
	Save(ctx context.Context, tx DB, invitation *models.Invitation) error
	FindByCode(ctx context.Context, tx DB, code string) (models.Invitation, error)
	Delete(ctx context.Context, tx DB, id uuid.UUID) error
	FindByOrgID(ctx context.Context, tx *gorm.DB, orgID string) ([]models.Invitation, error)
	FindExpired(ctx context.Context, tx *gorm.DB, now time.Time) ([]models.Invitation, error)
}

type ExternalReferenceRepository interface {
	Create(ctx context.Context, tx DB, organizationID, projectID uuid.UUID, t *models.ExternalReference) error
	SaveFetched(ctx context.Context, tx DB, organizationID, projectID uuid.UUID, fetched, failed []models.ExternalReference) error
	FindByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.ExternalReference, error)
	DeleteByURL(ctx context.Context, tx DB, assetID uuid.UUID, url string) error
	FindByAssetIDWithVexRuleCountPaged(ctx context.Context, tx DB, assetID uuid.UUID, pageInfo PageInfo, search string, filterQuery []FilterQuery, sortQuery []SortQuery) (Paged[dtos.ExternalReference], error)
}

type ExternalEntityProviderService interface {
	RefreshExternalEntityProviderProjects(ctx Context, org models.Org, session AuthSession) error
	TriggerOrgSync(c Context) error
	SyncOrgs(c Context) ([]*models.Org, error)
	TriggerSync(c Context) error
	CollectGarbage(c context.Context) error
}

type ProjectService interface {
	ReadBySlug(ctx Context, organizationID uuid.UUID, slug string) (models.Project, error)
	ListAllowedProjects(ctx Context) ([]models.Project, error)
	ListAllowedProjectsPaged(c Context) (Paged[models.Project], error)
	ListAllowedSubProjectsAndAssetsPaged(c Context) (Paged[dtos.ProjectAsset], error)
	ListProjectsByOrganizationID(ctx context.Context, organizationID uuid.UUID) ([]models.Project, error)
	RecursivelyGetChildProjects(ctx context.Context, projectID uuid.UUID) ([]models.Project, error)
	GetDirectChildProjects(ctx context.Context, projectID uuid.UUID) ([]models.Project, error)
	CreateProject(ctx Context, project *models.Project) error
	BootstrapProject(ctx context.Context, rbac AccessControl, project *models.Project) error
	SearchProjectsWithSubProjectsAndAssetsPaged(c Context) (Paged[dtos.Project], error)
	FindOrCreateProject(ctx Context, providerID string, orgID uuid.UUID, name string, externalEntityID string, parentID uuid.UUID, description string) (*models.Project, error)
}

type Verifier interface {
	VerifyRequestSignature(ctx context.Context, req *http.Request) (AuthSession, error)
	VerifyAPIToken(ctx context.Context, token string) (AuthSession, error)
}

type InTotoVerifierService interface {
	VerifySupplyChainWithOutputDigest(ctx context.Context, supplyChainID string, digest string) (bool, error)
	VerifySupplyChain(ctx context.Context, supplyChainID string) (bool, error)
	VerifySupplyChainByDigestOnly(ctx context.Context, digest string) (bool, error)
	HexPublicKeyToInTotoKey(hexPubKey string) (toto.Key, error)
}

type AssetService interface {
	UpdateAssetRequirements(ctx context.Context, asset models.Asset, responsible string, justification string) error
	GetCVSSBadgeSVG(ctx context.Context, latest *models.ArtifactRiskHistory) string
	CreateAsset(ctx context.Context, rbac AccessControl, session AuthSession, asset models.Asset) (*models.Asset, error)
	BootstrapAsset(ctx context.Context, rbac AccessControl, asset *models.Asset) error
	UpdateAssetSlug(ctx context.Context, assetID uuid.UUID, newSlug string) error
	FindOrCreateAsset(ctx context.Context, rbac AccessControl, providerID string, orgID uuid.UUID, projectID uuid.UUID, name string, externalEntityID string, currentUser string, description string) (*models.Asset, error)
}
type ArtifactService interface {
	GetArtifactsByAssetVersionID(ctx context.Context, tx DB, assetVersionID uuid.UUID) ([]models.Artifact, error)
	FindOrCreateArtifact(ctx context.Context, tx DB, artifact *models.Artifact) error
	DeleteArtifact(ctx context.Context, assetVersion models.AssetVersion, artifactName string) error
	ReadArtifact(ctx context.Context, tx DB, name string, assetVersionID uuid.UUID) (models.Artifact, error)
	GatherVexInformation(ctx context.Context, assetVersion models.AssetVersion, artifact *models.Artifact) ([]models.DependencyVuln, error)
}

type DependencyVulnService interface {
	RecalculateRawRiskAssessment(ctx context.Context, tx DB, userID string, dependencyVulns []models.DependencyVuln, justification string, asset models.Asset) ([]models.DependencyVuln, error)
	UserFixedDependencyVulns(ctx context.Context, tx DB, userID string, userAgent *string, dependencyVulns []models.DependencyVuln, assetVersion models.AssetVersion, asset models.Asset) error
	UserDetectedDependencyVulns(ctx context.Context, tx DB, userID string, userAgent *string, dependencyVulns []models.DependencyVuln, assetVersion models.AssetVersion, asset models.Asset) error
	UserDetectedExistingVulnOnDifferentBranch(ctx context.Context, tx DB, dependencyVulns []statemachine.BranchVulnMatch[*models.DependencyVuln], assetVersion models.AssetVersion, asset models.Asset) error
	UserDetectedDependencyVulnInAnotherArtifact(ctx context.Context, tx DB, vulnerabilities []models.DependencyVuln, artifact models.Artifact) error
	UserReopenedToOpen(ctx context.Context, tx DB, userID string, userAgent *string, dependencyVulns []models.DependencyVuln) error
	UserDidNotDetectDependencyVulnInArtifactAnymore(ctx context.Context, tx DB, vulnerabilities []models.DependencyVuln, artifact models.Artifact) error
	CreateVulnEventAndApply(ctx context.Context, tx DB, assetID uuid.UUID, userID string, dependencyVuln *models.DependencyVuln, status dtos.VulnEventType, justification string, mechanicalJustification dtos.MechanicalJustificationType, assetVersionName string, userAgent *string) (models.VulnEvent, error)
	SyncIssues(ctx context.Context, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, vulnList []models.DependencyVuln, userAgent *string) error
	SyncAllIssues(ctx context.Context, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, userAgent *string) error
	GetAllUniqueCVEsForAsset(ctx context.Context, assetID uuid.UUID, compareFunc func(existingLeader models.DependencyVuln, newVuln models.DependencyVuln) bool) ([]models.DependencyVuln, error)
}

type AssetVersionService interface {
	BuildVeX(ctx context.Context, tx DB, metadata normalize.BOMMetadata, asset models.Asset, assetVersion models.AssetVersion, dependencyVulns []models.DependencyVuln) *cyclonedx.BOM
	GetAssetVersionsByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.AssetVersion, error)
	UpdateSBOM(ctx context.Context, tx DB, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, artifact models.Artifact, source string, parsed *normalize.ParsedSBOM) (normalize.MerkleForest, error)
	StoreSBOM(ctx context.Context, tx DB, artifact models.Artifact, source string, parsed *normalize.ParsedSBOM) error
	LoadArtifactSBOMs(ctx context.Context, tx DB, assetVersion models.AssetVersion, artifactName string) (normalize.MerkleForest, error)
	ListSBOMs(ctx context.Context, tx DB, assetVersion models.AssetVersion, artifactName string) ([]models.SBOM, error)
	LoadSBOM(ctx context.Context, tx DB, assetVersion models.AssetVersion, artifactName, source string) (normalize.MerkleForest, error)
	DeleteSBOMSource(ctx context.Context, tx DB, assetVersion models.AssetVersion, artifactName, source string) error
	LoadComponentMetadata(ctx context.Context, tx DB, assetVersion models.AssetVersion, forest normalize.MerkleForest) (map[string]cyclonedx.Component, error)
	LoadAssetVersionSBOMs(ctx context.Context, tx DB, assetVersion models.AssetVersion) (normalize.MerkleForest, error)
	BuildOpenVeX(ctx context.Context, tx DB, asset models.Asset, assetVersion models.AssetVersion, organizationSlug string, dependencyVulns []models.DependencyVuln) vex.VEX
}

type AssetVersionRepository interface {
	All(ctx context.Context, tx DB) ([]models.AssetVersion, error)
	Read(ctx context.Context, tx DB, id uuid.UUID) (models.AssetVersion, error)
	ReadByName(ctx context.Context, tx DB, assetVersionName string, assetID uuid.UUID) (models.AssetVersion, error)
	ReadWithoutErrorLog(ctx context.Context, tx *gorm.DB, assetVersionName string, assetID uuid.UUID) (models.AssetVersion, error)
	GetDB(ctx context.Context, tx DB) DB
	Begin(ctx context.Context) DB
	Delete(ctx context.Context, tx DB, assetVersion *models.AssetVersion) error
	Save(ctx context.Context, tx DB, assetVersion *models.AssetVersion) error
	GetAssetVersionsByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.AssetVersion, error)
	GetAssetVersionsByAssetIDs(ctx context.Context, tx DB, assetIDs []uuid.UUID) ([]models.AssetVersion, error)
	GetAssetVersionsByAssetIDWithArtifacts(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.AssetVersion, error)
	GetDefaultAssetVersionsByProjectID(ctx context.Context, tx DB, projectID uuid.UUID) ([]models.AssetVersion, error)
	GetDefaultAssetVersionsByProjectIDs(ctx context.Context, tx DB, projectIDs []uuid.UUID) ([]models.AssetVersion, error)
	FindOrCreate(ctx context.Context, tx DB, assetVersionName string, assetID uuid.UUID, tag bool, defaultBranchName *string) (models.AssetVersion, error)
	ReadBySlug(ctx context.Context, tx DB, assetID uuid.UUID, slug string) (models.AssetVersion, error)
	GetDefaultAssetVersion(ctx context.Context, tx DB, assetID uuid.UUID) (models.AssetVersion, error)
	GetAllTagsAndDefaultBranchForAsset(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.AssetVersion, error)
	UpdateAssetDefaultBranch(ctx context.Context, tx DB, assetID uuid.UUID, defaultBranch string) error
	UpdateLastUploadAt(ctx context.Context, tx DB, assetVersion *models.AssetVersion) error
	FindUpstreamVEXRuleApplicableAssetVersions(ctx context.Context, tx DB) ([]models.AssetVersion, error)
}

type FirstPartyVulnService interface {
	UserFixedFirstPartyVulns(ctx context.Context, tx DB, userID string, userAgent *string, firstPartyVulns []models.FirstPartyVuln) error
	UserDetectedFirstPartyVulns(ctx context.Context, tx DB, userID string, userAgent *string, scannerID string, firstPartyVulns []models.FirstPartyVuln) error
	UserDetectedExistingFirstPartyVulnOnDifferentBranch(ctx context.Context, tx DB, scannerID string, firstPartyVulns []statemachine.BranchVulnMatch[*models.FirstPartyVuln], assetVersion models.AssetVersion, asset models.Asset) error
	UpdateFirstPartyVulnState(ctx context.Context, tx DB, userID string, firstPartyVuln *models.FirstPartyVuln, statusType string, justification string, mechanicalJustification dtos.MechanicalJustificationType, userAgent *string) (models.VulnEvent, error)
	SyncIssues(ctx context.Context, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, vulnList []models.FirstPartyVuln, userAgent *string) error
	SyncAllIssues(ctx context.Context, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, userAgent *string) error
}

type ScanService interface {
	ScanNormalizedSBOM(ctx context.Context, tx DB, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, artifact models.Artifact, forest normalize.MerkleForest, userID string, userAgent *string) ([]models.DependencyVuln, []models.DependencyVuln, []models.DependencyVuln, error)
	HandleScanResult(ctx context.Context, tx DB, org models.Org, project models.Project, asset models.Asset, assetVersion *models.AssetVersion, forest normalize.MerkleForest, vulns []models.VulnInPackage, artifact models.Artifact, userID string, userAgent *string) (opened []models.DependencyVuln, closed []models.DependencyVuln, newState []models.DependencyVuln, err error)
	HandleScanResultForVulns(ctx context.Context, tx DB, userID string, userAgent *string, artifact models.Artifact, assetVersion *models.AssetVersion, forest normalize.MerkleForest, dependencyVulns []models.DependencyVuln, asset models.Asset) ([]models.DependencyVuln, []models.DependencyVuln, []models.DependencyVuln, error)
	HandleFirstPartyVulnResult(ctx context.Context, org models.Org, project models.Project, asset models.Asset, assetVersion *models.AssetVersion, sarifScan sarif.SarifSchema210Json, scannerID string, userID string, userAgent *string) ([]models.FirstPartyVuln, []models.FirstPartyVuln, []models.FirstPartyVuln, error)
	// the upstream syncs return the vulns their scan opened
	SyncArtifactUpstreamSBOMSources(ctx context.Context, tx DB, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, artifact models.Artifact, userID string, userAgent *string) (normalize.MerkleForest, []models.DependencyVuln, error)
	SyncArtifactUpstreamSBOMSourcesIfChanged(ctx context.Context, tx DB, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, artifact models.Artifact, userID string, userAgent *string) (rescanned bool, opened []models.DependencyVuln, err error)
	VEXStatementsFromDocument(body []byte) ([]schemas.VEXStatement, []string, dtos.ExternalReferenceType, error)
	FetchSbomsFromUpstream(ctx context.Context, tx DB, organizationID uuid.UUID, asset models.Asset, artifactName string, ref string, upstreamURLs []string) ([]normalize.SBOMSource, []dtos.ExternalReferenceError)
	FetchVexFromUpstream(ctx context.Context, assetID uuid.UUID, upstreamURLs []string) (map[string][]schemas.VEXStatement, []models.ExternalReference, []models.ExternalReference)
	ScanSBOMWithoutSaving(ctx context.Context, bom *cyclonedx.BOM) (dtos.ScanResponse, error)
	ScanSarifWithoutSaving(ctx context.Context, sarifScan sarif.SarifSchema210Json, scannerID string) (dtos.FirstPartyScanResponse, error)
	IngestVexFromExternalReferences(ctx context.Context, tx DB, bom *cyclonedx.BOM, organizationID uuid.UUID, asset models.Asset) error
	StoreVEXDocuments(ctx context.Context, tx DB, organizationID uuid.UUID, projectID, assetID *uuid.UUID, documents map[string][]schemas.VEXStatement) (int, error)
	IngestVEXDocuments(ctx context.Context, tx DB, organizationID uuid.UUID, asset models.Asset, documents map[string][]schemas.VEXStatement) (int, error)
}

type ConfigRepository interface {
	Save(ctx context.Context, tx DB, config *models.Config) error
	GetDB(ctx context.Context, tx DB) DB
}

type ExploitabilityExchangeClient interface {
	Enabled() bool
	Register(ctx context.Context) error
	SubmitVEXStatements(ctx context.Context, submission schemas.VEXSubmission) error
	ListDatasets(ctx context.Context) ([]string, error)
	DownloadArtifact(ctx context.Context, path string, etag string) (ExploitabilityExchangeArtifact, error)
}

var ErrExploitabilityExchangeArtifactNotFound = errors.New("artifact not found on the exploitability exchange server")

// the signature is already verified
type ExploitabilityExchangeArtifact struct {
	Archive []byte
	ETag    string
	// the archive did not change since the etag the download was requested with, Archive is empty
	NotModified bool
}

type CVERelationshipService interface {
	CreateAliasRelationshipMapBatch(ctx context.Context, tx DB, cveIDs []string) (models.CVEMap, error)
	IsAlias(ctx context.Context, cveSource, cveTarget string, cveMap models.CVEMap) bool
}

type VulnEventRepository interface {
	SaveBatch(ctx context.Context, tx DB, events []models.VulnEvent) error
	Save(ctx context.Context, tx DB, event *models.VulnEvent) error
	ReadAssetEventsByVulnID(ctx context.Context, tx DB, vulnID uuid.UUID, vulnType dtos.VulnType) ([]models.VulnEventDetail, error)
	ReadEventsByAssetVersionID(ctx context.Context, tx DB, assetVersionID uuid.UUID, pageInfo PageInfo, filter []FilterQuery) (Paged[models.VulnEventDetail], error)
	GetSecurityRelevantEventsForVulnIDs(ctx context.Context, tx DB, vulnIDs []uuid.UUID) ([]models.VulnEvent, error)
	GetEventsByDependencyVulnIDs(ctx context.Context, tx DB, vulnIDs []uuid.UUID) ([]models.VulnEvent, error)
	CountByVexRuleIDs(ctx context.Context, tx DB, ruleIDs []string) (map[string]int, error)
	GetLastEventBeforeTimestamp(ctx context.Context, tx DB, vulnID uuid.UUID, time time.Time) (models.VulnEvent, error)
	DeleteEventByID(ctx context.Context, tx DB, eventID string) error
	HasAccessToEvent(ctx context.Context, tx DB, assetID uuid.UUID, eventID string) (bool, error)
}

type GithubAppInstallationRepository interface {
	Bind(ctx context.Context, tx DB, installation *models.GithubAppInstallation) (bool, error)
	Read(ctx context.Context, tx DB, installationID int) (models.GithubAppInstallation, error)
	FindByOrganizationID(ctx context.Context, tx DB, orgID uuid.UUID) ([]models.GithubAppInstallation, error)
	Delete(ctx context.Context, tx DB, installationID int) error
}

type VulnRepository interface {
	FindByTicketID(ctx context.Context, tx DB, ticketID string) (models.Vuln, error)
	Save(ctx context.Context, tx DB, vuln *models.Vuln) error
	Transaction(ctx context.Context, fn func(tx DB) error) error
	GetOrgFromVuln(ctx context.Context, tx DB, vuln models.Vuln) (models.Org, error)
	ApplyAndSave(ctx context.Context, tx DB, dependencyVuln models.Vuln, vulnEvent *models.VulnEvent) error
}

type ExternalUserRepository interface {
	Save(ctx context.Context, tx DB, user *models.ExternalUser) error
	GetDB(ctx context.Context, tx DB) DB
	FindByOrgID(ctx context.Context, tx DB, orgID uuid.UUID) ([]models.ExternalUser, error)
}

type JiraIntegrationRepository interface {
	Save(ctx context.Context, tx DB, model *models.JiraIntegration) error
	Read(ctx context.Context, tx DB, id uuid.UUID) (models.JiraIntegration, error)
	FindByOrganizationID(ctx context.Context, tx DB, orgID uuid.UUID) ([]models.JiraIntegration, error)
	Delete(ctx context.Context, tx DB, id uuid.UUID) error
	GetClientByIntegrationID(ctx context.Context, tx DB, integrationID uuid.UUID) (models.JiraIntegration, error)
}

type RedmineIntegrationRepository interface {
	Save(ctx context.Context, tx DB, model *models.RedmineIntegration) error
	Read(ctx context.Context, tx DB, id uuid.UUID) (models.RedmineIntegration, error)
	FindByOrganizationID(ctx context.Context, tx DB, orgID uuid.UUID) ([]models.RedmineIntegration, error)
	Delete(ctx context.Context, tx DB, id uuid.UUID) error
	GetClientByIntegrationID(ctx context.Context, tx DB, integrationID uuid.UUID) (models.RedmineIntegration, error)
}

type WebhookIntegrationRepository interface {
	Save(ctx context.Context, tx DB, model *models.WebhookIntegration) error
	Read(ctx context.Context, tx DB, id uuid.UUID) (models.WebhookIntegration, error)
	FindByOrgIDAndProjectIDAndAssetID(ctx context.Context, tx DB, orgID uuid.UUID, projectID uuid.UUID, assetID uuid.UUID) ([]models.WebhookIntegration, error)
	Delete(ctx context.Context, tx DB, id uuid.UUID) error
	GetClientByIntegrationID(ctx context.Context, tx DB, integrationID uuid.UUID) (models.WebhookIntegration, error)
	GetProjectWebhooks(ctx context.Context, tx DB, orgID uuid.UUID, projectID uuid.UUID) ([]models.WebhookIntegration, error)
	GetAssetWebhooks(ctx context.Context, tx DB, orgID uuid.UUID, projectID uuid.UUID, assetID uuid.UUID) ([]models.WebhookIntegration, error)
}

type SecretRepository interface {
	Save(ctx context.Context, tx DB, model *models.Secret) error
	Delete(ctx context.Context, tx DB, id uuid.UUID) error
	All(ctx context.Context, tx DB, orgID uuid.UUID, projectID, assetID *uuid.UUID) ([]models.Secret, error)
	DeleteOwned(ctx context.Context, tx DB, id, orgID uuid.UUID, projectID, assetID *uuid.UUID) error
}

type SecretService interface {
	ReplaceSecretsInString(ctx context.Context, orgID uuid.UUID, projectID, assetID *uuid.UUID, orgName string, assetName *string, payload string) (string, error)
	GetSecrets(ctx context.Context, orgID uuid.UUID, projectID, assetID *uuid.UUID, orgName string, assetName *string) ([]dtos.SecretDTO, error)
}

type GitlabIntegrationRepository interface {
	Save(ctx context.Context, tx DB, model *models.GitLabIntegration) error
	Read(ctx context.Context, tx DB, id uuid.UUID) (models.GitLabIntegration, error)
	FindByOrganizationID(ctx context.Context, tx DB, orgID uuid.UUID) ([]models.GitLabIntegration, error)
	Delete(ctx context.Context, tx DB, id uuid.UUID) error
}

type GitLabOauth2TokenRepository interface {
	Save(ctx context.Context, tx DB, model ...*models.GitLabOauth2Token) error
	FindByUserIDAndProviderID(ctx context.Context, tx DB, userID string, providerID string) (*models.GitLabOauth2Token, error)
	FindByUserID(ctx context.Context, tx DB, userID string) ([]models.GitLabOauth2Token, error)
	Delete(ctx context.Context, tx DB, tokens []models.GitLabOauth2Token) error
	DeleteByUserIDAndProviderID(ctx context.Context, tx DB, userID string, providerID string) error
	CreateIfNotExists(ctx context.Context, tx DB, tokens []*models.GitLabOauth2Token) error
}

type ConfigService interface {
	// retrieves the value for the given key and marshals it into v
	GetJSONConfig(ctx context.Context, key string, v any) error
	SetJSONConfig(ctx context.Context, key string, v any) error
	GetInstanceSettings(ctx context.Context) (InstanceSettings, error)
}

type DebReleaseTimeService interface {
	Collect(ctx context.Context) error
	Load(ctx context.Context, archive, suite, component, arch string) (DebPackageIndex, error)
	LoadDebPackages(ctx context.Context, registryConfig dtos.DebianRegistryConfig, archive, suite, component, arch string) (DebRelease, []control.Paragraph, error)
	FetchMetasnap(ctx context.Context, archive, name, arch string) ([]MetasnapEntry, error)
}

type StatisticsRepository interface {
	AverageFixingTimes(ctx context.Context, tx DB, artifactID *uuid.UUID, assetVersionID uuid.UUID) (dtos.RemediationTimeAverages, error)
	CVESWithKnownExploitsInAssetVersion(ctx context.Context, tx DB, assetVersion models.AssetVersion) ([]models.CVE, error)

	GetArtifactSummary(ctx context.Context, tx DB, artifactIDs []uuid.UUID, scannedSince time.Time) (dtos.ArtifactSummary, error)
	GetArtifactTreeLevel(ctx context.Context, tx DB, artifactIDs []uuid.UUID, parentID *uuid.UUID, pageInfo PageInfo, search string, sort []SortQuery) (Paged[dtos.ArtifactTreeNode], error)
	GetAssetVersionsForAsset(ctx context.Context, tx DB, artifactIDs []uuid.UUID, assetPath string, pageInfo PageInfo, search string, sort []SortQuery) (Paged[dtos.GroupWithItems[dtos.ArtifactStatistics]], error)
	GetKnownExploitedCVEsForArtifacts(ctx context.Context, tx DB, artifactIDs []uuid.UUID, pageInfo PageInfo, search string, sort []SortQuery) (Paged[dtos.Group], error)
	GetKnownExploitedCVETreeLevel(ctx context.Context, tx DB, artifactIDs []uuid.UUID, cveID string, parentID *uuid.UUID, pageInfo PageInfo, search string, sort []SortQuery) (Paged[dtos.KnownExploitedTreeNode], error)
	GetAssetVersionsForKnownExploitedCVE(ctx context.Context, tx DB, artifactIDs []uuid.UUID, cveID string, assetPath string, pageInfo PageInfo, search string, sort []SortQuery) (Paged[dtos.GroupWithItems[dtos.KnownExploitedVuln]], error)
	GetMaliciousPackagesForArtifacts(ctx context.Context, tx DB, artifactIDs []uuid.UUID, pageInfo PageInfo, search string) (Paged[dtos.Group], error)
	GetMaliciousPackageTreeLevel(ctx context.Context, tx DB, artifactIDs []uuid.UUID, maliciousPackageID string, parentID *uuid.UUID, pageInfo PageInfo, search string) (Paged[dtos.ProjectTreeNode], error)
	GetAssetVersionsForMaliciousPackage(ctx context.Context, tx DB, artifactIDs []uuid.UUID, maliciousPackageID string, assetPath string, pageInfo PageInfo, search string) (Paged[dtos.GroupWithItems[dtos.MaliciousComponent]], error)
	GetOutdatedArtifacts(ctx context.Context, tx DB, artifactIDs []uuid.UUID, pageInfo PageInfo, search string) (Paged[dtos.OutdatedArtifact], error)
	GetDependencyInsightsForArtifacts(ctx context.Context, tx DB, artifactIDs []uuid.UUID) (averages dtos.DependencyAverages, ecosystems []dtos.EcosystemUsage, err error)

	// instance dashboard functions
	GetInstanceUsageStatistics(ctx context.Context, tx DB) (dtos.InstanceUsageStatistics, error)
	GetTopCVEsAcrossInstance(ctx context.Context, tx DB, limit int) ([]dtos.CVEOccurrence, error)
	GetTopComponentsAcrossInstance(ctx context.Context, tx DB, limit int) ([]dtos.ComponentOccurrenceAcrossInstance, error)
	FindMaliciousPackagesAcrossInstance(ctx context.Context, tx DB, pageInfo PageInfo) (Paged[dtos.MaliciousPackage], error)
	GetAvgOpenCodeRisksAcrossInstance(ctx context.Context, tx DB) (float32, error)
	GetMostVulnerableProjectsAcrossInstance(ctx context.Context, tx DB, limit int) ([]dtos.ProjectVulnDistribution, error)
	GetAverageOpenVulnsPerOrgAcrossInstance(ctx context.Context, tx DB) (dtos.OrgVulnAverage, error)
}

// The risk history is computed from the open periods in vuln_state_intervals - the state periods of every dependency vuln, derived from its vuln events.
// A vuln counts once per row, no matter in how many artifacts it is found.
type ArtifactRiskHistoryRepository interface {
	// artifactID if non-nil restricts the history to the periods a vuln was found in that artifact,
	// otherwise the history covers every vuln of the asset version as a single row per day
	GetRiskHistory(ctx context.Context, tx DB, artifactID *uuid.UUID, assetVersionID uuid.UUID, start, end time.Time) ([]models.ArtifactRiskHistory, error)
	// one row per asset version and day; artifactName if non-nil restricts each asset version to the artifact of that name
	GetRiskHistoryWithVersion(ctx context.Context, tx DB, artifactName *string, assetID uuid.UUID, start, end time.Time) ([]models.ArtifactRiskHistoryWithVersion, error)
	// GetLatestRiskHistory returns the row of today
	GetLatestRiskHistory(ctx context.Context, tx DB, artifactID *uuid.UUID, assetVersionID uuid.UUID) (*models.ArtifactRiskHistory, error)
	GetRiskHistoryForArtifacts(ctx context.Context, tx DB, artifactIDs []uuid.UUID, start, end time.Time) ([]dtos.OrgRiskHistory, error)
	GetVulnFlowForArtifacts(ctx context.Context, tx DB, artifactIDs []uuid.UUID, start, end time.Time) (opened, closed dtos.VulnSeverityDistribution, averages dtos.RemediationTimeAverages, err error)
	// RecalculateForAsset rebuilds the vuln_state_intervals of every dependency vuln of the asset from its vuln events
	RecalculateForAsset(ctx context.Context, tx DB, assetID uuid.UUID) error
}

type StatisticsService interface {
	RecalculateRiskHistory(ctx context.Context, tx DB, assetID uuid.UUID) error
	GetArtifactRiskHistory(ctx context.Context, artifactID *uuid.UUID, assetVersionID uuid.UUID, start time.Time, end time.Time) ([]models.ArtifactRiskHistory, error)
	GetArtifactRiskHistoryWithVersion(ctx context.Context, artifactName *string, assetID uuid.UUID, start time.Time, end time.Time) ([]models.ArtifactRiskHistoryWithVersion, error)
	GetComponentRisk(ctx context.Context, artifactID *uuid.UUID, assetVersionID uuid.UUID) (map[string]models.Distribution, error)
	GetLabelStatistics(ctx context.Context, orgID uuid.UUID, projectID, assetID *uuid.UUID, labels []string, start, end time.Time) (dtos.LabelStatistics, error)
}

type OpenSourceInsightService interface {
	GetProject(ctx context.Context, projectID string) (dtos.OpenSourceInsightsProjectResponse, error)
	GetVersion(ctx context.Context, purl packageurl.PackageURL) (dtos.OpenSourceInsightsVersionResponse, error)
}

type ComponentProjectRepository interface {
	utils.Repository[string, models.ComponentProject, DB]
	FindAllOutdatedProjects(ctx context.Context, tx DB) ([]models.ComponentProject, error)
}

type ComponentService interface {
	GetAndSaveLicenseInformation(ctx context.Context, tx DB, assetVersion models.AssetVersion, artifactName *string) ([]models.Component, error)
	EnrichComponents(ctx context.Context, tx DB, components []models.Component) ([]models.Component, error)
	RefreshComponentProjectInformation(ctx context.Context, project models.ComponentProject)
	GetLicense(ctx context.Context, component models.Component) (models.Component, error)
	FetchComponentProject(ctx context.Context, component models.Component) (models.Component, error)
}

type CVERelationshipRepository interface {
	utils.Repository[string, models.CVERelationship, DB]
	GetRelationshipsByTargetCVEBatch(ctx context.Context, tx DB, targetCVEIDs []string) ([]models.CVERelationship, error)
	FindCrossRelationshipsBatch(ctx context.Context, tx DB, assiciatedCVEIDs []string) ([]models.CVERelationship, error)
}

type LicenseRiskService interface {
	FindLicenseRisksInComponents(ctx context.Context, tx DB, userID string, userAgent *string, assetVersion models.AssetVersion, components []models.Component, sbomComponentIDs []string, artifact models.Artifact) error
	UpdateLicenseRiskState(ctx context.Context, tx DB, userID string, licenseRisk *models.LicenseRisk, statusType string, justification string, mechanicalJustification dtos.MechanicalJustificationType, userAgent *string) (models.VulnEvent, error)
	MakeFinalLicenseDecision(ctx context.Context, tx DB, vulnID uuid.UUID, finalLicense, justification, userID string, userAgent *string) error
}

type ImportOptions struct {
	BatchSize int
	// Bulk loads all gob data into RAM before writing — no channels, single DB flush.
	// Faster than streaming but uses significantly more memory (~2-3 GB).
	Bulk            bool
	LimitedToTables []string
	// Debug logs per-row differences between the imported DB state and the gob archive
	// when an integrity check fails, before the fallback retry wipes the state.
	Debug bool
	// LocalArchive reads from vulndb.tar.zst in the current directory instead of pulling from OCI.
	LocalArchive bool
}

type DataTransferService interface {
	StartExport(ctx context.Context, options dtos.DataTransferExportOptions, out io.Writer) error
	ImportFile(ctx context.Context, importFile io.Reader, options dtos.DataTransferImportOptions) error
}

type VulnDBService interface {
	ImportRC(ctx context.Context, opts ImportOptions) error
	ExportRC(ctx context.Context) error
	ExportRCWithDiff(ctx context.Context, localArchive bool) error
}

type AdminService interface {
	GetAdminsForOrg(ctx context.Context, orgID uuid.UUID, adminClient AdminClient) ([]dtos.User, error)
	AddAdminToOrg(ctx context.Context, orgID uuid.UUID, userID uuid.UUID) error
	RevokeAdminFromOrg(ctx context.Context, orgID uuid.UUID, userID uuid.UUID) error
	GetUserIDFromMail(ctx context.Context, adminClient AdminClient, email string) (uuid.UUID, error)
	CheckIfOrgExists(ctx context.Context, orgID uuid.UUID) error
	GetOwnerForOrg(ctx context.Context, orgID uuid.UUID) (uuid.UUID, error)
	GetMailFromUserID(ctx context.Context, authClient AdminClient, userID uuid.UUID) (string, error)
	GetOrgsWhereUserIsOwner(ctx context.Context, userID uuid.UUID) ([]models.Org, error)
	GetInstanceUsageStatistics(ctx context.Context, tx DB, authClient AdminClient) (dtos.InstanceUsageStatistics, error)
	GetInstanceVulnStatistics(ctx context.Context, topCVEsLimit, topComponentsLimit, topProjectsLimit int) (dtos.InstanceOverview, error)
	GetInstanceMaliciousPackages(ctx context.Context, pageInfo PageInfo) (Paged[dtos.MaliciousPackage], error)
}

type AdminRepository interface {
	GetAllExternalEntityOrganizations(ctx context.Context, tx DB) ([]models.Org, error)
}

// ActorScope carries the session's own scoped entity, pre-resolved by
// ResourceFetchMiddleware from the session's owner ID. AccessControl
// implementations must never fetch entities themselves - all resolution
// (by URL slug or by session owner ID) happens once, in the middleware layer.
type ActorScope struct {
	Project *models.Project // set when session.GetSessionActorType() == SessionActorProject
	Asset   *models.Asset   // set when session.GetSessionActorType() == SessionActorAsset (Project preloaded)
}

type AccessControl interface {
	HasAccess(ctx context.Context, session AuthSession, org *models.Org, actorScope ActorScope) (bool, error) // return error if couldnt be checked due to unauthorized access or other issues

	InheritRole(ctx context.Context, roleWhichGetsPermissions, roleWhichProvidesPermissions Role) error

	GetAllRoles(user string) []string

	GrantRole(ctx context.Context, session AuthSession, role Role) error
	RevokeRole(ctx context.Context, session AuthSession, role Role) error

	GrantRoleInProject(ctx context.Context, session AuthSession, role Role, project string) error
	GrantRoleInAsset(ctx context.Context, session AuthSession, role Role, asset string) error

	GrantTeamRoleInProject(ctx context.Context, team string, role Role, project string) error
	GrantTeamRoleInAsset(ctx context.Context, team string, role Role, asset string) error

	RevokeRoleInProject(ctx context.Context, session AuthSession, role Role, project string) error
	RevokeRoleInAsset(ctx context.Context, session AuthSession, role Role, asset string) error

	RevokeTeamRoleInProject(ctx context.Context, team string, role Role, project string) error
	RevokeTeamRoleInAsset(ctx context.Context, team string, role Role, asset string) error

	RevokeAllRolesInProjectForUser(ctx context.Context, user string, project string) error
	RevokeAllRolesInAssetForUser(ctx context.Context, user string, asset string) error

	AddUserToTeam(ctx context.Context, user string, team string) error
	RemoveUserFromTeam(ctx context.Context, user string, team string) error
	AddInvitationToTeam(ctx context.Context, invitation string, team string) error
	RemoveInvitationFromTeam(ctx context.Context, invitation string, team string) error
	RemoveUserFromAllTeams(ctx context.Context, user string) error

	RevokeAllRolesInProject(ctx context.Context, project string) error
	RevokeAllRolesInAsset(ctx context.Context, asset string) error
	RevokeAllRolesOfTeam(ctx context.Context, team string) error

	GrantRoleToInvitation(ctx context.Context, invitation string, role Role) error
	GrantInvitationRoleInProject(ctx context.Context, invitation string, role Role, project string) error
	GrantInvitationRoleInAsset(ctx context.Context, invitation string, role Role, asset string) error
	RevokeInvitationRoleInProject(ctx context.Context, invitation string, role Role, project string) error
	RevokeInvitationRoleInAsset(ctx context.Context, invitation string, role Role, asset string) error
	TransferInvitation(ctx context.Context, invitation, user string) error
	RevokeAllRolesOfInvitation(ctx context.Context, invitation string) error

	InheritProjectRole(ctx context.Context, roleWhichGetsPermissions, roleWhichProvidesPermissions Role, project string) error
	InheritAssetRole(ctx context.Context, roleWhichGetsPermissions, roleWhichProvidesPermissions Role, asset string) error

	InheritProjectRolesAcrossProjects(ctx context.Context, roleWhichGetsPermissions, roleWhichProvidesPermissions ProjectRole) error

	LinkDomainAndProjectRole(ctx context.Context, domainRoleWhichGetsPermission, projectRoleWhichProvidesPermissions Role, project string) error
	LinkProjectAndAssetRole(ctx context.Context, projectRoleWhichGetsPermission, assetRoleWhichProvidesPermissions Role, project, asset string) error

	AllowRole(ctx context.Context, role Role, object Object, action []Action) error

	IsAllowed(ctx context.Context, session AuthSession, org *models.Org, object Object, action Action, actorScope ActorScope) (bool, error)
	IsAllowedInProject(ctx context.Context, project *models.Project, session AuthSession, object Object, action Action, actorScope ActorScope) (bool, error)
	IsAllowedInAsset(ctx context.Context, asset *models.Asset, session AuthSession, object Object, action Action) (bool, error)

	AllowRoleInProject(ctx context.Context, project string, role Role, object Object, action []Action) error
	AllowRoleInAsset(ctx context.Context, asset string, role Role, object Object, action []Action) error

	BootstrapProjectsAndAssets(ctx context.Context, projects []models.Project, assets []models.Asset) error

	GetAllProjectsForSession(ctx context.Context, session AuthSession) ([]string, error)
	GetAllAssetsForSession(ctx context.Context, session AuthSession) ([]string, error)

	GetOwnerOfOrganization() (string, error)
	GetAdminsOfOrganization() ([]string, error)

	GetAllMembersOfOrganization() ([]string, error)
	GetAllInvitationsOfOrganization() ([]string, error)

	GetAllMembersOfProject(projectID string) ([]string, error)
	GetAllMembersOfAsset(projectID string) ([]string, error)

	GetDomainRole(user string) (Role, error)
	GetProjectRole(user string, project string) (Role, error)
	GetAssetRole(user string, asset string) (Role, error)

	GetExternalEntityProviderID() *string

	GetTeamMembers(team string) ([]string, error)
	GetTeamInvitations(team string) ([]string, error)
	GetTeamsOfProject(project string) (map[string]TeamRole, error)
	GetTeamsOfAsset(asset string) (map[string]TeamRole, error)
	GetInvitationsOfProject(project string) (map[string]Role, error)
	GetInvitationsOfAsset(asset string) (map[string]Role, error)
	IsManagedViaTeamInProject(user string, project string) (bool, error)
	IsManagedViaTeamInAsset(user string, asset string) (bool, error)
	GetInheritedProjectRole(user string, project string) (Role, error)
	GetInheritedAssetRole(user string, asset string) (Role, error)
}
type CompliancePostureRepository interface {
	utils.Repository[uuid.UUID, models.CompliancePosture, DB]
	ApplyAndSave(ctx context.Context, tx DB, posture *models.CompliancePosture, ev *models.VulnEvent) error
	FindOrCreate(ctx context.Context, tx DB, posture models.CompliancePosture) (*models.CompliancePosture, error)

	GetForAllControlsPaged(ctx context.Context, tx DB, frameworkIDs []uuid.UUID, assetVersionID *uuid.UUID, assetID *uuid.UUID, projectID *uuid.UUID, orgID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[dtos.CompliancePostureWithControl], error)
	GetAllControls(ctx context.Context, tx DB, frameworkIDs []uuid.UUID, assetVersionID *uuid.UUID, assetID *uuid.UUID, projectID *uuid.UUID, orgID uuid.UUID, search string, filter []FilterQuery, sort []SortQuery) ([]dtos.CompliancePostureWithDetails, error)
	GetStatsForAllControls(ctx context.Context, tx DB, frameworkIDs []uuid.UUID, assetVersionID *uuid.UUID, assetID *uuid.UUID, projectID *uuid.UUID, orgID uuid.UUID, filter []FilterQuery) (dtos.CompliancePostureStats, error)

	GetForControl(ctx context.Context, tx DB, frameworkIDs []uuid.UUID, controlHash string, assetVersionID *uuid.UUID, assetID *uuid.UUID, projectID *uuid.UUID, orgID uuid.UUID) (*models.CompliancePosture, error)
}

type ComplianceComponentRepository interface {
	ListAll(ctx context.Context, tx DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, filter []FilterQuery) ([]models.ComplianceComponent, error)
	GetDetails(ctx context.Context, tx DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, id uuid.UUID) (*models.ComplianceComponent, error)
	SaveComponents(ctx context.Context, tx DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, components []models.ComplianceComponent) error
	DeleteComponent(ctx context.Context, tx DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, id uuid.UUID) (bool, error)

	CreateStatement(ctx context.Context, tx DB, statement models.ComplianceComponentImplementsControlStatement) (*models.ComplianceComponentImplementsControlStatement, error)
	UpdateStatement(ctx context.Context, tx DB, statementID uuid.UUID, implementationStatus string, description string) (*models.ComplianceComponentImplementsControlStatement, error)
	DeleteStatement(ctx context.Context, tx DB, statementID uuid.UUID) (*models.ComplianceComponentImplementsControlStatement, error)
}

type FrameworkControlRepository interface {
	utils.Repository[string, models.FrameworkControl, DB]
	SaveFramework(ctx context.Context, tx DB, framework *models.Framework) error
	DeleteFramework(ctx context.Context, tx DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, name string) (bool, error)
	GetEffectiveFrameworks(ctx context.Context, tx DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID) ([]models.Framework, error)
	GetOrgFrameworksWithControls(ctx context.Context, tx DB, orgID uuid.UUID) ([]models.Framework, error)
}

type ComplianceCatalogService interface {
	SaveCatalog(ctx context.Context, tx DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, name string, data []byte) error
	DeleteCatalog(ctx context.Context, tx DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, name string) error
	ListCatalogs(ctx context.Context, tx DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID) ([]dtos.Framework, error)
}

type CompliancePostureService interface {
	UpdateCompliancePostureState(ctx context.Context, tx DB, userID string, posture *models.CompliancePosture, statusType string, justification string, mechanicalJustification dtos.MechanicalJustificationType, userAgent *string) (models.VulnEvent, error)

	GetForAllControlsPaged(ctx context.Context, tx DB, assetVersionID *uuid.UUID, assetID *uuid.UUID, projectID *uuid.UUID, orgID uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[dtos.CompliancePostureWithControl], error)
	GetAllControls(ctx context.Context, tx DB, assetVersionID *uuid.UUID, assetID *uuid.UUID, projectID *uuid.UUID, orgID uuid.UUID, search string, filter []FilterQuery, sort []SortQuery) ([]dtos.CompliancePostureWithDetails, error)
	GetStatsForAllControls(ctx context.Context, tx DB, assetVersionID *uuid.UUID, assetID *uuid.UUID, projectID *uuid.UUID, orgID uuid.UUID, filter []FilterQuery) (dtos.CompliancePostureStats, error)
	GetForControl(ctx context.Context, tx DB, controlHash string, assetVersionID *uuid.UUID, assetID *uuid.UUID, projectID *uuid.UUID, orgID uuid.UUID) (*models.CompliancePosture, error)
}

type RBACProvider interface {
	GetDomainRBAC(domain string) AccessControl
	DomainsOfSession(session AuthSession) ([]string, error)
	RevokeAllRolesForDomain(domain uuid.UUID) error
	GetOwnerDomainsOfUser(user string) ([]string, error)
	GetAllUsers() ([]string, error)
}

type AdvisoryService interface {
	Create(ctx context.Context, tx DB, advisory *models.Advisory) error
	ReadAll(ctx context.Context, tx DB, assetID uuid.UUID, filter []FilterQuery, pagination PageInfo) (Paged[models.Advisory], error)
	ReadAdvisory(ctx context.Context, tx DB, id uuid.UUID) (models.Advisory, error)
	Update(ctx context.Context, tx DB, id uuid.UUID, advisory *models.Advisory) error
	Delete(ctx context.Context, tx DB, id uuid.UUID) error
	CreateVulnEventAndApply(ctx context.Context, tx DB, userID string, advisory *models.Advisory, vulnEventType dtos.VulnEventType, justification string, mechanicalJustification dtos.MechanicalJustificationType, userAgent *string) (models.VulnEvent, error)
}

type AdvisoryRepository interface {
	Create(ctx context.Context, tx DB, advisory *models.Advisory) error
	ReadAll(ctx context.Context, tx DB, assetID uuid.UUID, filter []FilterQuery, pagination PageInfo) (Paged[models.Advisory], error)
	ReadAdvisory(ctx context.Context, tx DB, id uuid.UUID) (models.Advisory, error)
	Update(ctx context.Context, tx DB, id uuid.UUID, advisory *models.Advisory) error
	Delete(ctx context.Context, tx DB, id uuid.UUID) error
	GetAllAdvisoriesByAssetID(ctx context.Context, tx DB, assetID uuid.UUID) ([]models.Advisory, error)
	ApplyAndSave(ctx context.Context, tx *gorm.DB, advisory *models.Advisory, vulnEvent *models.VulnEvent) error
}

type RBACMiddleware = func(obj Object, act Action) echo.MiddlewareFunc

type Role string

const (
	RoleInstanceAdmin Role = "instance-admin"
	RoleOwner         Role = "owner"
	RoleAdmin         Role = "admin"
	RoleMember        Role = "member"
	RoleGuest         Role = "guest"

	// this is mainly for backwards compatibility - and to have a default value
	// noone should ever have the role unknown. This happens, if you logged into devguard before the "real permission sync" - not forwarding permission sync
	// was added
	RoleUnknown Role = "unknown"
)

type Action string

const (
	ActionCreate Action = "create"
	ActionRead   Action = "read"
	ActionUpdate Action = "update"
	ActionDelete Action = "delete"
	ActionWrite  Action = "write"
)

type TrustedEntityRepository interface {
	utils.Repository[uuid.UUID, models.TrustedEntity, DB]
	UpsertOrganizationTrust(ctx context.Context, tx DB, organizationID uuid.UUID, trustScore float64) error
	UpsertProjectTrust(ctx context.Context, tx DB, projectID uuid.UUID, trustScore float64) error
	GetOrganizationTrust(ctx context.Context, tx DB, organizationID uuid.UUID) (*models.TrustedEntity, error)
	GetProjectTrust(ctx context.Context, tx DB, projectID uuid.UUID) (*models.TrustedEntity, error)
	DeleteOrganizationTrust(ctx context.Context, tx DB, organizationID uuid.UUID) error
	DeleteProjectTrust(ctx context.Context, tx DB, projectID uuid.UUID) error
	ListAllTrustedEntities(ctx context.Context, tx DB) ([]models.TrustedEntity, error)
	GetTrustedEntitiesByProjectIDs(ctx context.Context, tx DB, projectIDs []uuid.UUID) ([]models.TrustedEntity, error)
	GetTrustedEntitiesByOrganizationIDs(ctx context.Context, tx DB, organizationIDs []uuid.UUID) ([]models.TrustedEntity, error)
}

type LogService interface {
	SaveLog(ctx context.Context, tx *gorm.DB, orgID, projectID, assetID *uuid.UUID, message string) error
	ListPaged(ctx Context, tx *gorm.DB, orgID *uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[dtos.Log], error)
}

type LogRepository interface {
	Save(ctx context.Context, tx *gorm.DB, log *models.Log) error
	ListPaged(ctx context.Context, tx *gorm.DB, orgID *uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, pageInfo PageInfo, search string, filter []FilterQuery, sort []SortQuery) (Paged[dtos.Log], error)
}

type Object string

const (
	ObjectProject      Object = "project"
	ObjectAsset        Object = "asset"
	ObjectUser         Object = "user"
	ObjectOrganization Object = "organization"
)

type ProjectRole struct {
	Project string
	Role    Role
}

type TeamRole struct {
	Role          Role
	InheritedRole Role
}

type ScannerType string

const (
	VexReport     ScannerType = "vex-report"
	ScaScanner    ScannerType = "source-scanner"
	ContainerScan ScannerType = "container-scan"
	TestScanner   ScannerType = "test-scanner"
)

type InstanceSettings struct {
	SingleOrganizationMode  bool `json:"singleOrganizationMode"`
	BearerTokenAuthDisabled bool `json:"bearerTokenAuthDisabled"`
}

type LabelRepository interface {
	GetDB(ctx context.Context, db DB) DB
	Create(ctx context.Context, tx DB, label *models.Label) error
	CreateBatch(ctx context.Context, tx DB, labels []models.Label) error
	Save(ctx context.Context, tx DB, label *models.Label) error
	Delete(ctx context.Context, tx DB, labelID uuid.UUID) error
	Read(ctx context.Context, tx DB, labelID uuid.UUID) (models.Label, error)
	FindLabelByIDThroughHierarchy(ctx context.Context, tx *gorm.DB, labelID, orgID, projectID, assetID *uuid.UUID) (models.Label, error)
	FindLabelsByIDsThroughHierarchy(ctx context.Context, tx *gorm.DB, labelIDs []uuid.UUID, orgID, projectID, assetID *uuid.UUID) ([]models.Label, error)
	CreateLabelAttachmentBatch(ctx context.Context, tx *gorm.DB, labelIDs []uuid.UUID, artifactID uuid.UUID) error
	DeleteLabelAttachmentBatch(ctx context.Context, tx *gorm.DB, labelIDs []uuid.UUID, artifactID uuid.UUID) error
	DeleteAllLabelAttachments(ctx context.Context, tx *gorm.DB, labelID uuid.UUID) error
	ListThroughHierarchy(ctx context.Context, tx *gorm.DB, orgID, projectID, assetID *uuid.UUID) ([]models.Label, error)
	ListUniqueLabels(ctx context.Context, tx *gorm.DB, orgID uuid.UUID, projectID, assetID *uuid.UUID) ([]models.Label, error)
	SyncRuleLabels(ctx context.Context, tx *gorm.DB, assetID uuid.UUID, labelIDs map[uuid.UUID][]uuid.UUID) error
}
