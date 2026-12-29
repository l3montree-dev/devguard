package dtos

import (
	"time"

	"github.com/google/uuid"
)

type DependencyVulnAggregationState struct {
	Open  int `json:"open"`
	Fixed int `json:"fixed"`
}

type DependencyVulnAggregationStateAndChange struct {
	Now DependencyVulnAggregationState `json:"now"`
	Was DependencyVulnAggregationState `json:"was"`
}

type Distribution struct {
	Low      int `json:"low"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Critical int `json:"critical"`

	FixableLow      int `json:"fixableLow"`
	FixableMedium   int `json:"fixableMedium"`
	FixableHigh     int `json:"fixableHigh"`
	FixableCritical int `json:"fixableCritical"`

	LowCVSS      int `json:"lowCvss"`
	MediumCVSS   int `json:"mediumCvss"`
	HighCVSS     int `json:"highCvss"`
	CriticalCVSS int `json:"criticalCvss"`

	FixableLowCVSS      int `json:"fixableLowCvss"`
	FixableMediumCVSS   int `json:"fixableMediumCvss"`
	FixableHighCVSS     int `json:"fixableHighCvss"`
	FixableCriticalCVSS int `json:"fixableCriticalCvss"`

	CVEPurlLow      int `json:"cvePurlLow"`
	CVEPurlMedium   int `json:"cvePurlMedium"`
	CVEPurlHigh     int `json:"cvePurlHigh"`
	CVEPurlCritical int `json:"cvePurlCritical"`

	CVEPurlFixableLow      int `json:"cvePurlFixableLow"`
	CVEPurlFixableMedium   int `json:"cvePurlFixableMedium"`
	CVEPurlFixableHigh     int `json:"cvePurlFixableHigh"`
	CVEPurlFixableCritical int `json:"cvePurlFixableCritical"`

	CVEPurlLowCVSS      int `json:"cvePurlLowCvss"`
	CVEPurlMediumCVSS   int `json:"cvePurlMediumCvss"`
	CVEPurlHighCVSS     int `json:"cvePurlHighCvss"`
	CVEPurlCriticalCVSS int `json:"cvePurlCriticalCvss"`

	CVEPurlFixableLowCVSS      int `json:"cvePurlFixableLowCvss"`
	CVEPurlFixableMediumCVSS   int `json:"cvePurlFixableMediumCvss"`
	CVEPurlFixableHighCVSS     int `json:"cvePurlFixableHighCvss"`
	CVEPurlFixableCriticalCVSS int `json:"cvePurlFixableCriticalCvss"`
}

type VulnSeverityDistribution struct {
	Low      int `json:"low"      gorm:"column:low_risk"`
	Medium   int `json:"medium"   gorm:"column:medium_risk"`
	High     int `json:"high"     gorm:"column:high_risk"`
	Critical int `json:"critical" gorm:"column:critical_risk"`

	LowCVSS      int `json:"lowCvss"      gorm:"column:low_cvss"`
	MediumCVSS   int `json:"mediumCvss"   gorm:"column:medium_cvss"`
	HighCVSS     int `json:"highCvss"     gorm:"column:high_cvss"`
	CriticalCVSS int `json:"criticalCvss" gorm:"column:critical_cvss"`
}

type ProjectVulnDistribution struct {
	Name string `json:"name" gorm:"column:pname"`
	Slug string `json:"slug" gorm:"column:pslug"`

	VulnSeverityDistribution
}

type History struct {
	Distribution
	// on the day 2024-08-12 the asset had a sumRisk of 25.
	Day         time.Time `json:"day" gorm:"primaryKey;type:date"`
	SumOpenRisk float64   `json:"sumOpenRisk"`
	AvgOpenRisk float64   `json:"averageOpenRisk"`
	MaxOpenRisk float64   `json:"maxOpenRisk"`
	MinOpenRisk float64   `json:"minOpenRisk"`

	SumClosedRisk float64 `json:"sumClosedRisk"`
	AvgClosedRisk float64 `json:"averageClosedRisk"`
	MaxClosedRisk float64 `json:"maxClosedRisk"`
	MinClosedRisk float64 `json:"minClosedRisk"`

	OpenDependencyVulns  int `json:"openDependencyVulns"`
	FixedDependencyVulns int `json:"fixedDependencyVulns"`
}

type RiskHistory struct {
	History
	ArtifactName     string    `json:"artifactName" gorm:"primaryKey;type:text;"`
	AssetVersionName string    `json:"assetVersionName" gorm:"primaryKey;type:text;"`
	AssetID          uuid.UUID `json:"assetId" gorm:"primaryKey;type:uuid"`
}

type RiskHistoryWithVersion struct {
	RiskHistory
	Slug             string `json:"slug"`
	DefaultBranch    bool   `json:"defaultBranch"`
	AssetVersionType string `json:"type"`
}

type OrgVulnAverage = RemediationTimeAverages

type RemediationTimeAverages struct {
	RiskAvgLow      float64 `json:"riskAvgLow"`
	RiskAvgMedium   float64 `json:"riskAvgMedium"`
	RiskAvgHigh     float64 `json:"riskAvgHigh"`
	RiskAvgCritical float64 `json:"riskAvgCritical"`

	CVSSAvgLow      float64 `json:"cvssAvgLow"`
	CVSSAvgMedium   float64 `json:"cvssAvgMedium"`
	CVSSAvgHigh     float64 `json:"cvssAvgHigh"`
	CVSSAvgCritical float64 `json:"cvssAvgCritical"`
}

type ComponentOccurrenceAcrossInstance struct {
	PackageURL     string  `json:"purl" gorm:"column:purl"`
	TotalAmount    int     `json:"totalAmount" gorm:"column:total_amount"`
	RelativeAmount float64 `json:"relativeAmount" gorm:"column:relative_amount"`
}

type CVEOccurrence struct {
	CVEID            string  `json:"cveID" gorm:"column:cve_id"`
	CVSS             float32 `json:"cvss" gorm:"column:cvss"`
	TotalAmountInOrg int     `json:"totalAmount" gorm:"column:total_amount"`
}

type OrgRiskHistory struct {
	Day time.Time `json:"day" gorm:"column:day"`
	Distribution
}

type ProjectVulnCountAverageBySeverity struct {
	RiskLowAverage      float32 `json:"riskLowAverage" gorm:"column:risk_low_average"`
	RiskMediumAverage   float32 `json:"riskMediumAverage" gorm:"column:risk_medium_average"`
	RiskHighAverage     float32 `json:"riskHighAverage" gorm:"column:risk_high_average"`
	RiskCriticalAverage float32 `json:"riskCriticalAverage" gorm:"column:risk_critical_average"`
	CVSSLowAverage      float32 `json:"cvssLowAverage" gorm:"column:cvss_low_average"`
	CVSSMediumAverage   float32 `json:"cvssMediumAverage" gorm:"column:cvss_medium_average"`
	CVSSHighAverage     float32 `json:"cvssHighAverage" gorm:"column:cvss_high_average"`
	CVSSCriticalAverage float32 `json:"cvssCriticalAverage" gorm:"column:cvss_critical_average"`
}

type EcosystemUsage struct {
	Ecosystem      string  `json:"ecosystem"      gorm:"column:ecosystem"`
	TotalCount     int     `json:"absoluteAmount" gorm:"column:absolute"`
	RelativeAmount float32 `json:"relativeAmount" gorm:"column:percentage"`
}

type MaliciousComponent struct {
	ArtifactID         uuid.UUID `json:"artifactId" gorm:"column:artifact_id"`
	ArtifactName       string    `json:"artifactName" gorm:"column:artifact_name"`
	ProjectSlug        string    `json:"projectSlug" gorm:"column:project_slug"`
	AssetSlug          string    `json:"assetSlug" gorm:"column:asset_slug"`
	AssetName          string    `json:"assetName" gorm:"column:asset_name"`
	AssetVersionSlug   string    `json:"assetVersionSlug" gorm:"column:asset_version_slug"`
	AssetVersionName   string    `json:"assetVersionName" gorm:"column:asset_version_name"`
	AssetVersionType   string    `json:"assetVersionType" gorm:"column:asset_version_type"`
	Component          string    `json:"component" gorm:"column:component"`
	MaliciousPackageID string    `json:"maliciousPackageID" gorm:"column:malicious_package_id"`
}

// a malicious package inside an org (with the slugs to determine the path of the malicious package)
type MaliciousPackage struct {
	OrgSlug            string `json:"orgSlug" gorm:"column:org_slug"`
	ProjectSlug        string `json:"projectSlug" gorm:"column:project_slug"`
	AssetSlug          string `json:"assetSlug" gorm:"column:asset_slug"`
	AssetName          string `json:"assetName" gorm:"column:asset_name"`
	AssetVersionName   string `json:"assetVersionName" gorm:"column:asset_version_name"`
	Component          string `json:"component" gorm:"column:component"`
	MaliciousPackageID string `json:"maliciousPackageID" gorm:"malicious_package_id"`
}

type LabelStatistics struct {
	ArtifactSummary
	OpenedVulns                       VulnSeverityDistribution `json:"openedVulns"`
	ClosedVulns                       VulnSeverityDistribution `json:"closedVulns"`
	AverageRemediationTimes           RemediationTimeAverages  `json:"averageRemediationTimes"`
	PreviousOpenedVulns               VulnSeverityDistribution `json:"previousOpenedVulns"`
	PreviousClosedVulns               VulnSeverityDistribution `json:"previousClosedVulns"`
	PreviousAverageRemediationTimes   RemediationTimeAverages  `json:"previousAverageRemediationTimes"`
	RiskHistory                       []OrgRiskHistory         `json:"riskHistory"`
	AverageAgeOfDependencies          float64                  `json:"averageAgeOfDependencies"`
	AverageScorecardScore             float64                  `json:"averageScorecardScore"`
	AmountOfDependencies              int                      `json:"numDependencies"`
	AmountOfDependenciesWithAge       int                      `json:"numDependenciesWithAge"`
	AmountOfDependenciesWithScorecard int                      `json:"numDependenciesWithScorecard"`
	Ecosystems                        []EcosystemUsage         `json:"ecosystems"`
}

type DependencyAverages struct {
	AverageAgeSeconds                 float64 `gorm:"column:average_age_seconds"`
	AverageScorecardScore             float64 `gorm:"column:average_scorecard_score"`
	AmountOfDependencies              int     `gorm:"column:num_dependencies"`
	AmountOfDependenciesWithAge       int     `gorm:"column:num_dependencies_with_age"`
	AmountOfDependenciesWithScorecard int     `gorm:"column:num_dependencies_with_scorecard"`
}

type ArtifactStructureDistribution struct {
	AmountOfProjects      int `json:"numProjects" gorm:"column:num_projects"`
	AmountOfAssets        int `json:"numAssets" gorm:"column:num_assets"`
	AmountOfAssetVersions int `json:"numAssetVersions" gorm:"column:num_asset_versions"`
	AmountOfArtifacts     int `json:"numArtifacts" gorm:"column:num_artifacts"`
}

type ArtifactSummary struct {
	Structure         ArtifactStructureDistribution `json:"structure" gorm:"embedded"`
	ScannedArtifacts  int                           `json:"scannedArtifacts" gorm:"column:scanned_artifacts"`
	AssetsWithContact int                           `json:"assetsWithContact" gorm:"column:assets_with_contact"`
	Fixable           int                           `json:"fixable" gorm:"column:fixable"`
	QuickFixable      int                           `json:"quickFixable" gorm:"column:quick_fixable"`
}

type OutdatedArtifact struct {
	ArtifactName     string     `json:"artifactName" gorm:"column:artifact_name"`
	AssetName        string     `json:"assetName" gorm:"column:asset_name"`
	ProjectSlug      string     `json:"projectSlug" gorm:"column:project_slug"`
	AssetSlug        string     `json:"assetSlug" gorm:"column:asset_slug"`
	AssetVersionSlug string     `json:"assetVersionSlug" gorm:"column:asset_version_slug"`
	AssetVersionName string     `json:"assetVersionName" gorm:"column:asset_version_name"`
	LastSbomAt       *time.Time `json:"lastSbomAt" gorm:"column:last_sbom_at"`
}

type OpenVulnCounts struct {
	OpenVulns            int                      `json:"openVulns" gorm:"column:open_vulns"`
	OpenVulnDistribution VulnSeverityDistribution `json:"openVulnDistribution" gorm:"embedded"`
	KnownExploitedVulns  int                      `json:"knownExploitedVulns" gorm:"column:known_exploited_vulns"`
	Fixable              int                      `json:"fixable" gorm:"column:fixable"`
	QuickFixable         int                      `json:"quickFixable" gorm:"column:quick_fixable"`
}

type ArtifactStatistics struct {
	ArtifactName     string `json:"artifactName" gorm:"column:artifact_name"`
	AssetVersionName string `json:"assetVersionName" gorm:"column:asset_version_name"`
	AssetVersionSlug string `json:"assetVersionSlug" gorm:"column:asset_version_slug"`
	AssetVersionType string `json:"assetVersionType" gorm:"column:asset_version_type"`
	AssetName        string `json:"assetName" gorm:"column:asset_name"`
	AssetSlug        string `json:"assetSlug" gorm:"column:asset_slug"`
	ProjectSlug      string `json:"projectSlug" gorm:"column:project_slug"`
	OpenVulnCounts
}

type ProjectTreeNodeType string

const (
	ProjectTreeNodeTypeProject ProjectTreeNodeType = "project"
	ProjectTreeNodeTypeAsset   ProjectTreeNodeType = "asset"
)

type ProjectTreeNode struct {
	Type             ProjectTreeNodeType `json:"type" gorm:"column:type"`
	ID               uuid.UUID           `json:"id" gorm:"column:id"`
	Name             string              `json:"name" gorm:"column:name"`
	Slug             string              `json:"slug" gorm:"column:slug"`
	ProjectSlug      string              `json:"projectSlug" gorm:"column:project_slug"`
	NumAssets        int                 `json:"numAssets" gorm:"column:num_assets"`
	NumAssetVersions int                 `json:"numAssetVersions" gorm:"column:num_asset_versions"`
}

type ArtifactTreeNode struct {
	ProjectTreeNode
	OpenVulnCounts
}

type KnownExploitedTreeNode struct {
	ProjectTreeNode
	MaxRisk float64 `json:"maxRisk" gorm:"column:max_risk"`
	MaxCVSS float64 `json:"maxCvss" gorm:"column:max_cvss"`
}

type ImpactTreeNode struct {
	ProjectTreeNode
	// only set if all affected assets below the node share it
	Contact            *string `json:"contact" gorm:"column:contact"`
	ContactDescription *string `json:"contactDescription" gorm:"column:contact_description"`
}

type ImpactOccurrence struct {
	ArtifactID         uuid.UUID  `json:"artifactId" gorm:"column:artifact_id"`
	ComponentPurl      string     `json:"componentPurl" gorm:"column:component_purl"`
	DependencyVulnID   *uuid.UUID `json:"dependencyVulnId" gorm:"column:dependency_vuln_id"`
	State              *VulnState `json:"state" gorm:"column:state"`
	ArtifactName       string     `json:"artifactName" gorm:"column:artifact_name"`
	AssetName          string     `json:"assetName" gorm:"column:asset_name"`
	ProjectSlug        string     `json:"projectSlug" gorm:"column:project_slug"`
	AssetSlug          string     `json:"assetSlug" gorm:"column:asset_slug"`
	AssetVersionName   string     `json:"assetVersionName" gorm:"column:asset_version_name"`
	AssetVersionSlug   string     `json:"assetVersionSlug" gorm:"column:asset_version_slug"`
	AssetVersionType   string     `json:"assetVersionType" gorm:"column:asset_version_type"`
	Contact            *string    `json:"contact" gorm:"column:contact"`
	ContactDescription *string    `json:"contactDescription" gorm:"column:contact_description"`
}

type KnownExploitedVuln struct {
	ID               uuid.UUID `json:"id" gorm:"column:id"`
	ArtifactID       uuid.UUID `json:"artifactId" gorm:"column:artifact_id"`
	ProjectSlug      string    `json:"projectSlug" gorm:"column:project_slug"`
	AssetSlug        string    `json:"assetSlug" gorm:"column:asset_slug"`
	AssetVersionSlug string    `json:"assetVersionSlug" gorm:"column:asset_version_slug"`
	CVEID            string    `json:"cveID" gorm:"column:cve_id"`
	CVSS             float64   `json:"cvss" gorm:"column:cvss"`
	Risk             float64   `json:"risk" gorm:"column:risk"`
	ComponentPurl    string    `json:"componentPurl" gorm:"column:component_purl"`
	ArtifactName     string    `json:"artifactName" gorm:"column:artifact_name"`
	AssetName        string    `json:"assetName" gorm:"column:asset_name"`
	AssetVersionName string    `json:"assetVersionName" gorm:"column:asset_version_name"`
	AssetVersionType string    `json:"assetVersionType" gorm:"column:asset_version_type"`
}

type InstanceOverview struct {
	TopCVEs                []CVEOccurrence                     `json:"topCVEs"`
	TopComponents          []ComponentOccurrenceAcrossInstance `json:"topComponents"`
	AverageOpenCodeRisks   float32                             `json:"averageOpenCodeRisks"`
	TopVulnerableProjects  []ProjectVulnDistribution           `json:"topVulnerableProjects"`
	AverageOpenVulnsPerOrg OrgVulnAverage                      `json:"averageOpenVulnsPerOrg"`
}

type InstanceUsageStatistics struct {
	NumberOfUsers                         int `gorm:"column:number_of_users"`
	NumberOfOrganizations                 int `gorm:"column:number_of_organizations"`
	NumberOfProjects                      int `gorm:"column:number_of_projects"`
	NumberOfAssetVersions                 int `gorm:"column:number_of_asset_versions"`
	NumberOfTicketSyncedProjects          int `gorm:"column:number_of_ticket_synced_projects"`
	NumberOfProjectsWithGitlabIntegration int `gorm:"column:number_of_projects_with_gitlab_integration"`
	NumberOfAssetsWithSBOM                int `gorm:"column:number_of_assets_with_sbom"`
}
