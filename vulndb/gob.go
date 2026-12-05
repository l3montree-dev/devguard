package vulndb

import (
	"time"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/utils"
	"gorm.io/datatypes"
)

// KEVEntry is the gob-safe representation of a CISA KEV record.
// Dates are stored as *time.Time to avoid the datatypes.Date gob limitation.
type KEVEntry struct {
	CVE                string
	CISAExploitAddDate *time.Time
	EUVDExploitAddDate *time.Time
	ActionDueDate      *time.Time
	RequiredAction     string
	VulnerabilityName  string
}

// GobExploit is the gob-safe representation of models.Exploit.
// It omits the nested CVE field which contains datatypes.Date.
type GobExploit struct {
	ID          string
	ContentHash int64
	Published   *time.Time
	Updated     *time.Time
	Author      string
	Type        string
	Verified    bool
	SourceURL   string
	Description string
	CVEID       string
	Tags        string
	Forks       int
	Watchers    int
	Subscribers int
	Stars       int
}

// GobMaliciousComponent is the gob-safe representation of models.MaliciousAffectedComponent.
type GobMaliciousComponent struct {
	ID                 string
	MaliciousPackageID string
	PurlWithoutVersion string
	Ecosystem          string
	Version            *string
	SemverIntroduced   *normalize.Semver
	SemverFixed        *normalize.Semver
	VersionIntroduced  *string
	VersionFixed       *string
}

// GobMaliciousPackagesExport bundles the full malicious-packages snapshot.
// models.MaliciousPackage only contains plain types and is gob-safe directly.
type GobMaliciousPackagesExport struct {
	Package    models.MaliciousPackage
	Components []GobMaliciousComponent
}

// --- CISA KEV conversions ---

func kevEntriesToGob(cves []models.CVE) []KEVEntry {
	out := make([]KEVEntry, 0, len(cves))
	for _, c := range cves {
		out = append(out, KEVEntry{
			CVE:                c.CVE,
			CISAExploitAddDate: dateToTimePtr(c.CISAExploitAdd),
			EUVDExploitAddDate: dateToTimePtr(c.EUVDExploitAdd),
			ActionDueDate:      dateToTimePtr(c.CISAActionDue),
			RequiredAction:     utils.SafeDereference(c.CISARequiredAction),
			VulnerabilityName:  utils.SafeDereference(c.CISAVulnerabilityName),
		})
	}
	return out
}

func dateToTimePtr(d *datatypes.Date) *time.Time {
	if d == nil {
		return nil
	}
	t := time.Time(*d)
	return &t
}

// --- Exploit conversions ---

func exploitToGob(e models.Exploit) GobExploit {
	e.ContentHash = e.CalculateContentHash()
	return GobExploit{
		ID:          e.ID,
		ContentHash: e.ContentHash,
		Published:   e.Published,
		Updated:     e.Updated,
		Author:      e.Author,
		Type:        e.Type,
		Verified:    e.Verified,
		SourceURL:   e.SourceURL,
		Description: e.Description,
		CVEID:       e.CVEID,
		Tags:        e.Tags,
		Forks:       e.Forks,
		Watchers:    e.Watchers,
		Subscribers: e.Subscribers,
		Stars:       e.Stars,
	}
}

func gobExploitToModel(g GobExploit) models.Exploit {
	return models.Exploit{
		ID:          g.ID,
		ContentHash: g.ContentHash,
		Published:   g.Published,
		Updated:     g.Updated,
		Author:      g.Author,
		Type:        g.Type,
		Verified:    g.Verified,
		SourceURL:   g.SourceURL,
		Description: g.Description,
		CVEID:       g.CVEID,
		Tags:        g.Tags,
		Forks:       g.Forks,
		Watchers:    g.Watchers,
		Subscribers: g.Subscribers,
		Stars:       g.Stars,
	}
}

var batchSize = 5_000
