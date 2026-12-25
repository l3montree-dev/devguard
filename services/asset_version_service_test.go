package services

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/convert"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/dtos/sarif"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

func TestYamlMetadata(t *testing.T) {
	t.Run("Test the created yaml", func(t *testing.T) {
		assetVersionName := "main"
		organizationName := "TestOrga"
		projectTitle := "Komplette Fantasie"

		metaData := CreateYAMLMetadata(organizationName, projectTitle, assetVersionName)
		yamlData, err := yaml.Marshal(metaData)
		today := time.Now()
		assert.Nil(t, err)
		assert.Equal(t, fmt.Sprintf("metadata_vars:\n  document_title: DevGuard Report\n  primary_color: '\"#FF5733\"'\n  version: main\n  generation_date: %s. %s %s\n  app_title_part_one: Komplette\n  app_title_part_two: Fantasie@main\n  organization_name: TestOrga\n  integrity: \"\"\n", strconv.Itoa(today.Day()), today.Month().String(), strconv.Itoa(today.Year())), string(yamlData))
	})
	t.Run("Test the created yaml with empty title", func(t *testing.T) {
		assetVersionName := "main"
		organizationName := "TestOrga"
		projectTitle := ""

		metaData := CreateYAMLMetadata(organizationName, projectTitle, assetVersionName)
		yamlData, err := yaml.Marshal(metaData)
		today := time.Now()
		assert.Nil(t, err)
		assert.Equal(t, fmt.Sprintf("metadata_vars:\n  document_title: DevGuard Report\n  primary_color: '\"#FF5733\"'\n  version: main\n  generation_date: %s. %s %s\n  app_title_part_one: '@main'\n  app_title_part_two: \"\"\n  organization_name: TestOrga\n  integrity: \"\"\n", strconv.Itoa(today.Day()), today.Month().String(), strconv.Itoa(today.Year())), string(yamlData))
	})
}

func TestCreateProjectTitle(t *testing.T) {
	t.Run("empty project name should return two empty titles", func(t *testing.T) {
		projectTitle := ""
		title1, title2 := createTitles(projectTitle)
		assert.Equal(t, "", title1, title2)
		assert.LessOrEqual(t, len(title1), 14)
		assert.LessOrEqual(t, len(title2), 14)
	})
	t.Run("project name <= 14 characters should just return project name in title1 and title2 should be empty", func(t *testing.T) {
		projectTitle := "One Two Fields"
		title1, title2 := createTitles(projectTitle)
		assert.Equal(t, projectTitle, title1)
		assert.Equal(t, "", title2)
		assert.LessOrEqual(t, len(title1), 14)
		assert.LessOrEqual(t, len(title2), 14)
	})
	t.Run("project name > 14 characters and <= 28 characters should split up the name at the optimal whitespace", func(t *testing.T) {
		projectTitle := "One Two Three Four Fields"
		title1, title2 := createTitles(projectTitle)
		assert.Equal(t, "One Two Three", title1)
		assert.Equal(t, "Four Fields", title2)
		assert.LessOrEqual(t, len(title1), 14)
		assert.LessOrEqual(t, len(title2), 14)
	})
	t.Run("project name > 28 characters with fields < 14 should cut off after the titles are full", func(t *testing.T) {
		projectTitle := "One Two Three Four Fields More Fields?"
		title1, title2 := createTitles(projectTitle)
		assert.Equal(t, "One Two Three", title1)
		assert.Equal(t, "Four Fields", title2)
		assert.LessOrEqual(t, len(title1), 14)
		assert.LessOrEqual(t, len(title2), 14)
	})
	t.Run("project name > 28 characters with fields < 14 should cut off the last title", func(t *testing.T) {
		projectTitle := "One Two Three Four Taco Fields More Fields?"
		title1, title2 := createTitles(projectTitle)
		assert.Equal(t, "One Two Three", title1)
		assert.Equal(t, "Four Taco Fi..", title2)
		assert.LessOrEqual(t, len(title1), 14)
		assert.LessOrEqual(t, len(title2), 14)
	})
	t.Run("project name > 28 characters with fields > 14 should cut off first title with a -, not enough space for api so it gets left out", func(t *testing.T) {
		projectTitle := "WhoWouldUseSuchALongName Api"
		title1, title2 := createTitles(projectTitle)
		assert.Equal(t, "WhoWouldUseSu-", title1)
		assert.Equal(t, "chALongName", title2)
		assert.LessOrEqual(t, len(title1), 14)
		assert.LessOrEqual(t, len(title2), 14)
	})
	t.Run("project name > 28 characters with fields > 14 should cut off first title with a -, enough space for api so it gets inserted", func(t *testing.T) {
		projectTitle := "WhoWouldUseSuchLongName Api"
		title1, title2 := createTitles(projectTitle)
		assert.Equal(t, "WhoWouldUseSu-", title1)
		assert.Equal(t, "chLongName Api", title2)
		assert.LessOrEqual(t, len(title1), 14)
		assert.LessOrEqual(t, len(title2), 14)
	})
}

func TestMarkdownTableFromSBOM(t *testing.T) {
	t.Run("test an sbom with 3 components which have 2 , 1 and 0 licenses respectively ", func(t *testing.T) {
		bom := cdx.BOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: cdx.SpecVersion1_4,
			Metadata: &cdx.Metadata{
				Component: &cdx.Component{
					BOMRef: "pkg:generic/my-artifact@1.0.0",
					Name:   "my-artifact",
				},
			},
			Components: &[]cdx.Component{
				{BOMRef: "pkg:deb/debian/gcc-12@12.2.0", PackageURL: "pkg:deb/debian/gcc-12@12.2.0", Version: "12.2.0-14", Type: "application", Licenses: &cdx.Licenses{cdx.LicenseChoice{License: &cdx.License{ID: "MIT"}}}},
				{BOMRef: "pkg:deb/debian/libc6@2.36-9+deb12u10", PackageURL: "pkg:deb/debian/libc6@2.36-9+deb12u10", Version: "2.36-9+deb12u10", Type: "library", Licenses: &cdx.Licenses{cdx.LicenseChoice{License: &cdx.License{ID: "MIT"}}}},
				{BOMRef: "pkg:deb/debian/libstdc++6@12.2.0-14", PackageURL: "pkg:deb/debian/libstdc++6@12.2.0-14", Version: "12.2.0-14", Type: "library", Licenses: &cdx.Licenses{}},
			},
		}
		markdownFile := bytes.Buffer{}
		err := MarkdownTableFromSBOM(&markdownFile, &bom)
		fmt.Println(markdownFile.String())
		assert.Nil(t, err)
		assert.Equal(t, "# SBOM\n\n## Overview\n\n- **Artifact Name:** my-artifact\n- **Version:** \n- **Created:** \n- **Publisher:** \n\n## Statistics\n\n### Ecosystem Distribution\nTotal Components: 3\n\n| Ecosystem | Count | Percentage |\n|-----------|-------|------------|\n| deb | 3 | 100.0% |\n\n\n### License Distribution\n| License | Count | Percentage |\n|---------|-------|------------|\n| MIT | 2 | 66.7% |\n| Unknown | 1 | 33.3% |\n\n\n\\newpage\n## Components\n\n| Package \t\t\t\t\t\t  | Version | Licenses  |\n|---------------------------------|---------|-------|\n| pkg:deb/debian/gcc-12@12.2.0 | 12.2.0-14 | MIT  |\n| pkg:deb/debian/libc6@2.36-9&#43;deb12u10 | 2.36-9&#43;deb12u10 | MIT  |\n| pkg:deb/debian/libstdc&#43;&#43;6@12.2.0-14 | 12.2.0-14 |  Unknown  |\n", markdownFile.String())
	})
}

func buildVeXTestService(t *testing.T) *assetVersionService {
	return &assetVersionService{}
}

func TestBuildVeXMechanicalJustificationSurvivesImport(t *testing.T) {
	tests := []struct {
		name                    string
		state                   dtos.VulnState
		eventType               dtos.VulnEventType
		mechanicalJustification dtos.MechanicalJustificationType
		exported                cdx.ImpactAnalysisJustification
		imported                string
	}{
		{"component not present", dtos.VulnStateFalsePositive, dtos.EventTypeFalsePositive, dtos.ComponentNotPresent, cdx.IAJRequiresDependency, string(dtos.ComponentNotPresent)},
		{"code not present", dtos.VulnStateFalsePositive, dtos.EventTypeFalsePositive, dtos.VulnerableCodeNotPresent, cdx.IAJCodeNotPresent, string(dtos.VulnerableCodeNotPresent)},
		{"code not in execute path", dtos.VulnStateFalsePositive, dtos.EventTypeFalsePositive, dtos.VulnerableCodeNotInExecutePath, cdx.IAJCodeNotReachable, string(dtos.VulnerableCodeNotInExecutePath)},
		{"inline mitigations", dtos.VulnStateFalsePositive, dtos.EventTypeFalsePositive, dtos.InlineMitigationsAlreadyExist, cdx.IAJProtectedByMitigatingControl, string(dtos.InlineMitigationsAlreadyExist)},
		{"not controllable by adversary has no counterpart", dtos.VulnStateFalsePositive, dtos.EventTypeFalsePositive, dtos.VulnerableCodeCannotBeControlledByAdversary, "", ""},
		{"accepted", dtos.VulnStateAccepted, dtos.EventTypeAccepted, dtos.ComponentNotPresent, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := buildVeXTestService(t)
			asset := models.Asset{Model: models.Model{ID: uuid.New()}, Name: "test-asset", Slug: "test-asset"}
			assetVersion := models.AssetVersion{Name: "v1.0.0", AssetID: asset.ID, Slug: "v1-0-0"}

			bom := s.BuildVeX(context.Background(), nil, normalize.BOMMetadata{}, asset, assetVersion, []models.DependencyVuln{{
				CVEID:             "CVE-2023-12345",
				ComponentPurl:     "pkg:npm/test-component@1.0.0",
				VulnerabilityPath: []string{"pkg:npm/test-component@1.0.0"},
				CVE:               &models.CVE{CVE: "CVE-2023-12345", CVSS: 5, Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L"},
				Vulnerability:     models.Vulnerability{State: tt.state},
				Events: []models.VulnEvent{{
					Type:                    tt.eventType,
					Justification:           new("not relevant for us"),
					MechanicalJustification: tt.mechanicalJustification,
					CreatedAt:               time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC),
				}},
			}})

			require.Len(t, *bom.Vulnerabilities, 1)
			assert.Equal(t, tt.exported, (*bom.Vulnerabilities)[0].Analysis.Justification)

			statements := convert.CycloneDX(bom)
			require.Len(t, statements, 1)
			if tt.imported == "" {
				assert.Nil(t, statements[0].Justification)
				return
			}
			require.NotNil(t, statements[0].Justification)
			assert.Equal(t, tt.imported, string(*statements[0].Justification))
		})
	}
}

func TestBuildVeX(t *testing.T) {
	t.Run("two dependency vulns with same CVE and component but different paths are deduplicated", func(t *testing.T) {
		s := buildVeXTestService(t)
		asset := models.Asset{
			Model: models.Model{ID: uuid.New()},
			Name:  "test-asset",
			Slug:  "test-asset",
		}
		assetVersion := models.AssetVersion{
			Name:    "v1.0.0",
			AssetID: asset.ID,
			Slug:    "v1-0-0",
		}

		cveID := "ALPINE-CVE-2026-24515"
		componentPurl := "pkg:apk/alpine/libexpat@2.7.3-r0?arch=x86_64&distro=3.22.2"

		// Two vulns with the same CVE and component but different vulnerability paths.
		// VulnerabilityPath is not used in VEX output — only ComponentPurl goes into Affects.
		dependencyVulns := []models.DependencyVuln{
			{
				CVEID:             cveID,
				ComponentPurl:     componentPurl,
				VulnerabilityPath: []string{"pkg:oci/my-image@sha256:abc", componentPurl},
				CVE: &models.CVE{
					CVE:    cveID,
					CVSS:   7.5,
					Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
				},
				Vulnerability: models.Vulnerability{
					State: dtos.VulnStateOpen,
				},
				Events: []models.VulnEvent{{
					Type:      dtos.EventTypeDetected,
					CreatedAt: time.Now(),
				}},
			},
			{
				CVEID:             cveID,
				ComponentPurl:     componentPurl,
				VulnerabilityPath: []string{"pkg:oci/another-image@sha256:def", componentPurl},
				CVE: &models.CVE{
					CVE:    cveID,
					CVSS:   7.5,
					Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
				},
				Vulnerability: models.Vulnerability{
					State: dtos.VulnStateOpen,
				},
				Events: []models.VulnEvent{{
					Type:      dtos.EventTypeDetected,
					CreatedAt: time.Now(),
				}},
			},
		}

		result := s.BuildVeX(context.Background(), nil, normalize.BOMMetadata{}, asset, assetVersion, dependencyVulns)

		assert.NotNil(t, result)
		assert.NotNil(t, result.Vulnerabilities)

		// Vulns with the same CVE ID + Affects + State are deduplicated by SBOMGraph.AddVulnerability.
		// The map key is: vuln.ID + "@" + affectsStr + "@" + state
		// Since both vulns have the same CVE, same ComponentPurl, and same state,
		// only ONE vulnerability entry appears in the output.
		assert.Len(t, *result.Vulnerabilities, 1,
			"Vulns with same CVE+Affects+State are deduplicated — VulnerabilityPath is not in the key")

		vuln := (*result.Vulnerabilities)[0]
		assert.Equal(t, cveID, vuln.ID)
		assert.NotNil(t, vuln.Affects)
		assert.Len(t, *vuln.Affects, 1)
		assert.Equal(t, componentPurl, (*vuln.Affects)[0].Ref)
	})

	t.Run("should handle justification from events", func(t *testing.T) {
		s := buildVeXTestService(t)
		asset := models.Asset{
			Model: models.Model{
				ID: uuid.New(),
			},
			Name: "test-asset",
			Slug: "test-asset",
		}
		assetVersion := models.AssetVersion{
			Name:    "v1.0.0",
			AssetID: asset.ID,
			Slug:    "v1-0-0",
		}

		cveID := "CVE-2023-12345"
		componentPurl := "pkg:npm/test-component@1.0.0"
		justification := "This vulnerability does not affect our use case"

		dependencyVulns := []models.DependencyVuln{
			{
				CVEID:         cveID,
				ComponentPurl: componentPurl,
				CVE: &models.CVE{
					CVE:         cveID,
					CVSS:        float32(5.0),
					Vector:      "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L",
					Description: "Test CVE Description",
				},
				Vulnerability: models.Vulnerability{
					State: dtos.VulnStateAccepted,
				},
				Events: []models.VulnEvent{
					{
						Type:          dtos.EventTypeDetected,
						Justification: new("Initial detection event without justification"),
						CreatedAt:     time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC),
					},
					{
						Type:          dtos.EventTypeAccepted,
						Justification: &justification,
						CreatedAt:     time.Date(2023, 1, 2, 12, 0, 0, 0, time.UTC),
					},
					{
						Type:          dtos.EventTypeComment,
						Justification: new("This is a comment and should be ignored"),
						CreatedAt:     time.Date(2023, 1, 3, 12, 0, 0, 0, time.UTC),
					},
				},
			},
		}

		result := s.BuildVeX(context.Background(), nil, normalize.BOMMetadata{}, asset, assetVersion, dependencyVulns)

		assert.NotNil(t, result)
		assert.NotNil(t, result.Vulnerabilities)
		assert.Len(t, *result.Vulnerabilities, 1)

		vuln := (*result.Vulnerabilities)[0]
		assert.Equal(t, justification, vuln.Analysis.Detail)
	})

	t.Run("accepted (exploitable) state wins over open (in_triage) state for same CVE", func(t *testing.T) {
		s := buildVeXTestService(t)
		asset := models.Asset{
			Model: models.Model{ID: uuid.New()},
			Name:  "test-asset",
			Slug:  "test-asset",
		}
		assetVersion := models.AssetVersion{
			Name:    "v1.0.0",
			AssetID: asset.ID,
			Slug:    "v1-0-0",
		}

		cveID := "CVE-2024-STATE-PRIORITY"
		componentPurl := "pkg:npm/lib@1.0.0"

		// Two vulns with same CVE and component but different states:
		// One is open (in_triage), one is accepted (exploitable)
		// The accepted state should win because it means the vuln is confirmed exploitable
		dependencyVulns := []models.DependencyVuln{
			{
				CVEID:             cveID,
				ComponentPurl:     componentPurl,
				VulnerabilityPath: []string{componentPurl},
				CVE: &models.CVE{
					CVE:    cveID,
					CVSS:   7.5,
					Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
				},
				Vulnerability: models.Vulnerability{
					State: dtos.VulnStateOpen,
				},
				Events: []models.VulnEvent{{
					Type:      dtos.EventTypeDetected,
					CreatedAt: time.Now(),
				}},
			},
			{
				CVEID:             cveID,
				ComponentPurl:     componentPurl,
				VulnerabilityPath: []string{componentPurl},
				CVE: &models.CVE{
					CVE:    cveID,
					CVSS:   7.5,
					Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
				},
				Vulnerability: models.Vulnerability{
					State: dtos.VulnStateAccepted,
				},
				Events: []models.VulnEvent{{
					Type:          dtos.EventTypeAccepted,
					Justification: new("Risk accepted"),
					CreatedAt:     time.Now(),
				}},
			},
		}

		result := s.BuildVeX(context.Background(), nil, normalize.BOMMetadata{}, asset, assetVersion, dependencyVulns)

		assert.NotNil(t, result)
		assert.NotNil(t, result.Vulnerabilities)

		// Should be deduplicated to ONE vulnerability with the winning state
		assert.Len(t, *result.Vulnerabilities, 1,
			"Same CVE+Affects should be deduplicated to one entry with priority state")

		vuln := (*result.Vulnerabilities)[0]
		assert.Equal(t, cveID, vuln.ID)
		// Accepted = exploitable should win over open = in_triage
		assert.Equal(t, cdx.IASExploitable, vuln.Analysis.State,
			"Accepted (exploitable) state should win over open (in_triage)")
	})

	t.Run("open (in_triage) state wins over false_positive when at least one is open", func(t *testing.T) {
		s := buildVeXTestService(t)
		asset := models.Asset{
			Model: models.Model{ID: uuid.New()},
			Name:  "test-asset",
			Slug:  "test-asset",
		}
		assetVersion := models.AssetVersion{
			Name:    "v1.0.0",
			AssetID: asset.ID,
			Slug:    "v1-0-0",
		}

		cveID := "CVE-2024-OPEN-WINS"
		componentPurl := "pkg:npm/lib@1.0.0"

		// Two vulns: one false_positive, one open
		// Open should win because at least one occurrence needs triage
		dependencyVulns := []models.DependencyVuln{
			{
				CVEID:             cveID,
				ComponentPurl:     componentPurl,
				VulnerabilityPath: []string{componentPurl},
				CVE: &models.CVE{
					CVE:    cveID,
					CVSS:   5.0,
					Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L",
				},
				Vulnerability: models.Vulnerability{
					State: dtos.VulnStateFalsePositive,
				},
				Events: []models.VulnEvent{{
					Type:          dtos.EventTypeFalsePositive,
					Justification: new("Not affected in this context"),
					CreatedAt:     time.Now(),
				}},
			},
			{
				CVEID:             cveID,
				ComponentPurl:     componentPurl,
				VulnerabilityPath: []string{componentPurl},
				CVE: &models.CVE{
					CVE:    cveID,
					CVSS:   5.0,
					Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L",
				},
				Vulnerability: models.Vulnerability{
					State: dtos.VulnStateOpen,
				},
				Events: []models.VulnEvent{{
					Type:      dtos.EventTypeDetected,
					CreatedAt: time.Now(),
				}},
			},
		}

		result := s.BuildVeX(context.Background(), nil, normalize.BOMMetadata{}, asset, assetVersion, dependencyVulns)

		assert.NotNil(t, result)
		assert.NotNil(t, result.Vulnerabilities)

		assert.Len(t, *result.Vulnerabilities, 1,
			"Same CVE+Affects should be deduplicated to one entry")

		vuln := (*result.Vulnerabilities)[0]
		assert.Equal(t, cveID, vuln.ID)
		// Open = in_triage should win over false_positive
		assert.Equal(t, cdx.IASInTriage, vuln.Analysis.State,
			"Open (in_triage) state should win over false_positive when at least one is open")
	})

	t.Run("false_positive state only when ALL occurrences are false_positive", func(t *testing.T) {
		s := buildVeXTestService(t)
		asset := models.Asset{
			Model: models.Model{ID: uuid.New()},
			Name:  "test-asset",
			Slug:  "test-asset",
		}
		assetVersion := models.AssetVersion{
			Name:    "v1.0.0",
			AssetID: asset.ID,
			Slug:    "v1-0-0",
		}

		cveID := "CVE-2024-ALL-FP"
		componentPurl := "pkg:npm/lib@1.0.0"

		// Two vulns both marked as false_positive
		// Result should be false_positive since ALL are false_positive
		dependencyVulns := []models.DependencyVuln{
			{
				CVEID:             cveID,
				ComponentPurl:     componentPurl,
				VulnerabilityPath: []string{"pkg:npm/app@1.0.0", componentPurl},
				CVE: &models.CVE{
					CVE:    cveID,
					CVSS:   5.0,
					Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L",
				},
				Vulnerability: models.Vulnerability{
					State: dtos.VulnStateFalsePositive,
				},
				Events: []models.VulnEvent{{
					Type:          dtos.EventTypeFalsePositive,
					Justification: new("Not affected via path 1"),
					CreatedAt:     time.Now(),
				}},
			},
			{
				CVEID:             cveID,
				ComponentPurl:     componentPurl,
				VulnerabilityPath: []string{"pkg:npm/other-app@2.0.0", componentPurl},
				CVE: &models.CVE{
					CVE:    cveID,
					CVSS:   5.0,
					Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L",
				},
				Vulnerability: models.Vulnerability{
					State: dtos.VulnStateFalsePositive,
				},
				Events: []models.VulnEvent{{
					Type:          dtos.EventTypeFalsePositive,
					Justification: new("Not affected via path 2"),
					CreatedAt:     time.Now(),
				}},
			},
		}

		result := s.BuildVeX(context.Background(), nil, normalize.BOMMetadata{}, asset, assetVersion, dependencyVulns)

		assert.NotNil(t, result)
		assert.NotNil(t, result.Vulnerabilities)

		assert.Len(t, *result.Vulnerabilities, 1,
			"Same CVE+Affects should be deduplicated to one entry")

		vuln := (*result.Vulnerabilities)[0]
		assert.Equal(t, cveID, vuln.ID)
		// All false_positive = result should be false_positive
		assert.Equal(t, cdx.IASFalsePositive, vuln.Analysis.State,
			"False positive state should be used when ALL occurrences are false_positive")
	})

	t.Run("no pathPattern properties when no VEX rules match", func(t *testing.T) {
		assetID := uuid.New()
		asset := models.Asset{
			Model: models.Model{ID: assetID},
			Name:  "test-asset",
			Slug:  "test-asset",
		}
		assetVersion := models.AssetVersion{
			Name:    "v1.0.0",
			AssetID: assetID,
			Slug:    "v1-0-0",
		}

		cveID := "CVE-2024-NOMATCH"
		componentPurl := "pkg:golang/lib@v1.0"

		dependencyVulns := []models.DependencyVuln{
			{
				Vulnerability: models.Vulnerability{
					ID:    uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff"),
					State: dtos.VulnStateOpen,
				},
				Events: []models.VulnEvent{{
					Type:      dtos.EventTypeDetected,
					CreatedAt: time.Now(),
				}},
				CVEID:             cveID,
				ComponentPurl:     componentPurl,
				VulnerabilityPath: []string{componentPurl},
				CVE: &models.CVE{
					CVE:    cveID,
					CVSS:   5.0,
					Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L",
				},
			},
		}

		s := buildVeXTestService(t)
		result := s.BuildVeX(context.Background(), nil, normalize.BOMMetadata{}, asset, assetVersion, dependencyVulns)

		require.NotNil(t, result)
		require.NotNil(t, result.Vulnerabilities)
		require.Len(t, *result.Vulnerabilities, 1)

		vuln := (*result.Vulnerabilities)[0]
		hasPathPattern := false
		if vuln.Properties != nil {
			for _, p := range *vuln.Properties {
				if p.Name == "devguard:pathPattern" {
					hasPathPattern = true
					break
				}
			}
		}
		assert.False(t, hasPathPattern, "vulnerability should have no pathPattern property when no rules match")
	})
}

func TestGetBestDescription(t *testing.T) {
	t.Run("nil ShortDescription does not panic", func(t *testing.T) {
		rule := sarif.ReportingDescriptor{
			ShortDescription: nil,
			FullDescription:  nil,
		}
		assert.NotPanics(t, func() {
			result := getBestDescription(rule)
			assert.Equal(t, "", result)
		})
	})

	t.Run("returns FullDescription Markdown when present", func(t *testing.T) {
		md := "full markdown"
		rule := sarif.ReportingDescriptor{
			FullDescription: &sarif.MultiformatMessageString{Markdown: &md},
		}
		assert.Equal(t, md, getBestDescription(rule))
	})

	t.Run("falls back to ShortDescription when FullDescription absent", func(t *testing.T) {
		text := "short text"
		rule := sarif.ReportingDescriptor{
			ShortDescription: &sarif.MultiformatMessageString{Text: text},
		}
		assert.Equal(t, text, getBestDescription(rule))
	})
}
