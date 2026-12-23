package tests

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/stretchr/testify/assert"
)

// TestDaemonPipelineApplyVEXRulesAppliesExistingRuleToExistingVuln verifies the
// ApplyVEXRules pipeline stage: a VEX rule created after a vuln already existed
// (so scan-time application never saw them together) still gets applied to that
// vuln once the daemon pipeline runs again. There's deliberately no SBOM/VEX
// structure here - if there were, ScanAsset's own scan-time rule application
// would independently apply the same rule and the test wouldn't prove
// ApplyVEXRules specifically did anything.
func TestDaemonPipelineApplyVEXRulesAppliesExistingRuleToExistingVuln(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		org := f.CreateOrg("test-org-apply-vex-rules")
		project := f.CreateProject(org.ID, "test-project-apply-vex-rules")
		asset := f.CreateAsset(project.ID, "test-asset-apply-vex-rules")
		assetVersion := f.CreateAssetVersion(asset.ID, "main", true)

		cve := models.CVE{
			CVE:  "CVE-2025-TEST-APPLY-VEX",
			CVSS: 7.5,
		}
		err := f.DB.Create(&cve).Error
		assert.NoError(t, err)

		artifact := models.Artifact{
			ArtifactName:   "test-artifact",
			AssetVersionID: assetVersion.ID,
			AssetID:        asset.ID,
		}
		err = f.DB.Create(&artifact).Error
		assert.NoError(t, err)

		vulnerability := models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				AssetVersionID:  assetVersion.ID,
				AssetID:         asset.ID,
				State:           dtos.VulnStateOpen,
				LastStateChange: time.Now().Add(-1 * time.Hour),
			},
			AssetVersionName:  assetVersion.Name,
			CVEID:             cve.CVE,
			ComponentPurl:     "pkg:npm/test-package@1.0.0",
			VulnerabilityPath: []string{"pkg:npm/test-package@1.0.0"},
			Artifacts:         []models.Artifact{artifact},
		}
		err = f.DB.Create(&vulnerability).Error
		assert.NoError(t, err)

		rule := models.VEXRule{
			AssetID:     asset.ID,
			CreatedByID: "test-user",
		}
		rule.VexSource = "manual"
		rule.Title = "accept this CVE"
		rule.Justification = "test justification"
		rule.EventType = dtos.EventTypeAccepted
		rule.CELExpression = new(fmt.Sprintf(`vuln.cveId == %q`, cve.CVE))
		rule.EnsureID()
		rule.SetVulnerabilityFromCELExpression()
		err = f.DB.Create(&rule).Error
		assert.NoError(t, err)

		runner := f.CreateDaemonRunner()
		err = runner.RunDaemonPipelineForAsset(context.Background(), asset.ID)
		assert.NoError(t, err)

		updatedVuln, err := f.App.DependencyVulnRepository.Read(context.Background(), nil, vulnerability.ID)
		assert.NoError(t, err)
		assert.Equal(t, dtos.VulnStateAccepted, updatedVuln.State, "vuln should have been accepted by the VEX rule")

		var acceptEvent *models.VulnEvent
		for i := range updatedVuln.Events {
			if updatedVuln.Events[i].Type == dtos.EventTypeAccepted {
				acceptEvent = &updatedVuln.Events[i]
				break
			}
		}
		if assert.NotNil(t, acceptEvent, "should have an accepted event") {
			assert.True(t, acceptEvent.CreatedByVexRule, "accepted event should be attributed to the VEX rule")
			if assert.NotNil(t, acceptEvent.VexRuleID) {
				assert.Equal(t, rule.ID, *acceptEvent.VexRuleID)
			}
		}
	})
}

// TestDaemonPipelineApplyVEXRulesReopensAcceptedVuln verifies the reopen side:
// a reopen-type rule created after a vuln was already accepted still reopens it
// via ApplyVEXRules, without needing a fresh scan.
func TestDaemonPipelineApplyVEXRulesReopensAcceptedVuln(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		org := f.CreateOrg("test-org-apply-vex-rules-reopen")
		project := f.CreateProject(org.ID, "test-project-apply-vex-rules-reopen")
		asset := f.CreateAsset(project.ID, "test-asset-apply-vex-rules-reopen")
		assetVersion := f.CreateAssetVersion(asset.ID, "main", true)

		cve := models.CVE{
			CVE:  "CVE-2025-TEST-APPLY-VEX-REOPEN",
			CVSS: 7.5,
		}
		err := f.DB.Create(&cve).Error
		assert.NoError(t, err)

		artifact := models.Artifact{
			ArtifactName:   "test-artifact-reopen",
			AssetVersionID: assetVersion.ID,
			AssetID:        asset.ID,
		}
		err = f.DB.Create(&artifact).Error
		assert.NoError(t, err)

		vulnerability := models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				AssetVersionID:  assetVersion.ID,
				AssetID:         asset.ID,
				State:           dtos.VulnStateAccepted,
				LastStateChange: time.Now().Add(-1 * time.Hour),
			},
			AssetVersionName:  assetVersion.Name,
			CVEID:             cve.CVE,
			ComponentPurl:     "pkg:npm/test-package-reopen@1.0.0",
			VulnerabilityPath: []string{"pkg:npm/test-package-reopen@1.0.0"},
			Artifacts:         []models.Artifact{artifact},
		}
		err = f.DB.Create(&vulnerability).Error
		assert.NoError(t, err)

		rule := models.VEXRule{
			AssetID:     asset.ID,
			CreatedByID: "test-user",
		}
		rule.VexSource = "manual"
		rule.Title = "reopen this CVE"
		rule.Justification = "test justification"
		rule.EventType = dtos.EventTypeReopened
		rule.CELExpression = new(fmt.Sprintf(`vuln.cveId == %q`, cve.CVE))
		rule.EnsureID()
		rule.SetVulnerabilityFromCELExpression()
		err = f.DB.Create(&rule).Error
		assert.NoError(t, err)

		runner := f.CreateDaemonRunner()
		err = runner.RunDaemonPipelineForAsset(context.Background(), asset.ID)
		assert.NoError(t, err)

		updatedVuln, err := f.App.DependencyVulnRepository.Read(context.Background(), nil, vulnerability.ID)
		assert.NoError(t, err)
		assert.Equal(t, dtos.VulnStateOpen, updatedVuln.State, "vuln should have been reopened by the VEX rule")
	})
}

func TestDaemonPipelineApplyVEXRulesDoesNotDuplicateCommentEvent(t *testing.T) {
	t.Parallel()
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		org := f.CreateOrg("test-org-apply-vex-rules-comment")
		project := f.CreateProject(org.ID, "test-project-apply-vex-rules-comment")
		asset := f.CreateAsset(project.ID, "test-asset-apply-vex-rules-comment")
		assetVersion := f.CreateAssetVersion(asset.ID, "main", true)

		cve := models.CVE{
			CVE:  "CVE-2025-TEST-APPLY-VEX-COMMENT",
			CVSS: 7.5,
		}
		err := f.DB.Create(&cve).Error
		assert.NoError(t, err)

		artifact := models.Artifact{
			ArtifactName:   "test-artifact-comment",
			AssetVersionID: assetVersion.ID,
			AssetID:        asset.ID,
		}
		err = f.DB.Create(&artifact).Error
		assert.NoError(t, err)

		vulnerability := models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				AssetVersionID:  assetVersion.ID,
				AssetID:         asset.ID,
				State:           dtos.VulnStateOpen,
				LastStateChange: time.Now().Add(-1 * time.Hour),
			},
			AssetVersionName:  assetVersion.Name,
			CVEID:             cve.CVE,
			ComponentPurl:     "pkg:npm/test-package-comment@1.0.0",
			VulnerabilityPath: []string{"pkg:npm/test-package-comment@1.0.0"},
			Artifacts:         []models.Artifact{artifact},
		}
		err = f.DB.Create(&vulnerability).Error
		assert.NoError(t, err)

		rule := models.VEXRule{
			AssetID:     asset.ID,
			CreatedByID: "test-user",
		}
		rule.VexSource = "manual"
		rule.Title = "comment on this CVE"
		rule.Justification = "test comment"
		rule.EventType = dtos.EventTypeComment
		rule.CELExpression = new(fmt.Sprintf(`vuln.cveId == %q`, cve.CVE))
		rule.EnsureID()
		rule.SetVulnerabilityFromCELExpression()
		err = f.DB.Create(&rule).Error
		assert.NoError(t, err)

		runner := f.CreateDaemonRunner()
		for range 3 {
			err = runner.RunDaemonPipelineForAsset(context.Background(), asset.ID)
			assert.NoError(t, err)
		}

		var commentEvents int64
		err = f.DB.Model(&models.VulnEvent{}).
			Where("vex_rule_id = ? AND type = ?", rule.ID, dtos.EventTypeComment).
			Count(&commentEvents).Error
		assert.NoError(t, err)
		assert.Equal(t, int64(1), commentEvents, "the same comment should only be written once, not on every daemon run")
	})
}
