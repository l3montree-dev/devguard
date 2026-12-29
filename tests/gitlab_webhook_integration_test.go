package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go"
	"go.uber.org/fx"
)

func TestGitlabWebhookHandleWebhook(t *testing.T) {
	t.Parallel()
	factory, client := NewTestClientFactory(t)

	WithTestAppOptions(t, "../initdb.sql", TestAppOptions{
		SuppressLogs: true,
		ExtraOptions: []fx.Option{
			fx.Decorate(func() shared.GitlabClientFactory {
				return factory
			}),
		},
	}, func(f *TestFixture) {

		// Setup integration using FX-injected repositories and services
		gitlabInt := f.App.GitlabIntegration

		// Setup org, asset, asset version, and vuln
		org, _, asset, _ := f.CreateOrgProjectAssetAndVersion()
		// create a gitlab integration
		integration := models.GitLabIntegration{
			OrgID: org.ID,
		}
		assert.Nil(t, f.DB.Create(&integration).Error)

		// connect the asset to gitlab
		asset.RepositoryID = new("gitlab:" + integration.ID.String() + ":1")
		assert.Nil(t, f.DB.Save(&asset).Error)
		// create a asset version
		assetVersion := models.AssetVersion{
			AssetID:       asset.ID,
			Name:          "1.0.0",
			DefaultBranch: true,
		}
		assert.Nil(t, f.DB.Create(&assetVersion).Error)
		// create the cve
		cve := models.CVE{
			CVE:         "CVE-2222",
			Description: "Test CVE for gitlab webhook",
		}
		assert.Nil(t, f.DB.Create(&cve).Error)
		// add a vulnerability to the asset version
		vuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				AssetVersionID: assetVersion.ID,
				State:          dtos.VulnStateOpen,
				AssetID:        asset.ID,
				TicketID:       new("gitlab:0/123"),
			},
			AssetVersionName: assetVersion.Name,
			CVEID:            "CVE-2222",
		}
		assert.Nil(t, f.DB.Create(&vuln).Error)

		t.Run("should do nothing if the event user is the same as the author of the issue (author HAS to be devguard - we only want to look at devguard tickets - thus event user is devguard)", func(t *testing.T) {
			issueEvent := map[string]any{
				"user": map[string]any{
					"id": 1,
				},
				"object_attributes": map[string]any{
					"author_id": 1,
					"iid":       123,
					"action":    "close",
				},
			}
			b, err := json.Marshal(issueEvent)
			assert.Nil(t, err)

			req := httptest.NewRequest("POST", "/webhook", bytes.NewBuffer(b))
			req.Header.Set("X-Gitlab-Event", "Issue Hook")

			rec := httptest.NewRecorder()
			app := echo.New()
			ctx := app.NewContext(req, rec)

			assert.Nil(t, gitlabInt.HandleWebhook(ctx))
			// expect the vuln to still be open
			vulnFromDB := models.DependencyVuln{}
			assert.Nil(t, f.DB.First(&vulnFromDB, "id = ?", vuln.ID).Error)
			assert.Equal(t, dtos.VulnStateOpen, vulnFromDB.State)
		})

		t.Run("should do nothing, if there is no ticket with the given id", func(t *testing.T) {
			issueEvent := map[string]any{
				"user": map[string]any{
					"id": 1,
				},
				"object_attributes": map[string]any{
					"author_id": 2,
					"iid":       999, // non-existing ticket id
					"action":    "close",
				},
			}
			b, err := json.Marshal(issueEvent)
			assert.Nil(t, err)

			req := httptest.NewRequest("POST", "/webhook", bytes.NewBuffer(b))
			req.Header.Set("X-Gitlab-Event", "Issue Hook")

			rec := httptest.NewRecorder()
			app := echo.New()
			ctx := app.NewContext(req, rec)

			assert.Nil(t, gitlabInt.HandleWebhook(ctx))
		})

		t.Run("should validate the webhook secret token and return an error if it doesnt match", func(t *testing.T) {
			issueEvent := map[string]any{
				"user": map[string]any{
					"id": 1,
				},
				"object_attributes": map[string]any{
					"author_id": 2,
					"iid":       123,
					"action":    "open",
				},
			}
			b, err := json.Marshal(issueEvent)
			assert.Nil(t, err)

			req := httptest.NewRequest("POST", "/webhook", bytes.NewBuffer(b))
			req.Header.Set("X-Gitlab-Event", "Issue Hook")
			req.Header.Set("X-Gitlab-Token", "invalid-token")
			// add an webhook secret to the asset
			asset.WebhookSecret = new(uuid.New())
			f.DB.Save(&asset)

			rec := httptest.NewRecorder()
			app := echo.New()
			ctx := app.NewContext(req, rec)

			err = gitlabInt.HandleWebhook(ctx)
			assert.NotNil(t, err)
			assert.Equal(t, "invalid webhook secret", err.Error())
		})

		t.Run("should close the ticket and set the vuln state to closed", func(t *testing.T) {
			issueEvent := map[string]any{
				"user": map[string]any{
					"id": 1,
				},
				"object_attributes": map[string]any{
					"author_id": 2,
					"iid":       123,
					"action":    "close",
				},
			}
			b, err := json.Marshal(issueEvent)
			assert.Nil(t, err)
			webhookSecret := uuid.New()
			asset.WebhookSecret = &webhookSecret
			assert.Nil(t, f.DB.Save(&asset).Error)

			req := httptest.NewRequest("POST", "/webhook", bytes.NewBuffer(b))
			req.Header.Set("X-Gitlab-Event", "Issue Hook")
			req.Header.Set("X-Gitlab-Token", webhookSecret.String())

			rec := httptest.NewRecorder()
			app := echo.New()
			ctx := app.NewContext(req, rec)

			client.On("EditIssue", mock.Anything, mock.Anything, 123, mock.Anything).Return(nil, nil, nil).Once()
			// expect the gitlab update issue options to have a close and accepted label

			assert.Nil(t, gitlabInt.HandleWebhook(ctx))
			options := client.Calls[0].Arguments.Get(3).(*gitlab.UpdateIssueOptions)

			assert.Equal(t, new("close"), options.StateEvent)
			assert.Equal(t, options.Labels, new(gitlab.LabelOptions([]string{"devguard", "state:accepted", "test-org/test-project/test-asset"})))

			vulnFromDB := models.DependencyVuln{}
			assert.Nil(t, f.DB.First(&vulnFromDB, "id = ?", vuln.ID).Error)
			assert.Equal(t, dtos.VulnStateAccepted, vulnFromDB.State)
		})

		t.Run("should reopen the ticket, if the action is reopen and the vuln isnt open", func(t *testing.T) {
			issueEvent := map[string]any{
				"user": map[string]any{
					"id": 1,
				},
				"object_attributes": map[string]any{
					"author_id": 2,
					"iid":       123,
					"action":    "reopen",
				},
			}
			b, err := json.Marshal(issueEvent)
			assert.Nil(t, err)
			// make sure to close the vuln first
			vuln.State = dtos.VulnStateAccepted
			assert.Nil(t, f.DB.Save(&vuln).Error)

			req := httptest.NewRequest("POST", "/webhook", bytes.NewBuffer(b))
			req.Header.Set("X-Gitlab-Event", "Issue Hook")
			req.Header.Set("X-Gitlab-Token", asset.WebhookSecret.String())

			rec := httptest.NewRecorder()
			app := echo.New()
			ctx := app.NewContext(req, rec)

			client.Calls = nil // reset the calls to the client
			client.ExpectedCalls = nil

			client.On("EditIssue", mock.Anything, mock.Anything, 123, mock.Anything).Return(nil, nil, nil).Once()

			assert.Nil(t, gitlabInt.HandleWebhook(ctx))
			options := client.Calls[0].Arguments.Get(3).(*gitlab.UpdateIssueOptions)

			assert.Equal(t, new("reopen"), options.StateEvent)
			assert.Equal(t, options.Labels, new(gitlab.LabelOptions([]string{"devguard", "state:open", "test-org/test-project/test-asset"})))

			vulnFromDB := models.DependencyVuln{}
			assert.Nil(t, f.DB.First(&vulnFromDB, "id = ?", vuln.ID).Error)
			assert.Equal(t, dtos.VulnStateOpen, vulnFromDB.State)
		})

		t.Run("should not reopen the vulnerability, if the ticket is reopened but the vulnerability is fixed", func(t *testing.T) {
			issueEvent := map[string]any{
				"user": map[string]any{
					"id": 1,
				},
				"object_attributes": map[string]any{
					"author_id": 2,
					"iid":       123,
					"action":    "reopen",
				},
			}
			b, err := json.Marshal(issueEvent)
			assert.Nil(t, err)
			// make sure to close the vuln first
			vuln.State = dtos.VulnStateFixed
			assert.Nil(t, f.DB.Save(&vuln).Error)

			req := httptest.NewRequest("POST", "/webhook", bytes.NewBuffer(b))
			req.Header.Set("X-Gitlab-Event", "Issue Hook")
			req.Header.Set("X-Gitlab-Token", asset.WebhookSecret.String())

			rec := httptest.NewRecorder()
			app := echo.New()
			ctx := app.NewContext(req, rec)

			assert.Nil(t, gitlabInt.HandleWebhook(ctx))

			vulnFromDB := models.DependencyVuln{}
			assert.Nil(t, f.DB.First(&vulnFromDB, "id = ?", vuln.ID).Error)
			assert.Equal(t, dtos.VulnStateFixed, vulnFromDB.State)
		})

		t.Run("should regenerate risk history when vulnerability state changes via comment", func(t *testing.T) {
			// Reset vuln state to open for this test
			vuln.State = dtos.VulnStateOpen
			assert.Nil(t, f.DB.Save(&vuln).Error)

			detected := models.NewDetectedEvent(vuln.ID, dtos.VulnTypeDependencyVuln, "system", false, nil)
			assert.Nil(t, f.DB.Create(&detected).Error)
			artifact := models.Artifact{ArtifactName: "test-artifact", AssetVersionID: assetVersion.ID, AssetID: asset.ID}
			require.NoError(t, f.DB.Create(&artifact).Error)
			detectedInArtifact := models.NewDetectedInArtifactEvent(vuln.ID, dtos.VulnTypeDependencyVuln, "system", artifact.ID, nil)
			require.NoError(t, f.DB.Create(&detectedInArtifact).Error)
			assert.Nil(t, f.App.StatisticsService.RecalculateRiskHistory(context.Background(), nil, asset.ID))

			today := time.Now().UTC()
			historyBefore, err := f.App.StatisticsService.GetArtifactRiskHistory(context.Background(), nil, assetVersion.ID, today, today)
			require.NoError(t, err)
			require.Len(t, historyBefore, 1)
			assert.Equal(t, 1, historyBefore[0].OpenDependencyVulns, "the vuln should be open before processing the comment")

			// Note Hook events have different structure than Issue Hook events according to GitLab documentation
			commentEvent := map[string]any{
				"object_kind":   "note",
				"noteable_type": "Issue", // try uppercase again
				"user": map[string]any{
					"id":       2,
					"username": "testuser",
				},
				"issue": map[string]any{
					"iid": 123,
				},
				"project_id": 0,
				"object_attributes": map[string]any{
					"note":          "/accept This vulnerability is acceptable for our use case",
					"noteable_type": "Issue",
				},
			}
			b, err := json.Marshal(commentEvent)
			assert.Nil(t, err)

			req := httptest.NewRequest("POST", "/webhook", bytes.NewBuffer(b))
			req.Header.Set("X-Gitlab-Event", "Note Hook")
			req.Header.Set("X-Gitlab-Token", asset.WebhookSecret.String())

			rec := httptest.NewRecorder()
			app := echo.New()
			ctx := app.NewContext(req, rec)

			client.Calls = nil // reset the calls to the client
			client.ExpectedCalls = nil

			// Mock the user authorization check - IsProjectMember expects (ctx, projectID, userID, accessLevel)
			client.On("IsProjectMember", mock.Anything, 0, 2, mock.Anything).Return(true, nil).Once()
			client.On("EditIssue", mock.Anything, 0, 123, mock.Anything).Return(nil, nil, nil).Once()

			// Call the webhook handler
			assert.Nil(t, gitlabInt.HandleWebhook(ctx))

			// Verify the vulnerability state changed to accepted
			vulnFromDB := models.DependencyVuln{}
			assert.Nil(t, f.DB.Preload("Artifacts").First(&vulnFromDB, "id = ?", vuln.ID).Error)
			assert.Equal(t, dtos.VulnStateAccepted, vulnFromDB.State)

			// the accepted event enqueues the stats collection, which the test broker runs inline
			historyAfter, err := f.App.StatisticsService.GetArtifactRiskHistory(context.Background(), nil, assetVersion.ID, today, today)
			require.NoError(t, err)
			require.Len(t, historyAfter, 1)
			assert.Equal(t, 0, historyAfter[0].OpenDependencyVulns, "the accepted vuln should not be open anymore")

		})
	})
}
