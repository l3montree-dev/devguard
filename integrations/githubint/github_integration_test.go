package githubint

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-github/v62/github"
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/integrations/commonint"

	"github.com/l3montree-dev/devguard/mocks"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestGithubIntegrationHandleEvent(t *testing.T) {
	t.Run("it should not be possible to call handle event with a context without dependencyVulnID parameter", func(t *testing.T) {

		githubIntegration := GithubIntegration{}

		req := httptest.NewRequest("POST", "/webhook", nil)
		e := echo.New()
		ctx := e.NewContext(req, httptest.NewRecorder())

		shared.SetAsset(ctx, models.Asset{
			RepositoryID: new("github:123"),
		})
		shared.SetAssetVersion(ctx, models.AssetVersion{
			Name: "GenieOderWAHNSINNN",
		})

		err := githubIntegration.HandleEvent(context.Background(), shared.ManualMitigateEvent{
			Ctx: ctx,
		}, nil)

		assert.Error(t, err)
	})

	t.Run("it should return an error, if the dependencyVuln could not be found", func(t *testing.T) {
		dependencyVulnRepository := mocks.NewDependencyVulnRepository(t)
		dependencyVulnRepository.On("Read", mock.Anything, mock.Anything, uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff")).Return(models.DependencyVuln{}, fmt.Errorf("dependencyVuln not found"))

		githubIntegration := GithubIntegration{
			dependencyVulnRepository: dependencyVulnRepository,
		}

		req := httptest.NewRequest("POST", "/webhook", nil)
		e := echo.New()
		ctx := e.NewContext(req, httptest.NewRecorder())
		shared.SetAsset(ctx, models.Asset{
			RepositoryID: new("github:owner:repo/1"),
		})
		shared.SetAssetVersion(ctx, models.AssetVersion{
			Name: "GenieOderWAHNSINNN",
		})
		ctx.SetParamNames("dependencyVulnID", "projectSlug", "orgSlug")
		ctx.SetParamValues("ffffffff-ffff-ffff-ffff-ffffffffffff", "test", "test")

		err := githubIntegration.HandleEvent(context.Background(), shared.ManualMitigateEvent{
			Ctx: ctx,
		}, nil)
		assert.Error(t, err)
	})

	t.Run("it should do nothing, if the asset is NOT connected to a github repository", func(t *testing.T) {
		// since we are not asserting anything on dependencyVulnRepository nor vulnEventRepository nor github client, we can be sure
		// that no methods were called and actually nothing happened
		githubIntegration := GithubIntegration{}

		req := httptest.NewRequest("POST", "/webhook", nil)
		e := echo.New()
		ctx := e.NewContext(req, httptest.NewRecorder())
		shared.SetAsset(ctx, models.Asset{
			RepositoryID: new("gitlab:123"),
		})
		shared.SetAssetVersion(ctx, models.AssetVersion{
			Name: "GenieOderWAHNSINNN",
		})
		shared.SetProject(ctx, models.Project{})
		ctx.SetParamNames("dependencyVulnID", "projectSlug", "orgSlug")
		ctx.SetParamValues("1", "test", "test")

		err := githubIntegration.HandleEvent(context.Background(), shared.ManualMitigateEvent{
			Ctx: ctx,
		}, nil)
		assert.NoError(t, err)
	})

	t.Run("it should return an error if the owner or repo could not be extracted from the repositoryId", func(t *testing.T) {
		dependencyVulnRepository := mocks.NewDependencyVulnRepository(t)
		dependencyVulnRepository.On("Read", mock.Anything, mock.Anything, uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff")).Return(models.DependencyVuln{}, nil)

		githubIntegration := GithubIntegration{
			dependencyVulnRepository: dependencyVulnRepository,
			githubClientFactory: func(repoID string) (shared.GithubClientFacade, error) {
				return mocks.NewGithubClientFacade(t), nil
			},
			frontendURL: "http://localhost:3000",
		}

		// create echo context
		req := httptest.NewRequest("POST", "/webhook", bytes.NewBufferString(`{"comment": "test"}`))
		e := echo.New()
		ctx := e.NewContext(req, httptest.NewRecorder())
		shared.SetAsset(ctx, models.Asset{
			RepositoryID: new("github:1"),
		})
		shared.SetAssetVersion(ctx, models.AssetVersion{
			Name: "GenieOderWAHNSINNN",
		})
		shared.SetOrgSlug(ctx, "test")
		shared.SetProjectSlug(ctx, "test")
		shared.SetAssetSlug(ctx, "test")
		shared.SetProject(ctx, models.Project{})

		ctx.SetParamNames("dependencyVulnID")
		ctx.SetParamValues("ffffffff-ffff-ffff-ffff-ffffffffffff")
		authSession := mocks.NewAuthSession(t)
		authSession.On("GetActorName").Return("abc")

		shared.SetSession(ctx, authSession)

		err := githubIntegration.HandleEvent(context.Background(), shared.ManualMitigateEvent{
			Ctx: ctx,
		}, nil)

		assert.Error(t, err)
	})

	t.Run("it should return error if could not save the dependencyVuln and the VulnEvent", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/webhook", bytes.NewBufferString(`{"comment": "test"}`))
		e := echo.New()
		ctx := e.NewContext(req, httptest.NewRecorder())

		dependencyVulnRepository := mocks.NewDependencyVulnRepository(t)
		aggregatedVulnRepository := mocks.NewVulnRepository(t)
		dependencyVulnRepository.On("Read", mock.Anything, mock.Anything, uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff")).Return(models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				ID: uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff"),
			},
			CVE: &models.CVE{
				Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			},
			CVEID:                 "CVE-2021-1234",
			RiskAssessment:        new(8.5),
			ComponentPurl:         "pkg:github/owner/repo@1.0.0",
			ComponentFixedVersion: new("1.0.1"),
		}, nil)
		aggregatedVulnRepository.On("ApplyAndSave", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(fmt.Errorf("could not save dependencyVuln"))

		githubClientFactory := func(repoID string) (shared.GithubClientFacade, error) {
			facade := mocks.NewGithubClientFacade(t)

			facade.On("CreateIssue", mock.Anything, "repo", "1", mock.Anything).Return(&github.Issue{}, &github.Response{}, nil)
			facade.On("EditIssueLabel", mock.Anything, "repo", "1", "risk:"+"high", &github.Label{
				Description: new("Calculated risk of the vulnerability (based on CVSS, EPSS, and other factors)"),
				Color:       new("FFA500"),
			}).Return(nil, nil, nil)
			facade.On("EditIssueLabel", mock.Anything, "repo", "1", "devguard", &github.Label{
				Description: new("DevGuard"),
				Color:       new("182654"),
			}).Return(nil, nil, nil)
			facade.On("EditIssue", mock.Anything, "repo", "1", 0, &github.IssueRequest{
				State: new("closed"),
			}).Return(nil, nil, fmt.Errorf("could not close issue"))
			facade.On("CreateIssueComment", mock.Anything, "repo", "1", 0, mock.Anything).Return(&github.IssueComment{}, &github.Response{}, nil)
			return facade, nil
		}

		githubIntegration := GithubIntegration{
			dependencyVulnRepository: dependencyVulnRepository,
			githubClientFactory:      githubClientFactory,
			frontendURL:              "http://localhost:3000",
			aggregatedVulnRepository: aggregatedVulnRepository,
		}

		shared.SetAsset(ctx, models.Asset{
			RepositoryID: new("github:owner:repo/1"),
		})
		shared.SetAssetVersion(ctx, models.AssetVersion{
			Name: "GenieOderWAHNSINNN",
		})
		shared.SetOrgSlug(ctx, "test")
		shared.SetProjectSlug(ctx, "test")
		shared.SetAssetSlug(ctx, "test")
		ctx.SetParamNames("dependencyVulnID")
		ctx.SetParamValues("ffffffff-ffff-ffff-ffff-ffffffffffff")

		authSession := mocks.NewAuthSession(t)
		authSession.On("GetActorName").Return("abc")
		shared.SetSession(ctx, authSession)

		err := githubIntegration.HandleEvent(context.Background(), shared.ManualMitigateEvent{
			Ctx: ctx,
		}, nil)
		assert.Error(t, err)
	})

	t.Run("it should save the justification in the VulnEvent after creating a github ticket. Ref: https://github.com/l3montree-dev/devguard/issues/173", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/webhook", bytes.NewBufferString(`{"comment": "that is a justification"}`))
		e := echo.New()
		ctx := e.NewContext(req, httptest.NewRecorder())

		expectDependencyVuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				ID:        uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff"),
				TicketID:  new("github:0"),
				TicketURL: new(""),
			},
			CVE: &models.CVE{
				Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			},
			CVEID:                 "CVE-2021-1234",
			RiskAssessment:        new(8.5),
			ComponentPurl:         "pkg:github/owner/repo@1.0.0",
			ComponentFixedVersion: new("1.0.1"),
		}

		dependencyVulnRepository := mocks.NewDependencyVulnRepository(t)
		aggregatedVulnRepository := mocks.NewVulnRepository(t)
		dependencyVulnRepository.On("Read", mock.Anything, mock.Anything, uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff")).Return(expectDependencyVuln, nil)
		aggregatedVulnRepository.On("ApplyAndSave", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)

		githubClientFactory := func(repoID string) (shared.GithubClientFacade, error) {
			facade := mocks.NewGithubClientFacade(t)

			facade.On("CreateIssue", mock.Anything, "repo", "1", mock.Anything).Return(&github.Issue{}, &github.Response{}, nil)
			facade.On("EditIssueLabel", mock.Anything, "repo", "1", "risk:"+"high", &github.Label{
				Description: new("Calculated risk of the vulnerability (based on CVSS, EPSS, and other factors)"),
				Color:       new("FFA500"),
			}).Return(nil, nil, nil)
			facade.On("EditIssueLabel", mock.Anything, "repo", "1", "devguard", &github.Label{
				Description: new("DevGuard"),
				Color:       new("182654"),
			}).Return(nil, nil, nil)
			facade.On("CreateIssueComment", mock.Anything, "repo", "1", 0, mock.Anything).Return(&github.IssueComment{}, &github.Response{}, nil)
			return facade, nil
		}

		githubIntegration := GithubIntegration{
			dependencyVulnRepository: dependencyVulnRepository,
			githubClientFactory:      githubClientFactory,
			frontendURL:              "http://localhost:3000",
			aggregatedVulnRepository: aggregatedVulnRepository,
		}

		shared.SetAsset(ctx, models.Asset{
			RepositoryID: new("github:owner:repo/1"),
		})
		shared.SetAssetVersion(ctx, models.AssetVersion{
			Name: "GenieOderWAHNSINNN",
		})
		shared.SetOrgSlug(ctx, "test")
		shared.SetProjectSlug(ctx, "test")
		shared.SetAssetSlug(ctx, "test")
		ctx.SetParamNames("dependencyVulnID")
		ctx.SetParamValues("ffffffff-ffff-ffff-ffff-ffffffffffff")

		authSession := mocks.NewAuthSession(t)
		authSession.On("GetActorName").Return("1")
		shared.SetSession(ctx, authSession)

		err := githubIntegration.HandleEvent(context.Background(), shared.ManualMitigateEvent{
			Ctx: ctx,
		}, nil)
		assert.NoError(t, err)
	})

}

func TestGithubIntegrationUpdateIssueUnlinksDeletedGithubIssue(t *testing.T) {
	assetID := uuid.New()
	orgID := uuid.New()
	ticketID := "github:123456789/42"
	ticketURL := "https://github.com/owner/repo/issues/42"
	vuln := models.DependencyVuln{
		Vulnerability: models.Vulnerability{
			ID:        uuid.New(),
			AssetID:   assetID,
			TicketID:  &ticketID,
			TicketURL: &ticketURL,
		},
		AssetVersionName: "main",
		CVE: &models.CVE{
			CVSS:   9.8,
			Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		},
		CVEID:          "CVE-2024-1234",
		ComponentPurl:  "pkg:golang/example.com/repo@1.0.0",
		RiskAssessment: new(9.8),
	}

	githubClient := mocks.NewGithubClientFacade(t)
	githubClient.On("EditIssue", mock.Anything, "owner", "repo", 42, mock.Anything).
		Return(nil, nil, fmt.Errorf("404 Not Found")).Once()

	vulnRepository := mocks.NewVulnRepository(t)
	vulnRepository.On(
		"ApplyAndSave",
		mock.Anything,
		mock.Anything,
		mock.MatchedBy(func(savedVuln models.Vuln) bool {
			return savedVuln.GetTicketID() == nil && savedVuln.GetTicketURL() == nil
		}),
		mock.MatchedBy(func(event *models.VulnEvent) bool {
			return event.Type == dtos.EventTypeFalsePositive
		}),
	).Return(nil).Once()

	assetVersionRepository := mocks.NewAssetVersionRepository(t)
	assetVersionRepository.On("GetAssetVersionsByAssetID", mock.Anything, mock.Anything, mock.Anything).Return([]models.AssetVersion{{DefaultBranch: true}}, nil).Once()

	integration := GithubIntegration{
		githubClientFactory: func(repoID string) (shared.GithubClientFacade, error) {
			return githubClient, nil
		},
		aggregatedVulnRepository: vulnRepository,
		assetVersionRepository:   assetVersionRepository,
		frontendURL:              "http://localhost:3000",
	}

	err := integration.UpdateIssue(context.Background(), models.Org{Slug: "org"}, models.Project{OrganizationID: orgID, Slug: "project"}, models.Asset{
		Model: models.Model{
			ID: assetID,
		},
		Slug:         "asset",
		RepositoryID: new("github:123:owner/repo"),
	}, "main", &vuln, nil, nil)

	assert.NoError(t, err)
	assert.Nil(t, vuln.GetTicketID())
	assert.Nil(t, vuln.GetTicketURL())
}
func TestGithubTicketIdToIdAndNumber(t *testing.T) {
	t.Run("it should return the correct ticket ID and number for a valid input", func(t *testing.T) {
		id := "github:123456789/123"
		ticketID, ticketNumber := githubTicketIDToIDAndNumber(id)

		assert.Equal(t, 123456789, ticketID)
		assert.Equal(t, 123, ticketNumber)
	})

	t.Run("it should return 0, 0 if the input format is invalid (missing slash)", func(t *testing.T) {
		id := "github:123456789"
		ticketID, ticketNumber := githubTicketIDToIDAndNumber(id)

		assert.Equal(t, 0, ticketID)
		assert.Equal(t, 0, ticketNumber)
	})

	t.Run("it should return the correct values, even if the prefix is missing", func(t *testing.T) {
		id := "123456789/123"
		ticketID, ticketNumber := githubTicketIDToIDAndNumber(id)

		assert.Equal(t, 123456789, ticketID)
		assert.Equal(t, 123, ticketNumber)
	})

	t.Run("it should return 0, 0 if the ticket ID is not a valid integer", func(t *testing.T) {
		id := "github:abc/123"
		ticketID, ticketNumber := githubTicketIDToIDAndNumber(id)

		assert.Equal(t, 0, ticketID)
		assert.Equal(t, 0, ticketNumber)
	})

	t.Run("it should return 0, 0 if the ticket number is not a valid integer", func(t *testing.T) {
		id := "github:123456789/abc"
		ticketID, ticketNumber := githubTicketIDToIDAndNumber(id)

		assert.Equal(t, 0, ticketID)
		assert.Equal(t, 0, ticketNumber)
	})

	t.Run("it should return 0, 0 if the input is empty", func(t *testing.T) {
		id := ""
		ticketID, ticketNumber := githubTicketIDToIDAndNumber(id)

		assert.Equal(t, 0, ticketID)
		assert.Equal(t, 0, ticketNumber)
	})
}
func TestGetLabels(t *testing.T) {
	t.Run("it should return labels with devguard and risk severity", func(t *testing.T) {
		vuln := &models.DependencyVuln{
			RiskAssessment: new(8.0),
			CVE: &models.CVE{
				CVSS: 8.0,
			},
		}

		labels := commonint.GetLabels(vuln, "org1", "project1", "asset1")

		assert.Contains(t, labels, "devguard")
		assert.Contains(t, labels, "risk:high")
		assert.Contains(t, labels, "state:unknown")
		assert.Contains(t, labels, "org1/project1/asset1")
	})

	t.Run("it should include state label if dependency vuln has a state", func(t *testing.T) {
		vuln := &models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				State: dtos.VulnStateAccepted,
			},
			RiskAssessment: new(5.0),
			CVE: &models.CVE{
				CVSS: 5.0,
			},
		}

		labels := commonint.GetLabels(vuln, "org1", "project1", "asset1")

		assert.Contains(t, labels, "state:accepted")
		assert.Contains(t, labels, "risk:medium")
		assert.Contains(t, labels, "org1/project1/asset1")
	})

	t.Run("it should include cvss-severity label for DependencyVuln", func(t *testing.T) {
		vuln := &models.DependencyVuln{
			CVE: &models.CVE{
				CVSS: 9.8,
			},
		}
		vuln.RiskAssessment = new(9.8)

		labels := commonint.GetLabels(vuln, "org1", "project1", "asset1")

		assert.Contains(t, labels, "cvss-severity:critical")
		assert.Contains(t, labels, "risk:critical")
		assert.Contains(t, labels, "org1/project1/asset1")
	})

	t.Run("it should handle nil CVE gracefully for DependencyVuln", func(t *testing.T) {
		vuln := &models.DependencyVuln{}
		vuln.RiskAssessment = new(4.0)

		labels := commonint.GetLabels(vuln, "org2", "project2", "asset2")

		assert.Contains(t, labels, "risk:medium")
		assert.Contains(t, labels, "org2/project2/asset2")

		assert.Contains(t, labels, "risk:medium")

	})

	t.Run("it should not include risk:none labels", func(t *testing.T) {
		vuln := &models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				State: dtos.VulnStateFalsePositive,
			},
			CVE: &models.CVE{
				CVSS: 0.0,
			},
		}
		vuln.RiskAssessment = new(0.0)

		labels := commonint.GetLabels(vuln, "orgSlug", "projectSlug", "assetSlug")

		assert.Contains(t, labels, "state:false-positive")
		assert.Contains(t, labels, "orgSlug/projectSlug/assetSlug")
	})
}

func TestIsGithubUserAuthorized(t *testing.T) {
	t.Run("If the provided user is a member of the project we want to return true", func(t *testing.T) {
		event := github.IssueCommentEvent{
			Repo:   &github.Repository{Owner: &github.User{Login: new("l3monMan")}, Name: new("l3monRepo")},
			Sender: &github.User{ID: new(int64(484662))},
		}
		client := mocks.NewGithubClientFacade(t)
		client.On("IsCollaboratorInRepository", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(true, nil)
		isAuthorized, err := isGithubUserAuthorized(context.Background(), &event, client)
		assert.Nil(t, err)
		assert.True(t, isAuthorized)
	})
	t.Run("If the provided user is not a member of the project we want to return false", func(t *testing.T) {
		event := github.IssueCommentEvent{
			Repo:   &github.Repository{Owner: &github.User{Login: new("l3monMan")}, Name: new("l3monRepo")},
			Sender: &github.User{ID: new(int64(484662))},
		}
		client := mocks.NewGithubClientFacade(t)
		client.On("IsCollaboratorInRepository", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(false, nil)
		isAuthorized, err := isGithubUserAuthorized(context.Background(), &event, client)
		assert.Nil(t, err)
		assert.False(t, isAuthorized)
	})
	t.Run("If the participation check of the user in the project runs into an error we also want to return that error", func(t *testing.T) {
		event := github.IssueCommentEvent{
			Repo:   &github.Repository{Owner: &github.User{Login: new("l3monMan")}, Name: new("l3monRepo")},
			Sender: &github.User{ID: new(int64(484662))},
		}
		client := mocks.NewGithubClientFacade(t)
		client.On("IsCollaboratorInRepository", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(false, fmt.Errorf("the github api was blown into pieces"))
		isAuthorized, err := isGithubUserAuthorized(context.Background(), &event, client)
		assert.Equal(t, "the github api was blown into pieces", err.Error())
		assert.False(t, isAuthorized)
	})
	t.Run("If the provided user is nil we want to abort", func(t *testing.T) {
		event := github.IssueCommentEvent{
			Repo: &github.Repository{Owner: &github.User{Login: new("l3monMan")}, Name: new("l3monRepo")},
		}
		client := mocks.NewGithubClientFacade(t)
		isAuthorized, err := isGithubUserAuthorized(context.Background(), &event, client)
		assert.Equal(t, "missing event data, could not resolve if user is authorized", err.Error())
		assert.False(t, isAuthorized)
	})
	t.Run("If the provided repo is nil we want to abort", func(t *testing.T) {
		event := github.IssueCommentEvent{
			Sender: &github.User{ID: new(int64(484662))},
		}
		client := mocks.NewGithubClientFacade(t)
		isAuthorized, err := isGithubUserAuthorized(context.Background(), &event, client)
		assert.Equal(t, "missing event data, could not resolve if user is authorized", err.Error())
		assert.False(t, isAuthorized)
	})
	t.Run("If the provided owner is nil we want to abort", func(t *testing.T) {
		event := github.IssueCommentEvent{
			Repo:   &github.Repository{},
			Sender: &github.User{ID: new(int64(484662))},
		}
		client := mocks.NewGithubClientFacade(t)
		isAuthorized, err := isGithubUserAuthorized(context.Background(), &event, client)
		assert.Equal(t, "missing event data, could not resolve if user is authorized", err.Error())
		assert.False(t, isAuthorized)
	})
	t.Run("If the passed event is nil we also want to abort", func(t *testing.T) {
		isAuthorized, err := isGithubUserAuthorized(context.Background(), nil, nil)
		assert.Equal(t, "missing event data, could not resolve if user is authorized", err.Error())
		assert.False(t, isAuthorized)
	})
}

func TestFinishInstallation(t *testing.T) {
	orgID := uuid.New()
	ownInstallation := &github.Installation{
		ID:         new(int64(222)),
		HTMLURL:    new("https://github.com/settings/installations/222"),
		TargetType: new("Organization"),
		Account:    &github.User{Login: new("acme"), AvatarURL: new("https://avatars/acme")},
	}

	cases := []struct {
		name          string
		installations []*github.Installation
		listErr       error
		bound         *bool // nil: Bind must not be called
		wantCode      int   // 0: success
	}{
		{name: "rejects an invalid oauth code", listErr: fmt.Errorf("bad_verification_code"), wantCode: 400},
		{name: "rejects an installation the user has no access to on github", installations: []*github.Installation{{ID: new(int64(333))}}, wantCode: 403},
		{name: "rejects an installation bound to another org", installations: []*github.Installation{ownInstallation}, bound: new(false), wantCode: 409},
		{name: "binds an installation the user has access to", installations: []*github.Installation{ownInstallation}, bound: new(true)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			installationRepository := mocks.NewGithubAppInstallationRepository(t)
			if tc.bound != nil {
				installationRepository.On("Bind", mock.Anything, mock.Anything, mock.MatchedBy(func(i *models.GithubAppInstallation) bool {
					return i.InstallationID == 222 && *i.OrgID == orgID && i.TargetLogin == "acme"
				})).Return(*tc.bound, nil).Once()
			}
			githubIntegration := GithubIntegration{
				githubAppInstallationRepository: installationRepository,
				listUserInstallations: func(_ context.Context, code string) (string, []*github.Installation, error) {
					assert.Equal(t, "oauth-code", code)
					return "octocat", tc.installations, tc.listErr
				},
			}

			req := httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"installationId":222,"code":"oauth-code"}`))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			ctx := echo.New().NewContext(req, httptest.NewRecorder())
			shared.SetOrg(ctx, models.Org{Model: models.Model{ID: orgID}})
			session := mocks.NewAuthSession(t)
			session.On("GetActorID").Return("user-1")
			session.On("GetSessionActorType").Return(shared.SessionActorUser)
			shared.SetSession(ctx, session)

			err := githubIntegration.FinishInstallation(ctx)

			if tc.wantCode == 0 {
				assert.NoError(t, err)
				return
			}
			var httpErr *echo.HTTPError
			require.ErrorAs(t, err, &httpErr)
			assert.Equal(t, tc.wantCode, httpErr.Code)
		})
	}
}

func TestHandleWebhookRejectsUnsignedRequests(t *testing.T) {
	const secret = "webhook-secret"
	payload := []byte(`{"action":"deleted","installation":{"id":222},"sender":{"id":1}}`)
	sign := func(key string) string {
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write(payload)
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	cases := []struct {
		name       string
		secret     string
		signature  string
		wantDelete bool
	}{
		{name: "rejects an unsigned request if no secret is configured"},
		{name: "rejects an unsigned request", secret: secret},
		{name: "rejects a request signed with another secret", secret: secret, signature: sign("attacker")},
		{name: "deletes the installation for a correctly signed request", secret: secret, signature: sign(secret), wantDelete: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GITHUB_WEBHOOK_SECRET", tc.secret)
			var logs bytes.Buffer
			defaultLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(defaultLogger) })

			// strict mocks: any repository call without an expectation fails the test
			installationRepository := mocks.NewGithubAppInstallationRepository(t)
			assetRepository := mocks.NewAssetRepository(t)
			if tc.wantDelete {
				assetRepository.EXPECT().Transaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(tx shared.DB) error) error { return fn(nil) })
				installationRepository.On("Delete", mock.Anything, mock.Anything, 222).Return(nil).Once()
				assetRepository.EXPECT().RemoveRepositoryConnectionByPrefix(mock.Anything, mock.Anything, "github:222:").Return(nil)
			}
			githubIntegration := GithubIntegration{githubAppInstallationRepository: installationRepository, assetRepository: assetRepository}

			req := httptest.NewRequest("POST", "/webhook", bytes.NewReader(payload))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			req.Header.Set(github.EventTypeHeader, "installation")
			if tc.signature != "" {
				req.Header.Set(github.SHA256SignatureHeader, tc.signature)
			}

			assert.NoError(t, githubIntegration.HandleWebhook(echo.New().NewContext(req, httptest.NewRecorder())))
			assert.Equal(t, !tc.wantDelete, strings.Contains(logs.String(), "rejected github webhook"))
		})
	}

	t.Run("ignores webhooks of other providers", func(t *testing.T) {
		ctx := echo.New().NewContext(httptest.NewRequest("POST", "/webhook", nil), httptest.NewRecorder())
		assert.False(t, (&GithubIntegration{}).WantsToHandleWebhook(ctx))
	})
}

func TestDeleteInstallation(t *testing.T) {
	orgID := uuid.New()
	otherOrgID := uuid.New()

	cases := []struct {
		name         string
		param        string
		installation models.GithubAppInstallation
		readErr      error
		exists       bool
		existsErr    error
		wantDelete   bool
		wantCode     int // 0: success
	}{
		{name: "rejects a malformed installation id", param: "abc", wantCode: 400},
		{name: "answers 404 for an unknown installation", param: "222", readErr: gorm.ErrRecordNotFound, wantCode: 404},
		{name: "answers 404 for an installation of another org", param: "222", installation: models.GithubAppInstallation{InstallationID: 222, OrgID: &otherOrgID}, wantCode: 404},
		{name: "answers 404 for an installation bound to no org", param: "222", installation: models.GithubAppInstallation{InstallationID: 222}, wantCode: 404},
		{name: "refuses an installation which still exists on github", param: "222", installation: models.GithubAppInstallation{InstallationID: 222, OrgID: &orgID}, exists: true, wantCode: 409},
		{name: "refuses if github can not be asked", param: "222", installation: models.GithubAppInstallation{InstallationID: 222, OrgID: &orgID}, existsErr: fmt.Errorf("timeout"), wantCode: 502},
		{name: "deletes a dead installation and its repository connections", param: "222", installation: models.GithubAppInstallation{InstallationID: 222, OrgID: &orgID}, wantDelete: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// strict mocks: any repository call without an expectation fails the test
			installationRepository := mocks.NewGithubAppInstallationRepository(t)
			assetRepository := mocks.NewAssetRepository(t)
			if tc.param == "222" {
				installationRepository.On("Read", mock.Anything, mock.Anything, 222).Return(tc.installation, tc.readErr).Once()
			}
			if tc.wantDelete {
				assetRepository.EXPECT().Transaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(tx shared.DB) error) error { return fn(nil) })
				installationRepository.On("Delete", mock.Anything, mock.Anything, 222).Return(nil).Once()
				assetRepository.On("RemoveRepositoryConnectionByPrefix", mock.Anything, mock.Anything, "github:222:").Return(nil).Once()
			}
			githubIntegration := GithubIntegration{
				githubAppInstallationRepository: installationRepository,
				assetRepository:                 assetRepository,
				installationExists: func(_ context.Context, id int) (bool, error) {
					assert.Equal(t, 222, id)
					return tc.exists, tc.existsErr
				},
			}

			ctx := echo.New().NewContext(httptest.NewRequest("DELETE", "/", nil), httptest.NewRecorder())
			ctx.SetParamNames("github_installation_id")
			ctx.SetParamValues(tc.param)
			shared.SetOrg(ctx, models.Org{Model: models.Model{ID: orgID}})

			err := githubIntegration.DeleteInstallation(ctx)

			if tc.wantCode == 0 {
				assert.NoError(t, err)
				return
			}
			var httpErr *echo.HTTPError
			require.ErrorAs(t, err, &httpErr)
			assert.Equal(t, tc.wantCode, httpErr.Code)
		})
	}
}
