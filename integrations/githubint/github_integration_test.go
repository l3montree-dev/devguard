package githubint

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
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
		componentRepository := mocks.NewComponentRepository(t)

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
			componentRepository:      componentRepository,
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

		componentRepository := mocks.NewComponentRepository(t)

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
			componentRepository:      componentRepository,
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

	integration := GithubIntegration{
		githubClientFactory: func(repoID string) (shared.GithubClientFacade, error) {
			return githubClient, nil
		},
		aggregatedVulnRepository: vulnRepository,
		frontendURL:              "http://localhost:3000",
	}

	err := integration.UpdateIssue(context.Background(), models.Org{Slug: "org"}, models.Project{OrganizationID: orgID, Slug: "project"}, models.Asset{
		Model: models.Model{
			ID: assetID,
		},
		Slug:         "asset",
		RepositoryID: new("github:123:owner/repo"),
	}, "main", &vuln, nil)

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

func newFinishInstallationContext(orgID uuid.UUID) shared.Context {
	req := httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"installationId":222,"code":"oauth-code"}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	ctx := echo.New().NewContext(req, httptest.NewRecorder())
	shared.SetOrg(ctx, models.Org{Model: models.Model{ID: orgID}})
	return ctx
}

func userInstallations(installations ...*github.Installation) func(context.Context, string) ([]*github.Installation, error) {
	return func(_ context.Context, code string) ([]*github.Installation, error) {
		if code != "oauth-code" {
			return nil, fmt.Errorf("unexpected code %s", code)
		}
		return installations, nil
	}
}

func TestFinishInstallation(t *testing.T) {
	ownInstallation := &github.Installation{
		ID:         github.Int64(222),
		HTMLURL:    github.String("https://github.com/settings/installations/222"),
		TargetType: github.String("Organization"),
		Account:    &github.User{Login: github.String("acme"), AvatarURL: github.String("https://avatars/acme")},
	}

	t.Run("rejects an installation the user has no access to on github", func(t *testing.T) {
		installationRepository := mocks.NewGithubAppInstallationRepository(t)
		githubIntegration := GithubIntegration{
			githubAppInstallationRepository: installationRepository,
			listUserInstallations:           userInstallations(&github.Installation{ID: github.Int64(333)}),
		}

		err := githubIntegration.FinishInstallation(newFinishInstallationContext(uuid.New()))

		httpErr, ok := err.(*echo.HTTPError)
		assert.True(t, ok)
		assert.Equal(t, 403, httpErr.Code)
		installationRepository.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("rejects an invalid oauth code", func(t *testing.T) {
		githubIntegration := GithubIntegration{
			githubAppInstallationRepository: mocks.NewGithubAppInstallationRepository(t),
			listUserInstallations: func(context.Context, string) ([]*github.Installation, error) {
				return nil, fmt.Errorf("bad_verification_code")
			},
		}

		err := githubIntegration.FinishInstallation(newFinishInstallationContext(uuid.New()))

		httpErr, ok := err.(*echo.HTTPError)
		assert.True(t, ok)
		assert.Equal(t, 400, httpErr.Code)
	})

	t.Run("rejects an installation already bound to another org", func(t *testing.T) {
		foreignOrgID := uuid.New()
		installationRepository := mocks.NewGithubAppInstallationRepository(t)
		installationRepository.On("Read", mock.Anything, mock.Anything, 222).Return(models.GithubAppInstallation{InstallationID: 222, OrgID: &foreignOrgID}, nil).Once()
		githubIntegration := GithubIntegration{
			githubAppInstallationRepository: installationRepository,
			listUserInstallations:           userInstallations(ownInstallation),
		}

		err := githubIntegration.FinishInstallation(newFinishInstallationContext(uuid.New()))

		httpErr, ok := err.(*echo.HTTPError)
		assert.True(t, ok)
		assert.Equal(t, 400, httpErr.Code)
		assert.Equal(t, "could not finish github app installation", httpErr.Message)
	})

	t.Run("binds an existing unbound installation to the org", func(t *testing.T) {
		orgID := uuid.New()
		installationRepository := mocks.NewGithubAppInstallationRepository(t)
		installationRepository.On("Read", mock.Anything, mock.Anything, 222).Return(models.GithubAppInstallation{InstallationID: 222}, nil).Once()
		installationRepository.On("Save", mock.Anything, mock.Anything, mock.MatchedBy(func(i *models.GithubAppInstallation) bool {
			return i.InstallationID == 222 && i.OrgID != nil && *i.OrgID == orgID
		})).Return(nil).Once()
		githubIntegration := GithubIntegration{
			githubAppInstallationRepository: installationRepository,
			listUserInstallations:           userInstallations(ownInstallation),
		}

		assert.NoError(t, githubIntegration.FinishInstallation(newFinishInstallationContext(orgID)))
	})

	t.Run("creates the installation if the webhook did not arrive yet", func(t *testing.T) {
		orgID := uuid.New()
		installationRepository := mocks.NewGithubAppInstallationRepository(t)
		installationRepository.On("Read", mock.Anything, mock.Anything, 222).Return(models.GithubAppInstallation{}, gorm.ErrRecordNotFound).Once()
		installationRepository.On("Save", mock.Anything, mock.Anything, mock.MatchedBy(func(i *models.GithubAppInstallation) bool {
			return i.InstallationID == 222 && i.OrgID != nil && *i.OrgID == orgID && i.TargetLogin == "acme" && i.TargetType == "Organization"
		})).Return(nil).Once()
		githubIntegration := GithubIntegration{
			githubAppInstallationRepository: installationRepository,
			listUserInstallations:           userInstallations(ownInstallation),
		}

		assert.NoError(t, githubIntegration.FinishInstallation(newFinishInstallationContext(orgID)))
	})
}

func newInstallationCreatedWebhookContext(t *testing.T) shared.Context {
	secret := "webhook-secret"
	t.Setenv("GITHUB_WEBHOOK_SECRET", secret)

	payload := []byte(`{"action":"created","installation":{"id":222,"html_url":"https://github.com/settings/installations/222","target_type":"Organization","account":{"login":"acme","avatar_url":"https://avatars/acme"}},"sender":{"id":1}}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)

	req := httptest.NewRequest("POST", "/webhook", bytes.NewReader(payload))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set(github.EventTypeHeader, "installation")
	req.Header.Set(github.SHA256SignatureHeader, "sha256="+hex.EncodeToString(mac.Sum(nil)))
	return echo.New().NewContext(req, httptest.NewRecorder())
}

func TestHandleWebhookInstallationCreated(t *testing.T) {
	t.Run("does not overwrite an installation already bound by FinishInstallation", func(t *testing.T) {
		orgID := uuid.New()
		installationRepository := mocks.NewGithubAppInstallationRepository(t)
		installationRepository.On("Read", mock.Anything, mock.Anything, 222).Return(models.GithubAppInstallation{InstallationID: 222, OrgID: &orgID}, nil).Once()
		githubIntegration := GithubIntegration{githubAppInstallationRepository: installationRepository}

		assert.NoError(t, githubIntegration.HandleWebhook(newInstallationCreatedWebhookContext(t)))
		installationRepository.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("creates an unbound installation if none exists", func(t *testing.T) {
		installationRepository := mocks.NewGithubAppInstallationRepository(t)
		installationRepository.On("Read", mock.Anything, mock.Anything, 222).Return(models.GithubAppInstallation{}, gorm.ErrRecordNotFound).Once()
		installationRepository.On("Save", mock.Anything, mock.Anything, mock.MatchedBy(func(i *models.GithubAppInstallation) bool {
			return i.InstallationID == 222 && i.OrgID == nil && i.TargetLogin == "acme"
		})).Return(nil).Once()
		githubIntegration := GithubIntegration{githubAppInstallationRepository: installationRepository}

		assert.NoError(t, githubIntegration.HandleWebhook(newInstallationCreatedWebhookContext(t)))
	})
}
