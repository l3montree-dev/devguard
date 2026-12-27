// Copyright (C) 2024 Tim Bastin, l3montree GmbH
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

package githubint

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"strconv"
	"strings"
	"time"

	"github.com/google/go-github/v62/github"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/integrations/commonint"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/statemachine"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/l3montree-dev/devguard/vulndb"
	"github.com/labstack/echo/v4"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

var githubTracer = otel.Tracer("devguard/integrations/github")

type githubRepository struct {
	*github.Repository
	GithubAppInstallationID int `json:"githubAppInstallationId"`
}

func (githubIntegration githubRepository) toRepository() dtos.GitRepository {
	var image string
	if githubIntegration.Organization != nil && githubIntegration.Organization.AvatarURL != nil {
		image = utils.SafeDereference(githubIntegration.Organization.AvatarURL)
	} else if githubIntegration.Owner != nil && githubIntegration.Owner.AvatarURL != nil {
		image = utils.SafeDereference(githubIntegration.Owner.AvatarURL)
	}
	return dtos.GitRepository{
		ID:          fmt.Sprintf("github:%d:%s", githubIntegration.GithubAppInstallationID, utils.SafeDereference(githubIntegration.FullName)),
		Label:       utils.SafeDereference(githubIntegration.FullName),
		Image:       image,
		Description: utils.SafeDereference(githubIntegration.Description),
	}
}

type GithubIntegration struct {
	githubAppInstallationRepository shared.GithubAppInstallationRepository
	externalUserRepository          shared.ExternalUserRepository
	dependencyVulnRepository        shared.DependencyVulnRepository
	firstPartyVulnRepository        shared.FirstPartyVulnRepository
	vulnEventRepository             shared.VulnEventRepository
	aggregatedVulnRepository        shared.VulnRepository
	frontendURL                     string
	assetRepository                 shared.AssetRepository
	assetVersionRepository          shared.AssetVersionRepository
	licenseRiskRepository           shared.LicenseRiskRepository

	orgRepository         shared.OrganizationRepository
	projectRepository     shared.ProjectRepository
	githubClientFactory   func(repoID string) (shared.GithubClientFacade, error)
	listUserInstallations func(ctx context.Context, code string) (string, []*github.Installation, error)
	installationExists    func(ctx context.Context, installationID int) (bool, error)
	broker                events.Broker
	utils.FireAndForgetSynchronizer
}

var _ shared.ThirdPartyIntegration = &GithubIntegration{}

var ErrNoGithubAppInstallation = fmt.Errorf("no github app installations found")

func NewGithubIntegration(
	githubAppInstallationRepository shared.GithubAppInstallationRepository,
	externalUserRepository shared.ExternalUserRepository,
	dependencyVulnRepository shared.DependencyVulnRepository,
	firstPartyVulnRepository shared.FirstPartyVulnRepository,
	vulnEventRepository shared.VulnEventRepository,
	aggregatedVulnRepository shared.VulnRepository,
	assetRepository shared.AssetRepository,
	assetVersionRepository shared.AssetVersionRepository,
	licenseRiskRepository shared.LicenseRiskRepository,
	orgRepository shared.OrganizationRepository,
	projectRepository shared.ProjectRepository,
	broker events.Broker,
	synchronizer utils.FireAndForgetSynchronizer) *GithubIntegration {

	frontendURL := os.Getenv("FRONTEND_URL")
	if frontendURL == "" {
		panic("FRONTEND_URL is not set")
	}
	if os.Getenv("GITHUB_WEBHOOK_SECRET") == "" {
		slog.Warn("GITHUB_WEBHOOK_SECRET is not set, all GitHub webhooks are rejected")
	}

	return &GithubIntegration{
		githubAppInstallationRepository: githubAppInstallationRepository,
		externalUserRepository:          externalUserRepository,
		aggregatedVulnRepository:        aggregatedVulnRepository,
		dependencyVulnRepository:        dependencyVulnRepository,
		firstPartyVulnRepository:        firstPartyVulnRepository,
		vulnEventRepository:             vulnEventRepository,
		frontendURL:                     frontendURL,
		assetRepository:                 assetRepository,
		assetVersionRepository:          assetVersionRepository,
		projectRepository:               projectRepository,
		orgRepository:                   orgRepository,
		licenseRiskRepository:           licenseRiskRepository,
		broker:                          broker,
		FireAndForgetSynchronizer:       synchronizer,

		githubClientFactory: func(repoID string) (shared.GithubClientFacade, error) {
			return NewGithubClient(InstallationIDFromRepositoryID(repoID))
		},
		listUserInstallations: listUserInstallations,
		installationExists:    installationExists,
	}
}

func (githubIntegration *GithubIntegration) CreateLabels(ctx context.Context, asset models.Asset) error {
	return nil
}

func (githubIntegration *GithubIntegration) GetID() shared.IntegrationID {
	return shared.GitHubIntegrationID
}

func (githubIntegration *GithubIntegration) ListProjects(ctx context.Context, userID string, providerID string, groupID string) ([]models.Asset, []shared.Role, error) {
	// currently not supported.
	return nil, nil, nil
}

func (githubIntegration *GithubIntegration) ListGroups(ctx context.Context, userID string, providerID string) ([]models.Project, []shared.Role, error) {
	return nil, nil, fmt.Errorf("not implemented")
}

func (githubIntegration *GithubIntegration) ListOrgs(ctx shared.Context) ([]models.Org, error) {
	// currently not supported.
	return nil, fmt.Errorf("not implemented")
}

func (githubIntegration *GithubIntegration) HasAccessToExternalEntityProvider(ctx shared.Context, externalEntityProviderID string) (bool, error) {
	return false, nil
}

func (githubIntegration *GithubIntegration) GetRoleInGroup(ctx context.Context, userID string, providerID string, groupID string) (shared.Role, error) {
	// currently not supported.
	return shared.RoleGuest, fmt.Errorf("not implemented")
}

func (githubIntegration *GithubIntegration) GetRoleInProject(ctx context.Context, userID string, providerID string, projectID string) (shared.Role, error) {
	// currently not supported.
	return shared.RoleGuest, fmt.Errorf("not implemented")
}

func (githubIntegration *GithubIntegration) GetOrg(ctx context.Context, userID string, providerID string, groupID string) (models.Org, error) {
	// currently not supported.
	return models.Org{}, fmt.Errorf("not implemented")
}

func (githubIntegration *GithubIntegration) getExcessIIDs(ctx context.Context, asset models.Asset, vulnsWithTickets []models.DependencyVuln) (client shared.GithubClientFacade, owner string, repo string, excessNumbers []int, err error) {
	repoID := utils.SafeDereference(asset.RepositoryID)
	if !strings.HasPrefix(repoID, "github:") {
		return nil, "", "", nil, nil
	}

	owner, repo, err = ownerAndRepoFromRepositoryID(repoID)
	if err != nil {
		return client, owner, repo, nil, err
	}

	client, err = githubIntegration.githubClientFactory(repoID)
	if err != nil {
		return client, owner, repo, nil, err
	}

	depVulnNumbers := make([]int, 0, len(vulnsWithTickets))
	for _, vuln := range vulnsWithTickets {
		if vuln.TicketID == nil {
			continue
		}
		_, number := githubTicketIDToIDAndNumber(*vuln.TicketID)
		if number == 0 {
			continue
		}
		depVulnNumbers = append(depVulnNumbers, number)
	}

	orgSlug, projectSlug, assetSlug, err := githubIntegration.assetRepository.GetOrgProjectAssetSlugsByAssetID(ctx, nil, asset.ID)
	if err != nil {
		slog.Error("failed to get vuln slugs for asset", "err", err, "assetID", asset.ID)
		return client, owner, repo, nil, err
	}
	slugLabels := commonint.SlugLabel(orgSlug, projectSlug, assetSlug)
	opts := &github.IssueListByRepoOptions{
		State:       "open",
		Labels:      []string{"devguard", slugLabels},
		ListOptions: github.ListOptions{PerPage: 100},
	}
	githubNumbers := make([]int, 0)
	for {
		issues, resp, listErr := client.ListIssues(ctx, owner, repo, opts)
		if listErr != nil {
			return client, owner, repo, nil, listErr
		}
		for _, issue := range issues {
			if issue.IsPullRequest() {
				continue
			}
			githubNumbers = append(githubNumbers, issue.GetNumber())
		}
		if resp == nil || resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}

	comparison := utils.CompareSlices(depVulnNumbers, githubNumbers, func(number int) int { return number })
	return client, owner, repo, comparison.OnlyInB, nil
}

func (githubIntegration *GithubIntegration) CompareIssueStatesAndResolveDifferences(ctx context.Context, asset models.Asset, vulnsWithTickets []models.DependencyVuln) error {
	client, owner, repo, excessNumbers, err := githubIntegration.getExcessIIDs(ctx, asset, vulnsWithTickets)
	if err != nil {
		if errors.Is(err, commonint.ErrNotConnected) {
			return nil
		}
		slog.Error("failed to get github client based on asset", "err", err, "asset", asset)
		return err
	}
	issueRequest := github.IssueRequest{
		State: new("closed"),
	}
	amountClosed := 0
	closedURLs := make([]string, 0, len(excessNumbers))
	for _, number := range excessNumbers {
		updated, _, err := client.EditIssue(ctx, owner, repo, number, &issueRequest)
		if err != nil {
			slog.Error("could not close excess github issue", "number", number, "assetID", asset.ID)
			continue
		}
		amountClosed++
		if updated != nil {
			closedURLs = append(closedURLs, updated.GetHTMLURL())
		}
	}

	if amountClosed > 0 {
		slog.Info("closed excess github tickets", "assetID", asset.ID, "count", amountClosed, "tickets", closedURLs)
	}
	return nil
}

func (githubIntegration *GithubIntegration) GetExcessTicketIDs(ctx context.Context, asset models.Asset, vulnsWithTickets []models.DependencyVuln) ([]string, error) {
	_, _, _, excessNumbers, err := githubIntegration.getExcessIIDs(ctx, asset, vulnsWithTickets)
	if err != nil {
		if errors.Is(err, commonint.ErrNotConnected) {
			return nil, nil
		}
		return nil, err
	}
	ids := make([]string, len(excessNumbers))
	for i, number := range excessNumbers {
		ids[i] = strconv.Itoa(number)
	}
	return ids, nil
}

func (githubIntegration *GithubIntegration) ListRepositories(ctx shared.Context) ([]dtos.GitRepository, error) {
	if !shared.HasOrganization(ctx) {
		// github integration is connected to an organization not a user
		// thus we NEED an organization for this
		return []dtos.GitRepository{}, nil
	}

	organization := shared.GetOrg(ctx)

	repos := []dtos.GitRepository{}
	// check if a github integration exists on that org
	if organization.GithubAppInstallations != nil {
		// get the github integration
		githubClient, err := newGithubBatchClient(organization.GithubAppInstallations)
		if err != nil {
			return nil, err
		}

		// get the repositories
		r, err := githubClient.ListRepositories(ctx.Request().Context(), ctx.QueryParam("search"))
		if err != nil {
			return nil, err
		}

		repos = append(repos, utils.Map(r, func(repo githubRepository) dtos.GitRepository {
			return repo.toRepository()
		})...)
		return repos, nil
	}

	return []dtos.GitRepository{}, nil
}

func (githubIntegration *GithubIntegration) WantsToHandleWebhook(ctx shared.Context) bool {
	return strings.TrimSpace(ctx.Request().Header.Get(github.EventTypeHeader)) != ""
}

func (githubIntegration *GithubIntegration) HandleWebhook(ctx shared.Context) error {
	req := ctx.Request()
	reqCtx := req.Context()
	// go-github skips the signature check for an empty secret - never accept unsigned events
	secret := os.Getenv("GITHUB_WEBHOOK_SECRET")
	if secret == "" {
		slog.Warn("rejected github webhook, GITHUB_WEBHOOK_SECRET is not set", "event", github.WebHookType(req))
		return nil
	}
	payload, err := github.ValidatePayload(req, []byte(secret))
	if err != nil {
		slog.Warn("rejected github webhook with invalid signature", "event", github.WebHookType(req), "err", err)
		return nil
	}

	event, err := github.ParseWebHook(github.WebHookType(req), payload)
	if err != nil {
		return nil
	}
	var vuln models.Vuln

	userAgent := req.UserAgent()

	switch event := event.(type) {
	case *github.IssuesEvent:
		if event.Sender.GetType() == "Bot" {
			return nil
		}
		// check if the issue is a devguard issue
		issueNumber := event.Issue.GetNumber()
		issueID := event.Issue.GetID()

		// look for a vuln with such a github ticket id
		vuln, err := githubIntegration.aggregatedVulnRepository.FindByTicketID(reqCtx, nil, fmt.Sprintf("github:%d/%d", issueID, issueNumber))
		if err != nil {
			slog.Debug("could not find vuln by ticket id", "err", err, "ticketID", fmt.Sprintf("github:%d/%d", issueID, issueNumber))
			return nil
		}
		action := *event.Action

		// make sure to save the user - it might be a new user or it might have new values defined.
		// we do not care about any error - and we want speed, thus do it on a goroutine
		githubIntegration.FireAndForget(func() {
			org, err := githubIntegration.aggregatedVulnRepository.GetOrgFromVuln(reqCtx, nil, vuln)
			if err != nil {
				slog.Error("could not get org from vuln id", "err", err)
				return
			}
			// save the user in the database
			user := models.ExternalUser{
				ID:        fmt.Sprintf("github:%d", event.Issue.User.GetID()),
				Username:  event.Sender.GetLogin(),
				AvatarURL: *event.Sender.AvatarURL,
			}

			err = githubIntegration.externalUserRepository.Save(reqCtx, nil, &user)
			if err != nil {
				slog.Error("could not save github user", "err", err)
				return
			}

			if err = githubIntegration.externalUserRepository.GetDB(reqCtx, nil).Model(&user).Association("Organizations").Append([]models.Org{org}); err != nil {
				slog.Error("could not append user to organization", "err", err)
			}
		})

		switch action {
		case "closed":
			vulnEvent := models.NewAcceptedEvent(vuln.GetID(), vuln.GetType(), fmt.Sprintf("github:%d", event.Sender.GetID()), fmt.Sprintf("This Vulnerability is marked as accepted by %s, due to closing of the github ticket.", event.Sender.GetLogin()), false, &userAgent)

			err := githubIntegration.aggregatedVulnRepository.ApplyAndSave(reqCtx, nil, vuln, &vulnEvent)
			if err != nil {
				slog.Error("could not save vuln and event", "err", err)
			}
			events.NotifyVulnEventCreated(reqCtx, githubIntegration.broker, vuln.GetAssetID(), vulnEvent.Type)

		case "reopened":
			vulnEvent := models.NewReopenedEvent(vuln.GetID(), vuln.GetType(), fmt.Sprintf("github:%d", event.Sender.GetID()), fmt.Sprintf("This Vulnerability is reopened by %s", event.Sender.GetLogin()), false, &userAgent)

			err := githubIntegration.aggregatedVulnRepository.ApplyAndSave(reqCtx, nil, vuln, &vulnEvent)
			if err != nil {
				slog.Error("could not save vuln and event", "err", err)
			}
			events.NotifyVulnEventCreated(reqCtx, githubIntegration.broker, vuln.GetAssetID(), vulnEvent.Type)

		case "deleted":
			vulnEvent := models.NewFalsePositiveEvent(vuln.GetID(), vuln.GetType(), fmt.Sprintf("github:%d", event.Sender.GetID()), fmt.Sprintf("This Vulnerability is marked as a false positive by %s, due to the deletion of the github ticket.", event.Sender.GetLogin()), dtos.VulnerableCodeNotInExecutePath, false, &userAgent)
			// clear ticketID and ticketURL to mark them as deleted
			vuln.ClearTicketID()
			vuln.ClearTicketURL()
			err := githubIntegration.aggregatedVulnRepository.ApplyAndSave(reqCtx, nil, vuln, &vulnEvent)
			if err != nil {
				slog.Error("could not save vuln and event", "err", err)
			}
			events.NotifyVulnEventCreated(reqCtx, githubIntegration.broker, vuln.GetAssetID(), vulnEvent.Type)
		}
	case *github.IssueCommentEvent:
		// check if the issue is a devguard issues
		issueNumber := event.Issue.GetNumber()
		issueID := event.Issue.GetID()
		// check if the user is a bot - we do not want to handle bot comments
		if event.Comment.User.GetType() == "Bot" {
			return nil
		}
		// look for a vuln with such a github ticket id
		vuln, err = githubIntegration.aggregatedVulnRepository.FindByTicketID(reqCtx, nil, fmt.Sprintf("github:%d/%d", issueID, issueNumber))
		if err != nil {
			slog.Debug("could not find vuln by ticket id", "err", err, "ticketID", fmt.Sprintf("github:%d/%d", issueID, issueNumber))
			return nil
		}

		// get the asset
		assetVersion, err := githubIntegration.assetVersionRepository.Read(reqCtx, nil, vuln.GetAssetVersionID())
		if err != nil {
			slog.Error("could not read asset version", "err", err)
			return err
		}

		asset, err := githubIntegration.assetRepository.Read(reqCtx, nil, assetVersion.AssetID)
		if err != nil {
			slog.Error("could not read asset", "err", err)
			return err
		}

		client, err := githubIntegration.githubClientFactory(utils.SafeDereference(asset.RepositoryID))
		if err != nil {
			slog.Error("could not create github client", "err", err)
			return err
		}

		isAuthorized, err := isGithubUserAuthorized(ctx.Request().Context(), event, client)
		if err != nil {
			return err
		}
		if !isAuthorized {
			slog.Info("user not authorized for commands")
			return ctx.JSON(200, "ok")
		}
		linkedCtx := trace.ContextWithSpan(context.Background(), trace.SpanFromContext(reqCtx))

		// make sure to save the user - it might be a new user or it might have new values defined.
		// we do not care about any error - and we want speed, thus do it on a goroutine
		githubIntegration.FireAndForget(func() {
			org, err := githubIntegration.aggregatedVulnRepository.GetOrgFromVuln(reqCtx, nil, vuln)
			if err != nil {
				slog.Error("could not get org from vuln id", "err", err)
				return
			}
			// save the user in the database
			user := models.ExternalUser{
				ID:        fmt.Sprintf("github:%d", event.Comment.User.GetID()),
				Username:  event.Comment.User.GetLogin(),
				AvatarURL: event.Comment.User.GetAvatarURL(),
			}

			err = githubIntegration.externalUserRepository.Save(linkedCtx, nil, &user)
			if err != nil {
				slog.Error("could not save github user", "err", err)
				return
			}

			if err = githubIntegration.externalUserRepository.GetDB(linkedCtx, nil).Model(&user).Association("Organizations").Append([]models.Org{org}); err != nil {
				slog.Error("could not append user to organization", "err", err)
			}
		})

		// the issue is a devguard issue.
		// lets check what the comment is about
		comment := event.Comment.GetBody()

		// create a new event based on the comment
		vulnEvent := commonint.CreateNewVulnEventBasedOnComment(vuln.GetID(), vuln.GetType(), fmt.Sprintf("github:%d", event.Comment.User.GetID()), comment, &userAgent)

		statemachine.Apply(vuln, vulnEvent)

		// save the vuln and the event in a transaction
		err = githubIntegration.aggregatedVulnRepository.Transaction(reqCtx, func(tx shared.DB) error {
			err := githubIntegration.aggregatedVulnRepository.Save(reqCtx, tx, &vuln)
			if err != nil {
				return err
			}
			err = githubIntegration.vulnEventRepository.Save(reqCtx, tx, &vulnEvent)
			if err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			slog.Error("could not save the vulnerability and the event", "err", err)
			return err
		}

		events.NotifyVulnEventCreated(reqCtx, githubIntegration.broker, vuln.GetAssetID(), vulnEvent.Type)

		project, err := githubIntegration.projectRepository.Read(reqCtx, nil, asset.ProjectID)
		if err != nil {
			slog.Error("could not read project", "err", err)
			return err
		}

		org, err := githubIntegration.orgRepository.Read(reqCtx, nil, project.OrganizationID)
		if err != nil {
			slog.Error("could not read org", "err", err)
			return err
		}

		err = githubIntegration.UpdateIssue(reqCtx, org, project, asset, assetVersion.Slug, vuln, nil, &userAgent)

		if err != nil {
			slog.Error("could not update issue", "err", err)
			return err
		}

	case *github.InstallationEvent:
		switch *event.Action {
		case "created":
			// deliberately not stored: FinishInstallation stores the installation once the user
			// proved access via oauth. An unbound row would only be something to claim.
			slog.Info("app installation created, waiting for finish-installation", "installationId", event.GetInstallation().GetID(), "senderId", event.GetSender().GetID())
		case "deleted":
			slog.Info("app installation deleted", "installationId", *event.Installation.ID, "senderId", *event.Sender.ID)
			// delete the installation from the database
			err := githubIntegration.assetRepository.Transaction(reqCtx, func(tx shared.DB) error {
				if err := githubIntegration.githubAppInstallationRepository.Delete(reqCtx, tx, int(*event.Installation.ID)); err != nil {
					return err
				}
				return githubIntegration.assetRepository.RemoveRepositoryConnectionByPrefix(reqCtx, tx, fmt.Sprintf("github:%d:", *event.Installation.ID))
			})
			if err != nil {
				slog.Error("could not delete github app installation", "err", err)
				return err
			}
		}

	}

	return ctx.JSON(200, "ok")
}

// function to check if a user is allowed to use commands like /accept, more checks can be added later
func isGithubUserAuthorized(ctx context.Context, event *github.IssueCommentEvent, client shared.GithubClientFacade) (bool, error) {
	if event == nil || event.Sender == nil || event.Repo == nil || event.Repo.Owner == nil {
		slog.Error("missing event data, could not resolve if user is authorized")
		return false, fmt.Errorf("missing event data, could not resolve if user is authorized")
	}
	return client.IsCollaboratorInRepository(ctx, *event.Repo.Owner.Login, *event.Repo.Name, *event.Sender.ID, nil)
}

func (githubIntegration *GithubIntegration) WantsToFinishInstallation(ctx shared.Context) bool {
	return true
}

// DeleteInstallation removes a github app installation from the organization. It is the only way
// to get rid of an installation which was uninstalled on github while the uninstall webhook
// never reached us, so it refuses installations which still exist on github.
func (githubIntegration *GithubIntegration) DeleteInstallation(ctx shared.Context) error {
	installationID, err := strconv.Atoi(ctx.Param("github_installation_id"))
	if err != nil {
		return echo.NewHTTPError(400, "invalid installation id").WithInternal(err)
	}

	reqCtx := ctx.Request().Context()
	org := shared.GetOrg(ctx)

	installation, err := githubIntegration.githubAppInstallationRepository.Read(reqCtx, nil, installationID)
	// answer the same for unknown installations and ones of another org
	if err != nil || installation.OrgID == nil || *installation.OrgID != org.ID {
		return echo.NewHTTPError(404, "could not find installation")
	}

	// only a dead installation may be removed, a live one would just lose its repositories in devguard
	exists, err := githubIntegration.installationExists(reqCtx, installationID)
	if err != nil {
		return echo.NewHTTPError(502, "could not check the installation on github").WithInternal(err)
	}
	if exists {
		return echo.NewHTTPError(409, "the installation still exists on github, uninstall the app there first")
	}

	err = githubIntegration.assetRepository.Transaction(reqCtx, func(tx shared.DB) error {
		if err := githubIntegration.githubAppInstallationRepository.Delete(reqCtx, tx, installationID); err != nil {
			return err
		}
		return githubIntegration.assetRepository.RemoveRepositoryConnectionByPrefix(reqCtx, tx, fmt.Sprintf("github:%d:", installationID))
	})
	if err != nil {
		return echo.NewHTTPError(500, "could not delete github app installation").WithInternal(err)
	}

	return ctx.NoContent(200)
}

func (githubIntegration *GithubIntegration) FinishInstallation(ctx shared.Context) error {
	var installationReq dtos.FinishInstallationRequest
	if err := ctx.Bind(&installationReq); err != nil {
		return echo.NewHTTPError(400, "could not bind context").WithInternal(err)
	}

	if err := dtos.V.Struct(&installationReq); err != nil {
		return echo.NewHTTPError(400, "could not parse request body").WithInternal(err)
	}

	reqCtx := ctx.Request().Context()
	org := shared.GetOrg(ctx)
	session := shared.GetSession(ctx)
	log := slog.With("installationId", installationReq.InstallationID, "org", org.Slug, "actorID", session.GetActorID(), "actorType", session.GetSessionActorType())

	// the installation id comes from the client - only trust it if github lists it for the
	// user who authorized the oauth code
	githubUser, installations, err := githubIntegration.listUserInstallations(reqCtx, installationReq.Code)
	if err != nil {
		log.Warn("github installation: could not verify the oauth code", "err", err)
		return echo.NewHTTPError(400, "could not verify github integration").WithInternal(err)
	}
	ghInstallation, ok := utils.Find(installations, func(i *github.Installation) bool {
		return i.GetID() == int64(installationReq.InstallationID)
	})
	if !ok {
		log.Warn("github installation: github user has no access to the installation", "githubUser", githubUser, "accessibleInstallations", len(installations))
		return echo.NewHTTPError(403, "could not find installation id")
	}
	log.Info("github installation: github user has access to the installation", "githubUser", githubUser, "account", ghInstallation.GetAccount().GetLogin(), "targetType", ghInstallation.GetTargetType())

	bound, err := githubIntegration.githubAppInstallationRepository.Bind(reqCtx, nil, &models.GithubAppInstallation{
		InstallationID:                         installationReq.InstallationID,
		OrgID:                                  &org.ID,
		InstallationCreatedWebhookReceivedTime: time.Now(),
		SettingsURL:                            ghInstallation.GetHTMLURL(),
		TargetType:                             ghInstallation.GetTargetType(),
		TargetLogin:                            ghInstallation.GetAccount().GetLogin(),
		TargetAvatarURL:                        ghInstallation.GetAccount().GetAvatarURL(),
	})
	if err != nil {
		return echo.NewHTTPError(500, "could not save github app installation").WithInternal(err)
	}
	if !bound {
		log.Warn("github installation: installation already belongs to another organization", "githubUser", githubUser)
		return echo.NewHTTPError(409, "github app installation is already associated with another organization")
	}
	log.Info("github installation: bound to organization", "githubUser", githubUser)
	return nil
}

func InstallationIDFromRepositoryID(repositoryID string) int {
	split := strings.Split(repositoryID, ":")
	if len(split) != 3 {
		return 0
	}
	installationID, err := strconv.Atoi(split[1])
	if err != nil {
		return 0
	}
	return installationID
}

func ownerAndRepoFromRepositoryID(repositoryID string) (string, string, error) {
	split := strings.Split(repositoryID, ":")
	if len(split) != 3 {
		return "", "", fmt.Errorf("could not split repository id")
	}

	split = strings.Split(split[2], "/")
	if len(split) != 2 {
		return "", "", fmt.Errorf("could not split repository id")
	}

	return split[0], split[1], nil
}

// the first return value is the global ticket id - a huge number, the second is the ticket number - like #386 you find in github links
func githubTicketIDToIDAndNumber(id string) (int, int) {
	// format: github:123456789/123
	split := strings.Split(id, "/")

	if len(split) != 2 {
		return 0, 0
	}

	ticketID, err := strconv.Atoi(strings.TrimPrefix(split[0], "github:"))
	if err != nil {
		return 0, 0
	}

	ticketNumber, err := strconv.Atoi(split[1])
	if err != nil {
		return 0, 0
	}

	return ticketID, ticketNumber
}

func (githubIntegration *GithubIntegration) HandleEvent(ctx context.Context, event any, userAgent *string) error {
	ctx, span := githubTracer.Start(ctx, "GithubIntegration.HandleEvent")
	defer span.End()
	switch event := event.(type) {
	case shared.ManualMitigateEvent:
		span.SetAttributes(attribute.String("integration.event_type", "ManualMitigateEvent"))
		asset := shared.GetAsset(event.Ctx)

		repoID, err := shared.GetRepositoryID(&asset)

		if !strings.HasPrefix(repoID, "github:") {
			// this integration only handles github repositories.
			return nil
		}

		assetVersionSlug := shared.GetAssetVersion(event.Ctx).Slug
		if err != nil {
			return err
		}
		projectSlug, err := shared.GetProjectSlug(event.Ctx)

		if err != nil {
			return err
		}

		vulnID, vulnType, err := shared.GetVulnID(event.Ctx)

		if err != nil {
			return err
		}

		var vuln models.Vuln

		switch vulnType {
		case dtos.VulnTypeDependencyVuln:
			// we have a dependency vuln
			v, err := githubIntegration.dependencyVulnRepository.Read(ctx, nil, vulnID)
			if err != nil {
				return err
			}
			vuln = &v
		case dtos.VulnTypeFirstPartyVuln:
			v, err := githubIntegration.firstPartyVulnRepository.Read(ctx, nil, vulnID)
			if err != nil {
				return err
			}
			vuln = &v
		case dtos.VulnTypeLicenseRisk:
			v, err := githubIntegration.licenseRiskRepository.Read(ctx, nil, vulnID)
			if err != nil {
				return err
			}
			vuln = &v
		}

		orgSlug, err := shared.GetOrgSlug(event.Ctx)
		if err != nil {
			return err
		}

		session := shared.GetSession(event.Ctx)

		return githubIntegration.CreateIssue(ctx, asset, assetVersionSlug, vuln, projectSlug, orgSlug, event.Justification, session.GetActorName(), userAgent)
	case shared.VulnEvent:
		span.SetAttributes(attribute.String("integration.event_type", "VulnEvent"))
		ev := event.Event

		asset := shared.GetAsset(event.Ctx)
		assetVersionSlug := shared.GetAssetVersion(event.Ctx).Slug

		vulnType := ev.GetVulnType()
		vulnID := ev.GetVulnID()

		var vuln models.Vuln
		switch vulnType {
		case dtos.VulnTypeDependencyVuln:
			v, err := githubIntegration.dependencyVulnRepository.Read(ctx, nil, vulnID)
			if err != nil {
				return err
			}
			vuln = &v
		case dtos.VulnTypeFirstPartyVuln:
			v, err := githubIntegration.firstPartyVulnRepository.Read(ctx, nil, vulnID)
			if err != nil {
				return err
			}
			vuln = &v
		case dtos.VulnTypeLicenseRisk:
			v, err := githubIntegration.licenseRiskRepository.Read(ctx, nil, vulnID)
			if err != nil {
				return err
			}
			vuln = &v
		}

		if vuln.GetTicketID() == nil {
			// we do not have a ticket id - we do not need to do anything
			return nil
		}

		repoID := utils.SafeDereference(asset.RepositoryID)
		if !strings.HasPrefix(repoID, "github:") || !strings.HasPrefix(*vuln.GetTicketID(), "github:") {
			// this integration only handles github repositories.
			return nil
		}
		// we create a new ticket in github
		client, err := githubIntegration.githubClientFactory(repoID)
		if err != nil {
			return err
		}

		owner, repo, err := ownerAndRepoFromRepositoryID(repoID)
		if err != nil {
			return err
		}

		_, githubTicketNumber := githubTicketIDToIDAndNumber(*vuln.GetTicketID())

		members, err := shared.FetchMembersOfOrganization(event.Ctx)
		if err != nil {
			return err
		}

		// find the member which created the event
		member, ok := utils.Find(
			members,
			func(member dtos.User) bool {
				return member.ID == ev.UserID
			},
		)
		if !ok {
			member = dtos.User{
				Name: "unknown",
			}
		}

		switch ev.Type {
		case dtos.EventTypeAccepted:
			// if a dependencyVuln gets accepted, we close the issue and create a comment with that justification
			_, _, err = client.CreateIssueComment(ctx, owner, repo, githubTicketNumber, &github.IssueComment{
				Body: new(fmt.Sprintf("### %s\n----\n%s", member.Name+" accepted the vulnerability", utils.SafeDereference(ev.Justification))),
			})
			if err != nil {
				return err
			}

		case dtos.EventTypeFalsePositive:

			_, _, err = client.CreateIssueComment(ctx, owner, repo, githubTicketNumber, &github.IssueComment{
				Body: new(fmt.Sprintf("### %s\n----\n%s", member.Name+" marked the vulnerability as false positive", utils.SafeDereference(ev.Justification))),
			})
			if err != nil {
				return err
			}

		case dtos.EventTypeReopened:
			_, _, err = client.CreateIssueComment(ctx, owner, repo, githubTicketNumber, &github.IssueComment{
				Body: new(fmt.Sprintf("### %s\n----\n%s", member.Name+" reopened the vulnerability", utils.SafeDereference(ev.Justification))),
			})
			if err != nil {
				return err
			}
		case dtos.EventTypeComment:
			_, _, err = client.CreateIssueComment(ctx, owner, repo, githubTicketNumber, &github.IssueComment{
				Body: new(fmt.Sprintf(" %s\n \n%s", utils.SafeDereference(ev.Justification), "*Sent from "+member.Name+" using DevGuard*")),
			})
			return err
		}
		return githubIntegration.UpdateIssue(ctx, shared.GetOrg(event.Ctx), shared.GetProject(event.Ctx), asset, assetVersionSlug, vuln, nil, userAgent)
	}
	return nil
}

func (githubIntegration *GithubIntegration) UpdateIssue(ctx context.Context, org models.Org, project models.Project, asset models.Asset, assetVersionSlug string, vuln models.Vuln, refs *celrules.Refs, userAgent *string) error {
	ctx, span := githubTracer.Start(ctx, "GithubIntegration.UpdateIssue")
	defer span.End()
	span.SetAttributes(
		attribute.String("asset.slug", asset.Slug),
		attribute.String("vuln.type", string(vuln.GetType())),
	)
	repoID := utils.SafeDereference(asset.RepositoryID)
	if !strings.HasPrefix(repoID, "github:") {
		// this integration only handles github repositories.
		return nil
	}

	owner, repo, err := ownerAndRepoFromRepositoryID(repoID)
	if err != nil {
		return err
	}

	client, err := githubIntegration.githubClientFactory(repoID)
	if err != nil {
		return err
	}

	switch v := vuln.(type) {
	case *models.DependencyVuln:
		err = githubIntegration.updateDependencyVulnTicket(ctx, v, asset, refs, client, assetVersionSlug, org.Slug, project.Slug, owner, repo)
	case *models.FirstPartyVuln:
		err = githubIntegration.updateFirstPartyVulnTicket(ctx, v, asset, client, assetVersionSlug, org.Slug, project.Slug, owner, repo)
	}

	if err != nil {
		//check if err is 404 - if so, we can not reopen the issue
		if err.Error() == "404 Not Found" {
			// we can not reopen the issue - it is deleted
			vulnEvent := models.NewFalsePositiveEvent(vuln.GetID(), vuln.GetType(), "system", "This Vulnerability is marked as a false positive due to deletion", dtos.VulnerableCodeNotInExecutePath, false, userAgent)
			// clear ticketID and ticketURL to mark them as deleted
			vuln.ClearTicketID()
			vuln.ClearTicketURL()
			// save the event
			err = githubIntegration.aggregatedVulnRepository.ApplyAndSave(ctx, nil, vuln, &vulnEvent)
			if err != nil {
				slog.Error("could not save dependencyVuln and event", "err", err)
			}
			return nil
		}
		return err
	}

	return nil
}

func (githubIntegration *GithubIntegration) updateFirstPartyVulnTicket(ctx context.Context, firstPartyVuln *models.FirstPartyVuln, asset models.Asset, client shared.GithubClientFacade, assetVersionSlug, orgSlug, projectSlug, owner, repo string) error {
	_, ticketNumber := githubTicketIDToIDAndNumber(*firstPartyVuln.TicketID)

	expectedIssueState := "closed"
	if firstPartyVuln.State == dtos.VulnStateOpen {
		expectedIssueState = "open"
	}

	labels := commonint.GetLabels(firstPartyVuln, orgSlug, projectSlug, asset.Slug)
	issueRequest := &github.IssueRequest{
		State:  new(expectedIssueState),
		Title:  new(firstPartyVuln.Title()),
		Body:   new(commonint.RenderMarkdownForFirstPartyVuln(*firstPartyVuln, githubIntegration.frontendURL, orgSlug, projectSlug, asset.Slug, assetVersionSlug, true)),
		Labels: &labels,
	}

	_, _, err := client.EditIssue(ctx, owner, repo, ticketNumber, issueRequest)
	return err
}

func (githubIntegration *GithubIntegration) updateDependencyVulnTicket(ctx context.Context, dependencyVuln *models.DependencyVuln, asset models.Asset, refs *celrules.Refs, client shared.GithubClientFacade, assetVersionSlug, orgSlug, projectSlug, owner, repo string) error {

	riskMetrics, vector := vulndb.RiskCalculation(dependencyVuln.CVE, asset.Environmental)

	exp := vulndb.Explain(*dependencyVuln, asset, vector, riskMetrics)

	componentTree := commonint.PathsToMermaid([][]string{dependencyVuln.VulnerabilityPath})

	_, ticketNumber := githubTicketIDToIDAndNumber(*dependencyVuln.TicketID)

	expectedIssueState, err := commonint.LoadExpectedIssueState(ctx, githubIntegration.assetVersionRepository, asset, dependencyVuln, refs)
	if err != nil {
		return err
	}

	labels := commonint.GetLabels(dependencyVuln, orgSlug, projectSlug, asset.Slug)
	issueRequest := &github.IssueRequest{
		State:  new(expectedIssueState.ToGithub()),
		Title:  new(fmt.Sprintf("%s found in %s", dependencyVuln.CVEID, utils.RemovePrefixInsensitive(dependencyVuln.ComponentPurl, "pkg:"))),
		Body:   new(exp.Markdown(githubIntegration.frontendURL, orgSlug, projectSlug, asset.Slug, assetVersionSlug, componentTree, true)),
		Labels: &labels,
	}

	slog.Info("updating github ticket", "assetID", asset.ID, "vulnID", dependencyVuln.ID, "ticketURL", utils.SafeDereference(dependencyVuln.TicketURL), "expectedState", expectedIssueState.ToGithub())

	_, _, err = client.EditIssue(ctx, owner, repo, ticketNumber, issueRequest)
	return err
}

func (githubIntegration *GithubIntegration) CreateIssue(ctx context.Context, asset models.Asset, assetVersionSlug string, vuln models.Vuln, projectSlug string, orgSlug string, justification string, userID string, userAgent *string) error {
	ctx, span := githubTracer.Start(ctx, "GithubIntegration.CreateIssue")
	defer span.End()
	span.SetAttributes(
		attribute.String("asset.slug", asset.Slug),
		attribute.String("vuln.type", string(vuln.GetType())),
		attribute.String("project.slug", projectSlug),
		attribute.String("org.slug", orgSlug),
	)
	repoID := utils.SafeDereference(asset.RepositoryID)
	if !strings.HasPrefix(repoID, "github:") {
		// this integration only handles github repositories.
		return nil
	}

	owner, repo, err := ownerAndRepoFromRepositoryID(repoID)
	if err != nil {
		return err
	}

	// we create a new ticket in github
	client, err := githubIntegration.githubClientFactory(repoID)
	if err != nil {
		return err
	}

	var createdIssue *github.Issue

	switch v := vuln.(type) {
	case *models.DependencyVuln:
		createdIssue, err = githubIntegration.createDependencyVulnIssue(ctx, v, asset, client, assetVersionSlug, justification, orgSlug, projectSlug, owner, repo)
		if err != nil {
			return err
		}
	case *models.FirstPartyVuln:
		createdIssue, err = githubIntegration.createFirstPartyVulnIssue(ctx, v, asset, client, assetVersionSlug, justification, orgSlug, projectSlug, owner, repo)
		if err != nil {
			return err
		}
	case *models.LicenseRisk:
		createdIssue, err = githubIntegration.createLicenseRiskIssue(ctx, v, asset, client, assetVersionSlug, justification, orgSlug, projectSlug, owner, repo)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("vuln type is currently not supported")
	}

	// save the issue id to the dependencyVuln
	vuln.SetTicketID(fmt.Sprintf("github:%d/%d", createdIssue.GetID(), createdIssue.GetNumber()))
	vuln.SetTicketURL(createdIssue.GetHTMLURL())
	vuln.SetManualTicketCreation(userID != "system")

	slog.Info("created github ticket", "assetID", asset.ID, "vulnID", vuln.GetID(), "ticketURL", createdIssue.GetHTMLURL())

	// create an event
	vulnEvent := models.NewMitigateEvent(vuln.GetID(), vuln.GetType(), userID, justification, userAgent)
	// save the dependencyVuln and the event in a transaction
	err = githubIntegration.aggregatedVulnRepository.ApplyAndSave(ctx, nil, vuln, &vulnEvent)
	// if an error did happen, delete the issue from github
	if err != nil {
		_, _, err := client.EditIssue(ctx, owner, repo, createdIssue.GetNumber(), &github.IssueRequest{
			State: new("closed"),
		})
		if err != nil {
			slog.Error("could not delete issue", "err", err)
		}
		return err
	}

	return nil
}

func (githubIntegration *GithubIntegration) createFirstPartyVulnIssue(ctx context.Context, firstPartyVuln *models.FirstPartyVuln, asset models.Asset, client shared.GithubClientFacade, assetVersionSlug, justification, orgSlug, projectSlug, owner, repo string) (*github.Issue, error) {
	labels := commonint.GetLabels(firstPartyVuln, orgSlug, projectSlug, asset.Slug)
	issue := &github.IssueRequest{
		Title:  new(firstPartyVuln.Title()),
		Body:   new(commonint.RenderMarkdownForFirstPartyVuln(*firstPartyVuln, githubIntegration.frontendURL, orgSlug, projectSlug, asset.Slug, assetVersionSlug, true)),
		Labels: &labels,
	}

	createdIssue, _, err := client.CreateIssue(ctx, owner, repo, issue)
	if err != nil {
		return nil, err
	}

	_, _, err = client.EditIssueLabel(ctx, owner, repo, "devguard", &github.Label{
		Description: new("DevGuard"),
		Color:       new("182654"),
	})
	if err != nil {
		slog.Error("could not update label", "err", err)
		return nil, err
	}

	// create comment with the justification
	_, _, err = client.CreateIssueComment(ctx, owner, repo, createdIssue.GetNumber(), &github.IssueComment{
		Body: new(justification),
	})
	if err != nil {
		slog.Error("could not create issue comment", "err", err)
		return nil, err
	}

	return createdIssue, nil
}

func (githubIntegration *GithubIntegration) createLicenseRiskIssue(ctx context.Context, licenseRisk *models.LicenseRisk, asset models.Asset, client shared.GithubClientFacade, assetVersionSlug, justification, orgSlug, projectSlug, owner, repo string) (*github.Issue, error) {
	labels := commonint.GetLabels(licenseRisk, orgSlug, projectSlug, asset.Slug)

	issue := &github.IssueRequest{
		Title:  new(licenseRisk.Title()),
		Body:   new(commonint.RenderMarkdownForLicenseRisk(*licenseRisk, githubIntegration.frontendURL, orgSlug, projectSlug, asset.Slug, assetVersionSlug)),
		Labels: &labels,
	}

	createdIssue, _, err := client.CreateIssue(ctx, owner, repo, issue)
	if err != nil {
		return nil, err
	}

	_, _, err = client.EditIssueLabel(ctx, owner, repo, "devguard", &github.Label{
		Description: new("DevGuard"),
		Color:       new("182654"),
	})
	if err != nil {
		// nevertheless try to create the comment, thus not returning here
		slog.Error("could not update label", "err", err)
	}

	// create comment with the justification
	_, _, err = client.CreateIssueComment(ctx, owner, repo, createdIssue.GetNumber(), &github.IssueComment{
		Body: new(justification),
	})
	if err != nil {
		slog.Error("could not create issue comment", "err", err)
		return nil, err
	}

	return createdIssue, nil
}

func (githubIntegration *GithubIntegration) createDependencyVulnIssue(ctx context.Context, dependencyVuln *models.DependencyVuln, asset models.Asset, client shared.GithubClientFacade, assetVersionSlug, justification, orgSlug, projectSlug, owner, repo string) (*github.Issue, error) {
	riskMetrics, vector := vulndb.RiskCalculation(dependencyVuln.CVE, asset.Environmental)

	exp := vulndb.Explain(*dependencyVuln, asset, vector, riskMetrics)

	assetSlug := asset.Slug
	labels := commonint.GetLabels(dependencyVuln, orgSlug, projectSlug, asset.Slug)
	componentTree := commonint.PathsToMermaid([][]string{dependencyVuln.VulnerabilityPath})

	issue := &github.IssueRequest{
		Title: new(fmt.Sprintf("%s found in %s", dependencyVuln.CVEID,
			utils.RemovePrefixInsensitive(dependencyVuln.ComponentPurl, "pkg:"))),
		Body:   new(exp.Markdown(githubIntegration.frontendURL, orgSlug, projectSlug, assetSlug, assetVersionSlug, componentTree, true)),
		Labels: &labels,
	}

	createdIssue, _, err := client.CreateIssue(ctx, owner, repo, issue)
	if err != nil {
		return nil, err
	}

	riskSeverity, err := vulndb.RiskToSeverity(*dependencyVuln.RiskAssessment)
	if err == nil {
		// todo - we are editing the labels on each call. Actually we only need todo it once
		_, _, err = client.EditIssueLabel(ctx, owner, repo, "risk:"+strings.ToLower(riskSeverity), &github.Label{
			Description: new("Calculated risk of the vulnerability (based on CVSS, EPSS, and other factors)"),
			Color:       new(vulndb.RiskToColor(*dependencyVuln.RiskAssessment)),
		})

		if err != nil {
			slog.Error("could not update label", "err", err)
		}
	}

	cvssSeverity, err := vulndb.RiskToSeverity(float64(dependencyVuln.GetCVE().CVSS))
	if err == nil {
		_, _, err = client.EditIssueLabel(ctx, owner, repo, "cvss-severity:"+strings.ToLower(cvssSeverity), &github.Label{
			Description: new("CVSS severity of the vulnerability"),
			Color:       new(vulndb.RiskToColor(float64(dependencyVuln.GetCVE().CVSS))),
		})

		if err != nil {
			// nevertheless try to create the comment, thus not returning here
			slog.Error("could not update label", "err", err)
		}
	}

	if err != nil {
		// nevertheless try to create the comment, thus not returning here
		slog.Error("could not update label", "err", err)
	}
	_, _, err = client.EditIssueLabel(ctx, owner, repo, "devguard", &github.Label{
		Description: new("DevGuard"),
		Color:       new("182654"),
	})
	if err != nil {
		// nevertheless try to create the comment, thus not returning here
		slog.Error("could not update label", "err", err)
	}

	// create comment with the justification
	_, _, err = client.CreateIssueComment(ctx, owner, repo, createdIssue.GetNumber(), &github.IssueComment{
		Body: new(justification),
	})
	if err != nil {
		slog.Error("could not create issue comment", "err", err)
		return nil, err
	}

	return createdIssue, nil
}
