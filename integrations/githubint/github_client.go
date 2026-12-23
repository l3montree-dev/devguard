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
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v62/github"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"golang.org/x/oauth2"
	githuboauth "golang.org/x/oauth2/github"
)

type githubClient struct {
	*github.Client
	githubAppInstallationID int
}
type githubBatchClient struct {
	clients []githubClient
}

// groups multiple github clients - since an org can have multiple installations
func newGithubBatchClient(appInstallations []models.GithubAppInstallation) (*githubBatchClient, error) {
	if len(appInstallations) == 0 {
		slog.Debug("no github app installations found")
		return nil, ErrNoGithubAppInstallation
	}

	clients := make([]githubClient, 0)
	for _, appInstallation := range appInstallations {
		client, err := NewGithubClient(appInstallation.InstallationID)
		if err != nil {
			slog.Error("error creating github client", "err", err)
			return nil, err
		}

		clients = append(clients, client)
	}

	return &githubBatchClient{
		clients: clients,
	}, nil
}

func fetchAllRepos(ctx context.Context, client githubClient) ([]*github.Repository, error) {
	result, _, err := client.Apps.ListRepos(ctx, &github.ListOptions{
		Page:    1,
		PerPage: 100,
	})

	if err != nil {
		return nil, err
	}

	repos := result.Repositories
	// check if there is more to fetch
	for len(repos) < *result.TotalCount {
		result, _, err = client.Apps.ListRepos(ctx, &github.ListOptions{
			Page:    len(repos) / 100,
			PerPage: 100,
		})
		if err != nil {
			return nil, err
		}
		repos = append(repos, result.Repositories...)
	}

	return repos, nil
}

func (githubOrgClient *githubBatchClient) ListRepositories(
	ctx context.Context,
	search string,
) ([]githubRepository, error) {
	wg := utils.ErrGroup[[]githubRepository](10)

	for _, client := range githubOrgClient.clients {
		wg.Go(func() ([]githubRepository, error) {

			result, err := fetchAllRepos(ctx, client)
			if err != nil {
				// one broken installation, e.g. one which was uninstalled on github without the
				// webhook reaching us, must not hide the repositories of the healthy ones
				slog.Warn("could not list the repositories of a github app installation, skipping it", "installationId", client.githubAppInstallationID, "err", err)
				return nil, nil
			}

			// filter the result set based on the search query
			if search != "" {
				result = utils.Filter(result, func(el *github.Repository) bool {
					return strings.Contains(*el.FullName, search)
				})
			}

			return utils.Map(result, func(el *github.Repository) githubRepository {
				return githubRepository{el, client.githubAppInstallationID}
			}), nil
		})
	}

	results, err := wg.WaitAndCollect()
	if err != nil {
		return nil, err
	}
	return utils.Flat(results), nil
}

var _ shared.GithubClientFacade = &githubClient{}

func (client githubClient) CreateIssue(ctx context.Context, owner string, repo string, issue *github.IssueRequest) (*github.Issue, *github.Response, error) {
	return client.Issues.Create(ctx, owner, repo, issue)
}

func (client githubClient) CreateIssueComment(ctx context.Context, owner string, repo string, number int, comment *github.IssueComment) (*github.IssueComment, *github.Response, error) {
	return client.Issues.CreateComment(ctx, owner, repo, number, comment)
}

func (client githubClient) EditIssue(ctx context.Context, owner string, repo string, number int, issue *github.IssueRequest) (*github.Issue, *github.Response, error) {
	return client.Issues.Edit(ctx, owner, repo, number, issue)
}

func (client githubClient) EditIssueLabel(ctx context.Context, owner string, repo string, name string, label *github.Label) (*github.Label, *github.Response, error) {
	return client.Issues.EditLabel(ctx, owner, repo, name, label)
}

func (client githubClient) ListIssues(ctx context.Context, owner string, repo string, opt *github.IssueListByRepoOptions) ([]*github.Issue, *github.Response, error) {
	return client.Issues.ListByRepo(ctx, owner, repo, opt)
}

func NewGithubClient(installationID int) (githubClient, error) {
	appID := os.Getenv("GITHUB_APP_ID")
	if appID == "" {
		panic("GITHUB_APP_ID is not set")
	}
	appIDInt, err := strconv.Atoi(appID)
	if err != nil {
		return githubClient{}, err
	}

	// Wrap the shared transport for use with the integration ID 1 authenticating with installation ID 99.
	// itr, err := ghinstallation.NewKeyFromFile(http.DefaultTransport, 923505, 52040746, "devguard.2024-06-20.private-key.pem")
	// Or for endpoints that require JWT authentication
	itr, err := ghinstallation.NewKeyFromFile(http.DefaultTransport, int64(appIDInt), int64(installationID), os.Getenv("GITHUB_PRIVATE_KEY"))

	if err != nil {
		return githubClient{}, err
	}

	// Use installation transport with client.
	client := github.NewClient(&http.Client{Transport: otelhttp.NewTransport(utils.EgressRoundTripper{R: itr})})

	return githubClient{
		Client:                  client,
		githubAppInstallationID: installationID,
	}, nil
}

// installationExists asks github, authenticated as the app itself, whether the installation
// still exists. An uninstalled one answers 404.
func installationExists(ctx context.Context, installationID int) (bool, error) {
	appID, err := strconv.Atoi(os.Getenv("GITHUB_APP_ID"))
	if err != nil {
		return false, fmt.Errorf("invalid GITHUB_APP_ID: %w", err)
	}

	itr, err := ghinstallation.NewAppsTransportKeyFromFile(http.DefaultTransport, int64(appID), os.Getenv("GITHUB_PRIVATE_KEY"))
	if err != nil {
		return false, err
	}
	client := github.NewClient(&http.Client{Transport: otelhttp.NewTransport(utils.EgressRoundTripper{R: itr})})

	_, resp, err := client.Apps.GetInstallation(ctx, int64(installationID))
	if resp != nil && resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// listUserInstallations exchanges the oauth code of the GitHub App for a user token and returns
// the login of that user and the installations they can access.
func listUserInstallations(ctx context.Context, code string) (string, []*github.Installation, error) {
	clientID := os.Getenv("GITHUB_CLIENT_ID")
	clientSecret := os.Getenv("GITHUB_CLIENT_SECRET")
	if clientID == "" || clientSecret == "" {
		return "", nil, errors.New("GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET must be set")
	}

	conf := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     githuboauth.Endpoint,
	}

	ctx = context.WithValue(ctx, oauth2.HTTPClient, &utils.EgressClient)
	token, err := conf.Exchange(ctx, code)
	if err != nil {
		return "", nil, fmt.Errorf("could not exchange github oauth code: %w", err)
	}

	client := github.NewClient(conf.Client(ctx, token))
	user, _, err := client.Users.Get(ctx, "")
	if err != nil {
		return "", nil, fmt.Errorf("could not read github user: %w", err)
	}

	opts := &github.ListOptions{PerPage: 100}
	var installations []*github.Installation
	for {
		page, resp, err := client.Apps.ListUserInstallations(ctx, opts)
		if err != nil {
			return "", nil, fmt.Errorf("could not list github user installations: %w", err)
		}
		installations = append(installations, page...)
		if resp.NextPage == 0 {
			return user.GetLogin(), installations, nil
		}
		opts.Page = resp.NextPage
	}
}

func (client githubClient) GetRepositoryCollaborators(ctx context.Context, owner string, repoID string, opts *github.ListCollaboratorsOptions) ([]*github.User, *github.Response, error) {
	return client.Repositories.ListCollaborators(ctx, owner, repoID, opts)
}

func (client githubClient) IsCollaboratorInRepository(ctx context.Context, owner string, repoID string, userID int64, opts *github.ListCollaboratorsOptions) (bool, error) {
	collaborators, _, err := client.GetRepositoryCollaborators(ctx, owner, repoID, opts)
	if err != nil {
		return false, err
	}
	for _, user := range collaborators {
		if userID == *user.ID {
			return true, nil
		}
	}
	return false, nil
}
