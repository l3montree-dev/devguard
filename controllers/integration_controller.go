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

package controllers

import (
	"log/slog"

	"github.com/l3montree-dev/devguard/integrations/githubint"
	"github.com/l3montree-dev/devguard/integrations/gitlabint"
	"github.com/l3montree-dev/devguard/integrations/jiraint"
	"github.com/l3montree-dev/devguard/integrations/redmineint"
	"github.com/l3montree-dev/devguard/shared"
)

type IntegrationController struct {
	gitlabOauth2Integration map[string]*gitlabint.GitlabOauth2Config
}

func NewIntegrationController(gitlabOauth2Integration map[string]*gitlabint.GitlabOauth2Config) *IntegrationController {
	return &IntegrationController{
		gitlabOauth2Integration: gitlabOauth2Integration,
	}

}

// @Summary Auto-setup the GitLab integration for an asset
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/integrations/gitlab/autosetup/ [post]
func (c *IntegrationController) AutoSetup(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	gl := thirdPartyIntegration.GetIntegration(shared.GitLabIntegrationID)
	if gl != nil {
		return gl.(*gitlabint.GitlabIntegration).AutoSetup(ctx)
	}

	return nil
}

// @Summary List repositories from integrations for an organization
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Success 200 {array} dtos.GitRepository
// @Router /organizations/{organization}/integrations/repositories [get]
func (c *IntegrationController) OrgListRepositories(ctx shared.Context) error {
	return c.ListRepositories(ctx)
}

// @Summary List repositories from integrations for the session
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Success 200 {array} dtos.GitRepository
// @Router /integrations/repositories [get]
func (c *IntegrationController) SessionListRepositories(ctx shared.Context) error {
	return c.ListRepositories(ctx)
}

func (c *IntegrationController) ListRepositories(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)

	repos, err := thirdPartyIntegration.ListRepositories(ctx)
	if err != nil {
		return ctx.JSON(500, "could not list repositories")
	}

	return ctx.JSON(200, repos)
}

// @Summary Finish a third-party integration installation
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param body body dtos.FinishInstallationRequest true "Installation id and OAuth code"
// @Success 200 {string} string
// @Router /organizations/{organization}/integrations/finish-installation/ [post]
func (c *IntegrationController) FinishInstallation(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	gh := thirdPartyIntegration.GetIntegration(shared.GitHubIntegrationID)
	if gh != nil {
		if err := gh.(*githubint.GithubIntegration).FinishInstallation(ctx); err != nil {
			slog.Error("could not finish installation", "err", err)
			return err
		}
	}

	return ctx.JSON(200, "Installation finished")
}

// @Summary Delete a GitHub app installation
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param github_installation_id path int true "GitHub app installation ID"
// @Success 200
// @Router /organizations/{organization}/integrations/github/{github_installation_id}/ [delete]
func (c *IntegrationController) DeleteGithubInstallation(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	gh := thirdPartyIntegration.GetIntegration(shared.GitHubIntegrationID)
	if gh == nil {
		return ctx.JSON(404, "GitHub integration not enabled")
	}

	return gh.(*githubint.GithubIntegration).DeleteInstallation(ctx)
}

// @Summary Handle incoming third-party integration webhook
// @Tags Integrations
// @Success 200 {string} string
// @Router /webhook [post]
func (c *IntegrationController) HandleWebhook(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	if err := thirdPartyIntegration.HandleWebhook(ctx); err != nil {
		slog.Error("could not handle webhook", "err", err)
		return err
	}

	return ctx.JSON(200, "Webhook handled")
}

// @Summary Test and save GitLab integration credentials
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param body body object{url=string,token=string,name=string} true "GitLab credentials"
// @Success 200 {object} dtos.GitlabIntegration
// @Router /organizations/{organization}/integrations/gitlab/test-and-save/ [post]
func (c *IntegrationController) TestAndSaveGitlabIntegration(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	gl := thirdPartyIntegration.GetIntegration(shared.GitLabIntegrationID)
	if gl == nil {
		return ctx.JSON(404, "GitLab integration not enabled")
	}

	if err := gl.(*gitlabint.GitlabIntegration).TestAndSave(ctx); err != nil {
		slog.Error("could not test GitLab integration", "err", err)
		return err
	}

	return nil
}

// @Summary Test and save Jira integration credentials
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param body body object{url=string,token=string,name=string,userEmail=string} true "Jira credentials"
// @Success 200 {object} dtos.JiraIntegration
// @Router /organizations/{organization}/integrations/jira/test-and-save/ [post]
func (c *IntegrationController) TestAndSaveJiraIntegration(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	jira := thirdPartyIntegration.GetIntegration(shared.JiraIntegrationID)
	if jira == nil {
		return ctx.JSON(404, "Jira integration not enabled")
	}

	if err := jira.(*jiraint.JiraIntegration).TestAndSave(ctx); err != nil {
		slog.Error("could not test Jira integration", "err", err)
		return err
	}

	return nil
}

// @Summary Test and save Redmine integration credentials
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param body body object{url=string,token=string,name=string,tracker=string} true "Redmine credentials"
// @Success 200 {object} dtos.RedmineIntegration
// @Router /organizations/{organization}/integrations/redmine/test-and-save/ [post]
func (c *IntegrationController) TestAndSaveRedmineIntegration(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	redmine := thirdPartyIntegration.GetIntegration(shared.RedmineIntegrationID)

	if redmine == nil {
		slog.Error("Redmine integration not enabled")
		return ctx.JSON(404, "Redmine integration not enabled")
	}

	if err := redmine.(*redmineint.RedmineIntegration).TestAndSave(ctx); err != nil {
		slog.Error("could not test Redmine integration", "err", err)
		return err
	}

	return nil
}

// @Summary Retrieve Redmine integration properties (trackers, statuses, priorities)
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param redmine_integration_id path string true "Redmine integration ID"
// @Success 200 {object} dtos.RedmineIntegrationProperties
// @Router /organizations/{organization}/integrations/redmine/{redmine_integration_id}/properties/ [get]
func (c *IntegrationController) GetRedmineIntegrationProperties(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	redmine := thirdPartyIntegration.GetIntegration(shared.RedmineIntegrationID)

	if redmine == nil {
		slog.Error("Redmine integration not enabled")
		return ctx.JSON(404, "Redmine integration not enabled")
	}

	if err := redmine.(*redmineint.RedmineIntegration).GetIntegrationProperties(ctx); err != nil {
		slog.Error("could not test Redmine integration", "err", err)
		return err
	}

	return nil
}

// @Summary Update Redmine integration settings
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param redmine_integration_id path string true "Redmine integration ID"
// @Param body body object{tracker=int,defaultStatus=int,closeStatus=int,lowPriority=int,mediumPriority=int,highPriority=int,criticalPriority=int,mermaidIntegration=string} true "Redmine integration settings"
// @Success 200 {object} dtos.RedmineIntegration
// @Router /organizations/{organization}/integrations/redmine/{redmine_integration_id}/settings/ [put]
func (c *IntegrationController) UpdateRedmineIntegrationSettings(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	redmine := thirdPartyIntegration.GetIntegration(shared.RedmineIntegrationID)

	if redmine == nil {
		slog.Error("Redmine integration not enabled")
		return ctx.JSON(404, "Redmine integration not enabled")
	}

	if err := redmine.(*redmineint.RedmineIntegration).UpdateIntegrationSettings(ctx); err != nil {
		slog.Error("could not test Redmine integration", "err", err)
		return err
	}

	return nil
}

// @Summary GitLab OAuth2 callback
// @Tags Integrations
// @Security CookieAuth
// @Param integrationName path string true "Integration name"
// @Success 200
// @Router /oauth2/gitlab/callback/{integrationName} [get]
func (c *IntegrationController) GitLabOauth2Callback(ctx shared.Context) error {
	integrationName := shared.GetParam(ctx, "integrationName")
	if integrationName == "" {
		return ctx.JSON(400, "integrationName is missing")
	}

	oauth2Integration := c.gitlabOauth2Integration[integrationName]
	if oauth2Integration == nil {
		return ctx.JSON(404, "GitLab integration not found")
	}

	if err := oauth2Integration.Oauth2Callback(ctx); err != nil {
		slog.Error("could not handle GitLab oauth2 callback", "err", err)
		return err
	}
	return nil
}

// @Summary GitLab OAuth2 login
// @Tags Integrations
// @Security CookieAuth
// @Param integrationName path string true "Integration name"
// @Success 200
// @Router /oauth2/gitlab/{integrationName} [get]
func (c *IntegrationController) GitLabOauth2Login(ctx shared.Context) error {
	integrationName := shared.GetParam(ctx, "integrationName")
	if integrationName == "" {
		return ctx.JSON(400, "integrationName is missing")
	}

	oauth2Integration := c.gitlabOauth2Integration[integrationName]
	if oauth2Integration == nil {
		return ctx.JSON(404, "GitLab integration not found")
	}

	if err := oauth2Integration.Oauth2Login(ctx); err != nil {
		slog.Error("could not handle GitLab oauth2 login", "err", err)
		return err
	}
	return nil
}

// @Summary Delete a GitLab integration access token
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param gitlab_integration_id path string true "GitLab integration ID"
// @Success 200
// @Router /organizations/{organization}/integrations/gitlab/{gitlab_integration_id}/ [delete]
func (c *IntegrationController) DeleteGitLabAccessToken(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	gl := thirdPartyIntegration.GetIntegration(shared.GitLabIntegrationID)
	if gl == nil {
		return ctx.JSON(404, "GitLab integration not enabled")
	}

	if err := gl.(*gitlabint.GitlabIntegration).Delete(ctx); err != nil {
		slog.Error("could not delete GitLab integration", "err", err)
		return err
	}

	return nil
}

// @Summary Delete a Jira integration access token
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param jira_integration_id path string true "Jira integration ID"
// @Success 200
// @Router /organizations/{organization}/integrations/jira/{jira_integration_id}/ [delete]
func (c *IntegrationController) DeleteJiraAccessToken(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	jira := thirdPartyIntegration.GetIntegration(shared.JiraIntegrationID)
	if jira == nil {
		return ctx.JSON(404, "Jira integration not enabled")
	}

	if err := jira.(*jiraint.JiraIntegration).Delete(ctx); err != nil {
		slog.Error("could not delete Jira integration", "err", err)
		return err
	}

	return nil
}

// @Summary Delete a Redmine integration access token
// @Tags Integrations
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param redmine_integration_id path string true "Redmine integration ID"
// @Success 200
// @Router /organizations/{organization}/integrations/redmine/{redmine_integration_id}/ [delete]
func (c *IntegrationController) DeleteRedmineAccessToken(ctx shared.Context) error {
	thirdPartyIntegration := shared.GetThirdPartyIntegration(ctx)
	redmine := thirdPartyIntegration.GetIntegration(shared.RedmineIntegrationID)
	if redmine == nil {
		return ctx.JSON(404, "Redmine integration not enabled")
	}

	if err := redmine.(*redmineint.RedmineIntegration).Delete(ctx); err != nil {
		slog.Error("could not delete Redmine integration", "err", err)
		return err
	}

	return nil
}
