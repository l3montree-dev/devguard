package redmineint

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/integrations/commonint"

	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/l3montree-dev/devguard/vulndb"
)

type redmineRepository struct {
	*Project
	RedmineIntegrationID uuid.UUID `json:"redmineIntegrationID"`
}

func (r *redmineRepository) toRepository() dtos.GitRepository {
	return dtos.GitRepository{
		ID:          fmt.Sprintf("redmine:%s:%s", r.RedmineIntegrationID, strconv.Itoa(r.ID)),
		Label:       r.Name,
		Description: r.Description,
	}
}

type RedmineIntegration struct {
	redmineIntegrationRepository shared.RedmineIntegrationRepository
	aggregatedVulnRepository     shared.VulnRepository
	dependencyVulnRepository     shared.DependencyVulnRepository
	firstPartyVulnRepository     shared.FirstPartyVulnRepository
	orgRepository                shared.OrganizationRepository
	projectRepository            shared.ProjectRepository
	assetVersionRepository       shared.AssetVersionRepository
	frontendURL                  string
	utils.FireAndForgetSynchronizer
}

var _ shared.ThirdPartyIntegration = &RedmineIntegration{}

func NewRedmineIntegration(redmineIntegrationRepository shared.RedmineIntegrationRepository,
	aggregatedVulnRepository shared.VulnRepository,
	dependencyVulnRepository shared.DependencyVulnRepository,
	firstPartyVulnRepository shared.FirstPartyVulnRepository,
	orgRepository shared.OrganizationRepository,
	projectRepository shared.ProjectRepository,
	assetVersionRepository shared.AssetVersionRepository,
	synchronizer utils.FireAndForgetSynchronizer) *RedmineIntegration {
	frontendURL := os.Getenv("FRONTEND_URL")
	if frontendURL == "" {
		panic("FRONTEND_URL is not set")
	}

	return &RedmineIntegration{
		redmineIntegrationRepository: redmineIntegrationRepository,
		aggregatedVulnRepository:     aggregatedVulnRepository,
		dependencyVulnRepository:     dependencyVulnRepository,
		firstPartyVulnRepository:     firstPartyVulnRepository,
		projectRepository:            projectRepository,
		orgRepository:                orgRepository,
		assetVersionRepository:       assetVersionRepository,
		frontendURL:                  frontendURL,
		FireAndForgetSynchronizer:    synchronizer,
	}
}

func (i *RedmineIntegration) HasAccessToExternalEntityProvider(ctx shared.Context, _ string) (bool, error) {
	return false, nil
}

func (i *RedmineIntegration) WantsToHandleWebhook(ctx shared.Context) bool {
	// TODO: Implement webhook handling for Redmine integration
	return false
}

func (i *RedmineIntegration) HandleWebhook(ctx shared.Context) error {
	return nil
}

func (i *RedmineIntegration) CompareIssueStatesAndResolveDifferences(ctx context.Context, asset models.Asset, vulnsWithTickets []models.DependencyVuln) error {
	return nil
}

func (i *RedmineIntegration) GetExcessTicketIDs(ctx context.Context, asset models.Asset, vulnsWithTickets []models.DependencyVuln) ([]string, error) {
	return nil, nil
}

func (i *RedmineIntegration) Delete(ctx shared.Context) error {
	id := ctx.Param("redmine_integration_id")

	if id == "" {
		return ctx.JSON(400, map[string]any{
			"message": "Redmine integration ID is required",
		})
	}

	parsedID, err := uuid.Parse(id)
	if err != nil {
		return ctx.JSON(400, map[string]any{
			"message": "Invalid Redmine integration ID format",
		})
	}

	err = i.redmineIntegrationRepository.Delete(ctx.Request().Context(), nil, parsedID)
	if err != nil {
		if shared.IsNotFound(err) {
			return ctx.JSON(404, map[string]any{
				"message": "Redmine integration not found",
			})
		}
		return err
	}

	return ctx.JSON(200, map[string]any{
		"message": "Redmine integration deleted successfully",
	})
}

func (i *RedmineIntegration) CreateLabels(ctx context.Context, asset models.Asset) error {
	return nil
}

func (i *RedmineIntegration) ListOrgs(ctx shared.Context) ([]models.Org, error) {
	// Redmine integration does not have organizations in the same way as GitLab or GitHub
	return nil, fmt.Errorf("Redmine integration does not support listing organizations")
}
func (i *RedmineIntegration) ListGroups(ctx context.Context, userID string, providerID string) ([]models.Project, []shared.Role, error) {
	// Redmine integration does not have groups in the same way as GitLab or GitHub
	return nil, nil, fmt.Errorf("Redmine integration does not support listing groups")
}
func (i *RedmineIntegration) ListProjects(ctx context.Context, userID string, providerID string, groupID string) ([]models.Asset, []shared.Role, error) {
	// Redmine integration does not have projects in the same way as GitLab or GitHub
	return nil, nil, fmt.Errorf("Redmine integration does not support listing projects")
}
func (i *RedmineIntegration) ListRepositories(ctx shared.Context) ([]dtos.GitRepository, error) {

	if !shared.HasOrganization(ctx) {
		return nil, fmt.Errorf("organization is required to list repositories")
	}

	org := shared.GetOrg(ctx)

	repos := []dtos.GitRepository{}

	if org.RedmineIntegrations != nil {
		redmineClient, err := NewRedmineBatchClient(i.redmineIntegrationRepository, org.RedmineIntegrations)
		if err != nil {
			return nil, fmt.Errorf("failed to create Redmine client: %w", err)
		}

		r, err := redmineClient.ListRepositories(ctx.QueryParam("search"))
		if err != nil {
			return nil, fmt.Errorf("failed to get repositories from Redmine: %w", err)
		}

		repos = append(repos, utils.Map(r, func(repo redmineRepository) dtos.GitRepository {
			return repo.toRepository()
		})...)
		return repos, nil
	}

	slog.Warn("no Redmine integration found for organization", "orgID", org.GetID())
	return nil, fmt.Errorf("no Redmine integration found for organization %s", org.GetID())
}

func redmineTicketIDToIssueID(id string) (int, error) {
	parts := strings.Split(id, ":")
	if len(parts) != 2 {
		return 0, fmt.Errorf("invalid Redmine ticket ID format: %s", id)
	}
	if parts[0] != "redmine" {
		return 0, fmt.Errorf("invalid Redmine ticket ID prefix: %s", parts[0])
	}

	return strconv.Atoi(parts[1])
}

func extractIntegrationIDFromRepoID(repoID string) (uuid.UUID, error) {
	return uuid.Parse(strings.Split(repoID, ":")[1])
}

func extractProjectIDFromRepoID(repoID string) (int, error) {
	return strconv.Atoi(strings.Split(repoID, ":")[2])
}

func (i *RedmineIntegration) getClientBasedOnAsset(ctx context.Context, asset models.Asset) (*Client, *models.RedmineIntegration, int, error) {
	if asset.RepositoryID == nil || !strings.HasPrefix(*asset.RepositoryID, "redmine:") {
		return nil, nil, 0, fmt.Errorf("asset %s is not a Redmine repository", asset.ID)
	}

	integrationUUID, err := extractIntegrationIDFromRepoID(*asset.RepositoryID)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to extract integration id from repo id: %w", err)
	}

	client, err := i.getClientBasedOnIntegrationID(ctx, integrationUUID)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to get Redmine client based on integration ID: %w", err)
	}

	projectID, err := extractProjectIDFromRepoID(*asset.RepositoryID)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to extract project id from repo id: %w", err)
	}

	settings, err := i.redmineIntegrationRepository.Read(ctx, nil, integrationUUID)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to read Redmine integration settings: %w", err)
	}

	return client, &settings, projectID, nil
}

func (i *RedmineIntegration) getClientBasedOnIntegrationID(ctx context.Context, integrationUUID uuid.UUID) (*Client, error) {
	redmineIntegration, err := i.redmineIntegrationRepository.GetClientByIntegrationID(ctx, nil, integrationUUID)
	if err != nil {
		return nil, fmt.Errorf("%w: integration %s: %v", commonint.ErrNotConnected, integrationUUID, err)
	}

	client, err := NewRedmineClient(
		redmineIntegration.AccessToken,
		redmineIntegration.URL,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create Redmine client from integration %s: %w", integrationUUID, err)
	}

	client.SetRedmineIntegrationID(integrationUUID)

	return client, nil
}

func (i *RedmineIntegration) CreateIssue(ctx context.Context, asset models.Asset, assetVersionSlug string, vuln models.Vuln, projectSlug string, orgSlug string, justification string, userID string, userAgent *string) error {
	repoID := utils.SafeDereference(asset.RepositoryID)
	if !strings.HasPrefix(repoID, "redmine:") {
		return nil
	}

	client, settings, redmineProjectID, err := i.getClientBasedOnAsset(ctx, asset)
	if err != nil {
		return fmt.Errorf("failed to get Redmine client for asset %s: %w", asset.ID, err)
	}
	var createdIssue *Issue

	switch v := vuln.(type) {
	case *models.DependencyVuln:
		createdIssue, err = i.createDependencyVulnIssue(ctx, v, asset, client, settings, assetVersionSlug, orgSlug, projectSlug, redmineProjectID)
		if err != nil {
			return err
		}
	case *models.FirstPartyVuln:
		createdIssue, err = i.createFirstPartyVulnIssue(ctx, v, asset, client, settings, assetVersionSlug, orgSlug, projectSlug, redmineProjectID)
		if err != nil {
			return err
		}
	case *models.LicenseRisk:
		createdIssue, err = i.createLicenseRiskIssue(ctx, v, asset, client, settings, assetVersionSlug, orgSlug, projectSlug, redmineProjectID)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported vulnerability type: %T", v)
	}

	err = client.EditIssue(ctx, createdIssue.ID, &IssueEditOptions{Notes: GenerateComment("", "", justification)})
	if err != nil {
		slog.Error("failed to create Redmine issue comment", "err", err, "issue", createdIssue)
		return fmt.Errorf("failed to create Redmine issue comment: %w", err)
	}

	vuln.SetTicketID(fmt.Sprintf("redmine:%d", createdIssue.ID))
	vuln.SetTicketURL(fmt.Sprintf("%s/issues/%d", client.BaseURL, createdIssue.ID))
	vuln.SetManualTicketCreation(userID != "system")

	vulnEvent := models.NewMitigateEvent(
		vuln.GetID(),
		vuln.GetType(),
		userID,
		justification,
		userAgent)

	return i.aggregatedVulnRepository.ApplyAndSave(ctx, nil, vuln, &vulnEvent)
}

func (i *RedmineIntegration) createDependencyVulnIssue(
	ctx context.Context,
	dependencyVuln *models.DependencyVuln,
	asset models.Asset,
	client *Client,
	settings *models.RedmineIntegration,
	assetVersionName string,
	orgSlug string,
	projectSlug string,
	redmineProjectID int,
) (*Issue, error) {

	riskMetrics, vector := vulndb.RiskCalculation(dependencyVuln.CVE, asset.Environmental)
	exp := vulndb.Explain(*dependencyVuln, asset, vector, riskMetrics)
	priority := riskToPriorityID(*settings, *dependencyVuln.RiskAssessment)
	componentTree := FormatComponentTree(*settings, dependencyVuln)

	issue := &IssueCreateOptions{
		ProjectID:   redmineProjectID,
		Subject:     new(fmt.Sprintf("%s found in %s", dependencyVuln.CVEID, utils.RemovePrefixInsensitive(dependencyVuln.ComponentPurl, "pkg:"))),
		Description: new(exp.Markdown(i.frontendURL, orgSlug, projectSlug, asset.Slug, assetVersionName, componentTree, false)),
		StatusID:    settings.DefaultStatusID,
		TrackerID:   settings.TrackerID,
		PriorityID:  priority,
	}

	return client.CreateIssue(ctx, issue)
}

func (i *RedmineIntegration) createLicenseRiskIssue(
	ctx context.Context,
	licenseRisk *models.LicenseRisk,
	asset models.Asset,
	client *Client,
	settings *models.RedmineIntegration,
	assetVersionSlug string,
	orgSlug string,
	projectSlug string,
	redmineProjectID int,
) (*Issue, error) {

	issue := &IssueCreateOptions{
		ProjectID:   redmineProjectID,
		Subject:     new(licenseRisk.Title()),
		Description: new(commonint.RenderMarkdownForLicenseRisk(*licenseRisk, i.frontendURL, orgSlug, projectSlug, asset.Slug, assetVersionSlug)),
		StatusID:    settings.DefaultStatusID,
		TrackerID:   settings.TrackerID,
	}

	return client.CreateIssue(ctx, issue)
}

func (i *RedmineIntegration) createFirstPartyVulnIssue(
	ctx context.Context,
	firstPartyVuln *models.FirstPartyVuln,
	asset models.Asset,
	client *Client,
	settings *models.RedmineIntegration,
	assetVersionSlug string,
	orgSlug string,
	projectSlug string,
	redmineProjectID int,
) (*Issue, error) {

	issue := &IssueCreateOptions{
		ProjectID:   redmineProjectID,
		Subject:     new(firstPartyVuln.Title()),
		Description: new(commonint.RenderMarkdownForFirstPartyVuln(*firstPartyVuln, i.frontendURL, orgSlug, projectSlug, asset.Slug, assetVersionSlug, false)),
		StatusID:    settings.DefaultStatusID,
		TrackerID:   settings.TrackerID,
	}

	return client.CreateIssue(ctx, issue)
}

func (i *RedmineIntegration) UpdateIssue(
	ctx context.Context,
	org models.Org,
	project models.Project,
	asset models.Asset,
	assetVersionSlug string,
	vuln models.Vuln,
	refs *celrules.Refs,
	userAgent *string,
) error {
	repoID := utils.SafeDereference(asset.RepositoryID)
	if !strings.HasPrefix(repoID, "redmine:") {
		return nil
	}

	client, settings, _, err := i.getClientBasedOnAsset(ctx, asset)
	if err != nil {
		return fmt.Errorf("failed to get Redmine client for asset %s: %w", asset.ID, err)
	}

	ticketID, err := redmineTicketIDToIssueID(utils.SafeDereference(vuln.GetTicketID()))
	if err != nil {
		slog.Error("failed to parse Redmine ticket ID", "err", err, "ticketID", utils.SafeDereference(vuln.GetTicketID()))
		return fmt.Errorf("failed to parse Redmine ticket ID: %w", err)
	}

	switch v := vuln.(type) {
	case *models.DependencyVuln:
		err = i.updateDependencyVulnTicket(ctx, v, ticketID, asset, refs, client, settings, assetVersionSlug, org.Slug, project.Slug)
	case *models.FirstPartyVuln:
		err = i.updateFirstPartyVulnTicket(ctx, v, ticketID, asset, client, settings, assetVersionSlug, org.Slug, project.Slug)
	}

	if err != nil {
		//check if err is 404 - if so, we can not reopen the issue
		if _, ok := errors.AsType[*IssueNotFoundError](err); ok {
			// we can not reopen the issue - it is deleted
			vulnEvent := models.NewFalsePositiveEvent(vuln.GetID(), vuln.GetType(), "system", "This Vulnerability is marked as a false positive due to deletion", dtos.VulnerableCodeNotInExecutePath, false, userAgent)
			// save the event
			return i.aggregatedVulnRepository.ApplyAndSave(ctx, nil, vuln, &vulnEvent)
		}
		return err
	}

	return nil
}

func (i *RedmineIntegration) updateDependencyVulnTicket(
	ctx context.Context,
	dependencyVuln *models.DependencyVuln,
	ticketID int,
	asset models.Asset,
	refs *celrules.Refs,
	client *Client,
	settings *models.RedmineIntegration,
	assetVersionSlug string,
	orgSlug string,
	projectSlug string,
) error {
	riskMetrics, vector := vulndb.RiskCalculation(dependencyVuln.CVE, asset.Environmental)
	exp := vulndb.Explain(*dependencyVuln, asset, vector, riskMetrics)
	priority := riskToPriorityID(*settings, *dependencyVuln.RiskAssessment)
	componentTree := FormatComponentTree(*settings, dependencyVuln)

	expectedState, err := commonint.LoadExpectedIssueState(ctx, i.assetVersionRepository, asset, dependencyVuln, refs)
	if err != nil {
		return err
	}
	expectedIssueState, err := expectedIssueStateToID(ctx, client, ticketID, *settings, expectedState)
	if err != nil {
		slog.Warn("failed to get expected issue state for dependency vuln, status will not be updated", "err", err, "vulnID", dependencyVuln.GetID(), "ticketID", ticketID)
		expectedIssueState = nil
	}

	issue := &IssueEditOptions{
		Subject:     new(fmt.Sprintf("%s found in %s", dependencyVuln.CVEID, utils.RemovePrefixInsensitive(dependencyVuln.ComponentPurl, "pkg:"))),
		Description: new(exp.Markdown(i.frontendURL, orgSlug, projectSlug, asset.Slug, assetVersionSlug, componentTree, false)),
		StatusID:    expectedIssueState,
		PriorityID:  priority,
	}

	return client.EditIssue(ctx, ticketID, issue)
}

func (i *RedmineIntegration) updateFirstPartyVulnTicket(
	ctx context.Context,
	firstPartyVuln *models.FirstPartyVuln,
	ticketID int,
	asset models.Asset,
	client *Client,
	settings *models.RedmineIntegration,
	assetVersionSlug string,
	orgSlug string,
	projectSlug string,
) error {
	expectedIssueState, err := expectedIssueStateToID(ctx, client, ticketID, *settings, commonint.GetExpectedIssueStateForFirstPartyVuln(asset, firstPartyVuln))
	if err != nil {
		slog.Warn("failed to get expected issue state for first party vuln, status will not be updated", "err", err, "vulnID", firstPartyVuln.GetID(), "ticketID", ticketID)
		expectedIssueState = nil
	}

	issue := &IssueEditOptions{
		Subject:     new(firstPartyVuln.Title()),
		Description: new(commonint.RenderMarkdownForFirstPartyVuln(*firstPartyVuln, i.frontendURL, orgSlug, projectSlug, asset.Slug, assetVersionSlug, false)),
		StatusID:    expectedIssueState,
	}

	return client.EditIssue(ctx, ticketID, issue)
}

func (i *RedmineIntegration) GetUsers(org models.Org) []dtos.User {
	// Redmine integration does not have users in the same way as GitLab or GitHub
	return nil
}
func (i *RedmineIntegration) GetID() shared.IntegrationID {
	return shared.RedmineIntegrationID
}

func (i *RedmineIntegration) TestAndSave(ctx shared.Context) error {
	var data struct {
		URL     string `json:"url"`
		Token   string `json:"token"`
		Name    string `json:"name"`
		Tracker string `json:"tracker"`
	}

	if err := ctx.Bind(&data); err != nil {
		return ctx.JSON(400, "invalid request data")
	}
	if data.URL == "" || data.Token == "" {
		return ctx.JSON(400, "url and token are required")
	}
	redmineIntegration := &models.RedmineIntegration{
		URL:         data.URL,
		AccessToken: data.Token,
		Name:        data.Name,
		OrgID:       (shared.GetOrg(ctx).GetID()),
	}

	client, err := NewRedmineClient(data.Token, data.URL)
	if err != nil {
		slog.Error("failed to create Redmine client", "err", err)
		return ctx.JSON(400, fmt.Sprintf("invalid Redmine integration data: %v", err))
	}

	tracker, err := getTracker(ctx.Request().Context(), client, data.Tracker)
	if err != nil {
		return ctx.JSON(400, fmt.Sprintf("failed to fetch trackers from Redmine: %v", err))
	}
	redmineIntegration.TrackerID = tracker.ID

	if err := i.redmineIntegrationRepository.Save(context.Background(), nil, redmineIntegration); err != nil {
		return err
	}
	return ctx.JSON(200, transformer.ObfuscateRedmineIntegrations(*redmineIntegration))
}

// fetches the tracker from Redmine based on the provided tracker name or ID
func getTracker(ctx context.Context, client *Client, tracker string) (*Tracker, error) {
	trackers, err := client.FetchIssueTrackers(ctx)
	if err != nil {
		slog.Error("failed to fetch trackers from Redmine", "err", err)
		return nil, fmt.Errorf("failed to fetch trackers from Redmine: %v", err)
	}

	for _, t := range trackers {
		if t.Name == tracker || strconv.Itoa(t.ID) == tracker {
			return t, nil
		}
	}
	return nil, fmt.Errorf("tracker %s not found in Redmine", tracker)
}

func (i *RedmineIntegration) GetIntegrationProperties(ctx shared.Context) error {
	integrationID := ctx.Param("redmine_integration_id")
	integrationUUID, err := uuid.Parse(integrationID)
	if err != nil {
		slog.Error("invalid Redmine integration ID", "err", err, "integrationID", integrationID)
		return ctx.JSON(400, fmt.Sprintf("invalid Redmine integration ID: %v", err))
	}

	client, err := i.getClientBasedOnIntegrationID(ctx.Request().Context(), integrationUUID)
	if err != nil {
		slog.Error("failed to get Redmine client", "err", err)
		return ctx.JSON(400, fmt.Sprintf("failed to get Redmine client: %v", err))
	}

	trackers, err := client.FetchIssueTrackers(ctx.Request().Context())
	if err != nil {
		slog.Error("failed to fetch trackers from Redmine", "err", err)
		return ctx.JSON(400, fmt.Sprintf("failed to fetch trackers from Redmine: %v", err))
	}
	statuses, err := client.FetchIssueStatuses(ctx.Request().Context())
	if err != nil {
		slog.Error("failed to fetch statuses from Redmine", "err", err)
		return ctx.JSON(400, fmt.Sprintf("failed to fetch statuses from Redmine: %v", err))
	}
	priorities, err := client.FetchIssuePriorities(ctx.Request().Context())
	if err != nil {
		slog.Error("failed to fetch priorities from Redmine", "err", err)
		return ctx.JSON(400, fmt.Sprintf("failed to fetch priorities from Redmine: %v", err))
	}

	trackersDTO := utils.Map(trackers, func(t *Tracker) dtos.RedmineTracker {
		return dtos.RedmineTracker{
			ID:   t.ID,
			Name: t.Name,
		}
	})
	statusesDTO := transform(statuses, func(s *IssueStatus) dtos.RedmineStatus {
		return dtos.RedmineStatus{
			ID:   s.ID,
			Name: s.Name,
		}
	})
	prioritiesDTO := transform(priorities, func(p *Priority) dtos.RedminePriority {
		return dtos.RedminePriority{
			ID:   p.ID,
			Name: p.Name,
		}
	})

	return ctx.JSON(200, &dtos.RedmineIntegrationProperties{
		Trackers:   trackersDTO,
		Statuses:   statusesDTO,
		Priorities: prioritiesDTO,
	})
}

func (i *RedmineIntegration) UpdateIntegrationSettings(ctx shared.Context) error {
	integrationID := ctx.Param("redmine_integration_id")
	integrationUUID, err := uuid.Parse(integrationID)
	if err != nil {
		slog.Error("invalid Redmine integration ID", "err", err, "integrationID", integrationID)
		return ctx.JSON(400, fmt.Sprintf("invalid Redmine integration ID: %v", err))
	}

	integration, err := i.redmineIntegrationRepository.Read(ctx.Request().Context(), nil, integrationUUID)
	if err != nil {
		slog.Error("failed to get Redmine integration", "err", err, "integrationID", integrationUUID)
		return ctx.JSON(400, fmt.Sprintf("failed to get Redmine integration: %v", err))
	}

	var data struct {
		TrackerID          int    `json:"trackerId"`
		DefaultStatusID    *int   `json:"defaultStatusId"`
		CloseStatusID      *int   `json:"closeStatusId"`
		LowPriorityID      *int   `json:"lowPriorityId"`
		MediumPriorityID   *int   `json:"mediumPriorityId"`
		HighPriorityID     *int   `json:"highPriorityId"`
		CriticalPriorityID *int   `json:"criticalPriorityId"`
		MermaidIntegration string `json:"mermaidIntegration"`
	}

	if err := ctx.Bind(&data); err != nil {
		return ctx.JSON(400, "invalid request data")
	}

	integration.TrackerID = data.TrackerID
	integration.DefaultStatusID = data.DefaultStatusID
	integration.CloseStatusID = data.CloseStatusID
	integration.LowPriorityID = data.LowPriorityID
	integration.MediumPriorityID = data.MediumPriorityID
	integration.HighPriorityID = data.HighPriorityID
	integration.CriticalPriorityID = data.CriticalPriorityID
	if data.MermaidIntegration != "none" && data.MermaidIntegration != "macro" && data.MermaidIntegration != "commonmark" {
		return ctx.JSON(400, "invalid mermaidIntegration value")
	}
	integration.MermaidIntegration = models.MermaidIntegrationType(data.MermaidIntegration)

	if err := i.redmineIntegrationRepository.Save(ctx.Request().Context(), nil, &integration); err != nil {
		slog.Error("failed to save Redmine integration", "err", err)
		return ctx.JSON(400, fmt.Sprintf("failed to save Redmine integration: %v", err))
	}

	return ctx.JSON(200, transformer.ObfuscateRedmineIntegrations(integration))
}

func expectedIssueStateToID(
	ctx context.Context,
	client *Client,
	ticketID int,
	settings models.RedmineIntegration,
	state commonint.ExpectedIssueState,
) (*int, error) {
	switch state {
	case commonint.ExpectedIssueStateClosed:
		return settings.CloseStatusID, nil
	default:
		if settings.DefaultStatusID == nil {
			issue, err := client.FetchIssue(ctx, ticketID)
			if err != nil {
				return nil, fmt.Errorf("failed to fetch Redmine issue %d: %w", ticketID, err)
			}

			tracker, err := getTracker(ctx, client, strconv.Itoa(issue.Tracker.ID))
			if err != nil {
				return nil, fmt.Errorf("failed to fetch tracker for Redmine issue %d: %w", ticketID, err)
			}
			return &tracker.DefaultStatus.ID, nil
		} else {
			return settings.DefaultStatusID, nil
		}
	}
}

func riskToPriorityID(settings models.RedmineIntegration, risk float64) *int {
	switch {
	case risk < 4:
		return settings.LowPriorityID
	case risk < 7:
		return settings.MediumPriorityID
	case risk < 9:
		return settings.HighPriorityID
	default:
		return settings.CriticalPriorityID
	}
}

func transform[T, V any](ts []T, fn func(T) V) []V {
	result := make([]V, len(ts))
	for i, t := range ts {
		result[i] = fn(t)
	}
	return result
}
