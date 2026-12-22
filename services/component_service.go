package services

import (
	"context"
	_ "embed"
	"log/slog"
	"time"

	"github.com/l3montree-dev/devguard/database/models"
	databasetypes "github.com/l3montree-dev/devguard/database/types"
	"github.com/l3montree-dev/devguard/licenses"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/package-url/packageurl-go"
	"github.com/pkg/errors"
)

type ComponentService struct {
	componentRepository        shared.ComponentRepository
	sbomRepository             shared.SBOMRepository
	openSourceInsightsService  shared.OpenSourceInsightService
	componentProjectRepository shared.ComponentProjectRepository
}

var _ shared.ComponentService = (*ComponentService)(nil) // Ensure ComponentService implements shared.ComponentService interface

func NewComponentService(openSourceInsightsService shared.OpenSourceInsightService, componentProjectRepository shared.ComponentProjectRepository, componentRepository shared.ComponentRepository, sbomRepository shared.SBOMRepository) *ComponentService {

	return &ComponentService{
		componentRepository:        componentRepository,
		sbomRepository:             sbomRepository,
		componentProjectRepository: componentProjectRepository,
		openSourceInsightsService:  openSourceInsightsService,
	}
}

func (s *ComponentService) RefreshComponentProjectInformation(ctx context.Context, project models.ComponentProject) {
	projectKey := project.ProjectKey
	projectResp, err := s.openSourceInsightsService.GetProject(ctx, projectKey)
	if err != nil {
		slog.Warn("could not get project information", "err", err, "projectKey", projectKey)
		return
	}

	var jsonbScorecard *databasetypes.JSONB = nil
	if projectResp.Scorecard != nil {
		jsonb, err := databasetypes.JSONBFromStruct(*projectResp.Scorecard)
		if err != nil {
			slog.Warn("could not convert scorecard to jsonb", "err", err)
		} else {
			jsonbScorecard = &jsonb
		}
	}

	// update the project information
	project.StarsCount = projectResp.StarsCount
	project.ForksCount = projectResp.ForksCount
	project.License = projectResp.License
	project.Description = projectResp.Description
	project.Homepage = projectResp.Homepage
	project.ScoreCard = jsonbScorecard
	// keep the score column in sync with the scorecard, the dependency table reads it
	project.ScoreCardScore = nil
	if projectResp.Scorecard != nil {
		project.ScoreCardScore = &projectResp.Scorecard.OverallScore
	}

	// save the project
	if err := s.componentProjectRepository.Save(ctx, nil, &project); err != nil {
		slog.Warn("could not save project", "err", err)
	} else {
		slog.Info("updated project", "projectKey", projectKey)
	}
}

func (s *ComponentService) GetLicense(ctx context.Context, component models.Component) (models.Component, error) {
	pURL := component.ID
	parsedPurl, err := packageurl.FromString(pURL)
	if err != nil {
		// swallow the error
		component.License = new("unknown")
		return component, nil
	}

	// check the pURL type, if its a debian or alpine package we get the license from memory
	switch parsedPurl.Type {
	case "deb":
		l := licenses.GetDebianLicense(parsedPurl)
		if l == "" {
			slog.Warn("could not get license information", "err", err, "purl", pURL)
			component.License = new("unknown")
		} else {
			component.License = &l
		}
	case "apk":
		l := licenses.GetAlpineLicense(parsedPurl)
		if l == "" {
			slog.Warn("could not get license information", "err", err, "purl", pURL)
			component.License = new("unknown")
		} else {
			component.License = &l
		}
	default:
		resp, err := s.openSourceInsightsService.GetVersion(
			ctx,
			parsedPurl,
		)

		if errors.Is(err, ErrEcosystemNotSupported) || errors.Is(err, ErrVersionNotFound) {
			component.License = new("unknown")
			return component, nil
		}
		if err != nil {
			// the license stays nil, so the component is retried
			return component, err
		}

		if len(resp.Licenses) > 0 {
			component.License = &resp.Licenses[0]
			component.Published = &resp.PublishedAt
		} else {
			component.License = new("unknown")
		}
	}
	return component, nil
}

func (s *ComponentService) FetchComponentProject(ctx context.Context, component models.Component) (models.Component, error) {
	pURL := component.ID
	parsedPurl, err := packageurl.FromString(pURL)
	if err != nil {
		return component, nil
	}

	resp, err := s.openSourceInsightsService.GetVersion(
		ctx,
		parsedPurl,
	)
	if err != nil {
		slog.Warn("could not get version information for component project", "err", err, "purl", pURL)
		return component, nil
	}

	for _, project := range resp.RelatedProjects {
		if project.RelationType == "SOURCE_REPO" {
			projectKey := project.ProjectKey.ID

			projectResp, err := s.openSourceInsightsService.GetProject(ctx, projectKey)
			if err != nil {
				slog.Warn("could not get project information", "err", err, "projectKey", projectKey)
				return component, nil
			}

			var jsonbScorecard *databasetypes.JSONB = nil
			var scoreCardScore *float64 = nil
			if projectResp.Scorecard != nil {
				jsonb, err := databasetypes.JSONBFromStruct(*projectResp.Scorecard)
				scoreCardScore = &projectResp.Scorecard.OverallScore
				if err != nil {
					slog.Warn("could not convert scorecard to jsonb", "err", err)
				} else {
					jsonbScorecard = &jsonb
				}
			}

			component.ComponentProject = &models.ComponentProject{
				ProjectKey:     projectKey,
				StarsCount:     projectResp.StarsCount,
				ForksCount:     projectResp.ForksCount,
				License:        projectResp.License,
				Description:    projectResp.Description,
				Homepage:       projectResp.Homepage,
				ScoreCard:      jsonbScorecard,
				ScoreCardScore: scoreCardScore,
			}
			component.ComponentProjectKey = &projectKey
			break
		}
	}
	return component, nil
}

// GetAndSaveLicenseInformation fetches the licenses of the components which have none yet - the license risks follow in their own pipeline step
func (s *ComponentService) GetAndSaveLicenseInformation(ctx context.Context, tx shared.DB, assetVersion models.AssetVersion, artifactName *string) ([]models.Component, error) {
	var sboms []models.SBOM
	var err error
	if artifactName != nil {
		sboms, err = s.sbomRepository.FindByArtifact(ctx, tx, assetVersion.ID, *artifactName)
	} else {
		sboms, err = s.sbomRepository.FindByAssetVersion(ctx, tx, assetVersion.ID)
	}
	if err != nil {
		return nil, errors.Wrap(err, "could not load sboms")
	}

	forest := make(normalize.MerkleForest, 0, len(sboms))
	for _, sbom := range sboms {
		tree, err := s.sbomRepository.LoadTree(ctx, tx, sbom.RootSubtreeHash)
		if err != nil {
			return nil, errors.Wrap(err, "could not load sbom tree")
		}
		forest = append(forest, tree)
	}

	ids := forest.ComponentIDs()
	known, err := s.componentRepository.FindByIDs(ctx, tx, ids)
	if err != nil {
		return nil, errors.Wrap(err, "could not load components")
	}
	byID := make(map[string]models.Component, len(known))
	for _, component := range known {
		byID[component.ID] = component
	}

	// a component with no row yet has no licence either, so it always needs fetching
	componentsNeedingEnrichment := make([]models.Component, 0)
	for _, id := range ids {
		component, exists := byID[id]
		if !exists {
			component = models.Component{ID: id}
		}
		if component.NeedsEnrichment() {
			componentsNeedingEnrichment = append(componentsNeedingEnrichment, component)
		}
	}

	if len(componentsNeedingEnrichment) == 0 {
		slog.Info("no components without license found, skipping license fetch")
		return known, nil
	}

	components, err := s.EnrichComponents(ctx, tx, componentsNeedingEnrichment)
	if err != nil {
		return nil, err
	}

	// the freshly fetched ones, plus those that already had a licence
	allComponents := components
	refreshed := make(map[string]bool, len(components))
	for _, component := range components {
		refreshed[component.ID] = true
	}
	for _, id := range ids {
		if component, exists := byID[id]; exists && !refreshed[id] {
			allComponents = append(allComponents, component)
		}
	}

	return allComponents, nil
}

const maxEnrichmentBackoff = 30 * 24 * time.Hour

// doubles with every failed attempt in a row, starting at one hour
func enrichmentBackoff(attempts int) time.Duration {
	backoff := time.Hour
	for i := 1; i < attempts && backoff < maxEnrichmentBackoff; i++ {
		backoff *= 2
	}
	return min(backoff, maxEnrichmentBackoff)
}

// EnrichComponents fetches the license and the project of the components from deps.dev and saves them
func (s *ComponentService) EnrichComponents(ctx context.Context, tx shared.DB, components []models.Component) ([]models.Component, error) {
	slog.Info("getting license information for components", "amount", len(components))
	errGroup := utils.ErrGroup[models.Component](10)
	for _, component := range components {
		errGroup.Go(func() (models.Component, error) {
			comp, err := s.GetLicense(ctx, component)
			if err != nil {
				slog.Warn("could not get license information", "err", err, "purl", comp.ID)
				comp.EnrichmentAttempts++
				comp.EnrichmentError = new(err.Error())
				comp.EnrichmentNextTry = new(time.Now().Add(enrichmentBackoff(comp.EnrichmentAttempts)))
				return comp, nil
			}
			comp.EnrichmentAttempts = 0
			comp.EnrichmentError = nil
			comp.EnrichmentNextTry = nil
			return s.FetchComponentProject(ctx, comp)
		})
	}

	enriched, err := errGroup.WaitAndCollect()
	if err != nil {
		return nil, err
	}

	if err := s.componentRepository.SaveBatch(ctx, tx, enriched); err != nil {
		return nil, err
	}
	return enriched, nil
}
