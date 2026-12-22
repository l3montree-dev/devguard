package services

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/l3montree-dev/devguard/database/models"
	databasetypes "github.com/l3montree-dev/devguard/database/types"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/mocks"

	"github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestHandleComponent(t *testing.T) {
	t.Run("should set the license to unknown, if there is no license information", func(t *testing.T) {
		mockOpenSourceInsightService := mocks.NewOpenSourceInsightService(t)
		mockComponentProjectRepository := mocks.NewComponentProjectRepository(t)
		mockComponentRepository := mocks.NewComponentRepository(t)

		service := NewComponentService(mockOpenSourceInsightService, mockComponentProjectRepository, mockComponentRepository, nil)

		component := models.Component{
			ID:      "pkg:golang/gorm.io/gorm@v1.25.12",
			License: nil,
		}

		gormPurl, _ := packageurl.FromString("pkg:golang/gorm.io/gorm@v1.25.12")
		mockOpenSourceInsightService.On("GetVersion", mock.Anything, gormPurl).Return(dtos.OpenSourceInsightsVersionResponse{}, nil)

		actual, err := service.GetLicense(context.Background(), component)

		assert.NoError(t, err)
		assert.Equal(t, new("unknown"), actual.License)
	})
	t.Run("should also get alpine Licenses", func(t *testing.T) {
		mockOpenSourceInsightService := mocks.NewOpenSourceInsightService(t)
		mockComponentProjectRepository := mocks.NewComponentProjectRepository(t)
		mockComponentRepository := mocks.NewComponentRepository(t)

		service := NewComponentService(mockOpenSourceInsightService, mockComponentProjectRepository, mockComponentRepository, nil)

		component := models.Component{
			ID:      "pkg:apk/alpine/abiword-plugin-collab@3.0.0-r4",
			License: nil,
		}

		actual, err := service.GetLicense(context.Background(), component)
		fmt.Printf("License %s", *actual.License)
		assert.NoError(t, err)
		assert.NotEqual(t, new("unknown"), actual.License)
	})

	for _, permanentErr := range []error{ErrEcosystemNotSupported, ErrVersionNotFound} {
		t.Run("should set the license to unknown without retry on "+permanentErr.Error(), func(t *testing.T) {
			mockOpenSourceInsightService := mocks.NewOpenSourceInsightService(t)
			service := NewComponentService(mockOpenSourceInsightService, nil, nil, nil)

			gormPurl, _ := packageurl.FromString("pkg:golang/gorm.io/gorm@v1.25.12")
			mockOpenSourceInsightService.On("GetVersion", mock.Anything, gormPurl).Return(dtos.OpenSourceInsightsVersionResponse{}, fmt.Errorf("wrapped: %w", permanentErr))

			actual, err := service.GetLicense(context.Background(), models.Component{ID: gormPurl.String()})

			assert.NoError(t, err)
			assert.Equal(t, new("unknown"), actual.License)
		})
	}

	t.Run("should keep the license empty and return the error, if there is an error in the deps dev service", func(t *testing.T) {
		mockOpenSourceInsightService := mocks.NewOpenSourceInsightService(t)
		mockComponentProjectRepository := mocks.NewComponentProjectRepository(t)
		mockComponentRepository := mocks.NewComponentRepository(t)

		c := models.Component{
			ID:      "pkg:golang/gorm.io/gorm@v1.25.12",
			License: nil,
		}

		gormPurl, _ := packageurl.FromString("pkg:golang/gorm.io/gorm@v1.25.12")
		mockOpenSourceInsightService.On("GetVersion", mock.Anything, gormPurl).Return(dtos.OpenSourceInsightsVersionResponse{}, assert.AnError)
		service := NewComponentService(mockOpenSourceInsightService, mockComponentProjectRepository, mockComponentRepository, nil)

		actual, err := service.GetLicense(context.Background(), c)

		assert.ErrorIs(t, err, assert.AnError)
		assert.Nil(t, actual.License, "an empty license marks the component as not enriched yet, so it gets retried")
	})

	t.Run("should fetch the project information if there is a SOURCE_REPO defined in the related projects", func(t *testing.T) {
		mockOpenSourceInsightService := mocks.NewOpenSourceInsightService(t)
		mockComponentProjectRepository := mocks.NewComponentProjectRepository(t)
		mockComponentRepository := mocks.NewComponentRepository(t)

		c := models.Component{
			ID:      "pkg:golang/gorm.io/gorm@v1.25.12",
			License: nil,
		}

		gormPurl, _ := packageurl.FromString("pkg:golang/gorm.io/gorm@v1.25.12")
		mockOpenSourceInsightService.On("GetVersion", mock.Anything, gormPurl).Return(dtos.OpenSourceInsightsVersionResponse{
			RelatedProjects: []struct {
				ProjectKey struct {
					ID string "json:\"id\""
				} "json:\"projectKey\""
				RelationProvenance string "json:\"relationProvenance\""
				RelationType       string "json:\"relationType\""
			}{
				{
					ProjectKey: struct {
						ID string "json:\"id\""
					}{ID: "github/test/project"},
					RelationType: "SOURCE_REPO",
				},
			},
		}, nil)

		projectResponse := dtos.OpenSourceInsightsProjectResponse{
			ProjectKey: struct {
				ID string "json:\"id\""
			}{ID: "github/test/project"},
		}
		mockOpenSourceInsightService.On("GetProject", mock.Anything, "github/test/project").Return(projectResponse, nil)

		service := NewComponentService(mockOpenSourceInsightService, mockComponentProjectRepository, mockComponentRepository, nil)

		actual, err := service.FetchComponentProject(context.Background(), c)

		assert.NoError(t, err)
		assert.Equal(t, new("github/test/project"), actual.ComponentProjectKey)
	})
}

func TestEnrichComponents(t *testing.T) {
	gormPurl, _ := packageurl.FromString("pkg:golang/gorm.io/gorm@v1.25.12")

	t.Run("should record the error and schedule the next try with an exponential backoff", func(t *testing.T) {
		mockOpenSourceInsightService := mocks.NewOpenSourceInsightService(t)
		mockComponentRepository := mocks.NewComponentRepository(t)
		service := NewComponentService(mockOpenSourceInsightService, nil, mockComponentRepository, nil)

		mockOpenSourceInsightService.On("GetVersion", mock.Anything, gormPurl).Return(dtos.OpenSourceInsightsVersionResponse{}, assert.AnError)
		mockComponentRepository.On("SaveBatch", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		before := time.Now()
		enriched, err := service.EnrichComponents(context.Background(), nil, []models.Component{{ID: gormPurl.String(), EnrichmentAttempts: 2}})

		assert.NoError(t, err, "a failing component must not fail the others")
		assert.Len(t, enriched, 1)
		assert.Nil(t, enriched[0].License)
		assert.Equal(t, 3, enriched[0].EnrichmentAttempts)
		assert.Equal(t, assert.AnError.Error(), *enriched[0].EnrichmentError)
		assert.WithinDuration(t, before.Add(4*time.Hour), *enriched[0].EnrichmentNextTry, time.Minute)
	})

	t.Run("should clear the error after a successful enrichment", func(t *testing.T) {
		mockOpenSourceInsightService := mocks.NewOpenSourceInsightService(t)
		mockComponentRepository := mocks.NewComponentRepository(t)
		service := NewComponentService(mockOpenSourceInsightService, nil, mockComponentRepository, nil)

		mockOpenSourceInsightService.On("GetVersion", mock.Anything, gormPurl).Return(dtos.OpenSourceInsightsVersionResponse{Licenses: []string{"MIT"}}, nil)
		mockComponentRepository.On("SaveBatch", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		failedBefore := models.Component{ID: gormPurl.String(), EnrichmentAttempts: 3, EnrichmentError: new("timeout"), EnrichmentNextTry: new(time.Now())}
		enriched, err := service.EnrichComponents(context.Background(), nil, []models.Component{failedBefore})

		assert.NoError(t, err)
		assert.Equal(t, new("MIT"), enriched[0].License)
		assert.Zero(t, enriched[0].EnrichmentAttempts)
		assert.Nil(t, enriched[0].EnrichmentError)
		assert.Nil(t, enriched[0].EnrichmentNextTry)
	})
}

func TestEnrichmentBackoff(t *testing.T) {
	assert.Equal(t, time.Hour, enrichmentBackoff(1))
	assert.Equal(t, 2*time.Hour, enrichmentBackoff(2))
	assert.Equal(t, 8*time.Hour, enrichmentBackoff(4))
	assert.Equal(t, 128*time.Hour, enrichmentBackoff(8))
	assert.Equal(t, 256*time.Hour, enrichmentBackoff(9))
	assert.Equal(t, 720*time.Hour, enrichmentBackoff(1000), "must not overflow")
}

func TestHandleProject(t *testing.T) {
	t.Run("should save the project information", func(t *testing.T) {
		mockOpenSourceInsightService := mocks.NewOpenSourceInsightService(t)
		mockComponentProjectRepository := mocks.NewComponentProjectRepository(t)

		project := models.ComponentProject{
			ProjectKey: "github/test/project",
		}

		var scoreCard = dtos.Scorecard{
			Date: time.Now(),
			Repository: struct {
				Name   string "json:\"name\""
				Commit string "json:\"commit\""
			}{
				Name:   "test",
				Commit: "123",
			},
			Scorecard: struct {
				Version string "json:\"version\""
				Commit  string "json:\"commit\""
			}{
				Version: "1.0.0",
				Commit:  "123",
			},
		}

		jsonB := databasetypes.MustJSONBFromStruct(scoreCard)
		expectedProject := models.ComponentProject{
			ProjectKey:     "github/test/project",
			ScoreCard:      &jsonB,
			ScoreCardScore: new(0.0),
			Description:    "A test project",
			License:        "MIT",
		}

		projectResponse := dtos.OpenSourceInsightsProjectResponse{
			ProjectKey: struct {
				ID string "json:\"id\""
			}{ID: "github/test/project"},
			License:     "MIT",
			Description: "A test project",
			Homepage:    "",
			Scorecard:   &scoreCard,
		}

		mockOpenSourceInsightService.On("GetProject", mock.Anything, "github/test/project").Return(projectResponse, nil)

		mockComponentProjectRepository.On("Save", mock.Anything, mock.Anything, &expectedProject).Return(nil)

		service := NewComponentService(mockOpenSourceInsightService, mockComponentProjectRepository, nil, nil)
		service.RefreshComponentProjectInformation(context.Background(), project)
	})
}

func TestRefreshComponentProjectInformationScoreCardScore(t *testing.T) {
	t.Run("should store the overall scorecard score in the score column", func(t *testing.T) {
		mockOpenSourceInsightService := mocks.NewOpenSourceInsightService(t)
		mockComponentProjectRepository := mocks.NewComponentProjectRepository(t)

		projectResponse := dtos.OpenSourceInsightsProjectResponse{
			ProjectKey: struct {
				ID string "json:\"id\""
			}{ID: "github/test/project"},
			Scorecard: &dtos.Scorecard{OverallScore: 7.5},
		}
		mockOpenSourceInsightService.On("GetProject", mock.Anything, "github/test/project").Return(projectResponse, nil)

		var saved *models.ComponentProject
		mockComponentProjectRepository.On("Save", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			saved = args.Get(2).(*models.ComponentProject)
		}).Return(nil)

		service := NewComponentService(mockOpenSourceInsightService, mockComponentProjectRepository, nil, nil)
		service.RefreshComponentProjectInformation(context.Background(), models.ComponentProject{ProjectKey: "github/test/project"})

		if saved == nil || saved.ScoreCardScore == nil {
			t.Fatalf("expected ScoreCardScore to be set, got %+v", saved)
		}
		assert.InDelta(t, 7.5, *saved.ScoreCardScore, 0.0001)
	})
}
