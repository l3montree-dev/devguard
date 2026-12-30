package listeners

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestRunVEXRuleRecommendationDaemonFailingAfterTheFirstBatch(t *testing.T) {
	vuln := models.DependencyVuln{CVEID: "CVE-2026-1001", ComponentPurl: "pkg:npm/lib@1.0.0"}
	vuln.ID = uuid.New()

	configService := mocks.NewConfigService(t)
	configService.EXPECT().GetJSONConfig(mock.Anything, vexRuleRecommendationLastRunKey, mock.Anything).Return(gorm.ErrRecordNotFound)
	vexRuleRepository := mocks.NewVEXRuleRepository(t)
	vexRuleRepository.EXPECT().FindVulnerabilitiesOfChangedDatasetRules(mock.Anything, mock.Anything, mock.Anything).Return([]string{vuln.CVEID}, nil)
	vexRuleRepository.EXPECT().FindDatasetRuleOwners(mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
	vexRuleRepository.EXPECT().FindDatasetRuleCandidates(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
	dependencyVulnRepository := mocks.NewDependencyVulnRepository(t)
	dependencyVulnRepository.EXPECT().GetArtifactsByVulnIDs(mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
	dependencyVulnRepository.EXPECT().GetOpenVulns(mock.Anything, mock.Anything, []string{vuln.CVEID}, recommendationBatchSize).
		Return(func(yield func([]models.DependencyVuln, error) bool) {
			if yield([]models.DependencyVuln{vuln}, nil) {
				yield(nil, errors.New("connection lost"))
			}
		})
	recommendationRepository := mocks.NewVEXRuleRecommendationRepository(t)
	recommendationRepository.EXPECT().ReplaceByDependencyVulnIDs(mock.Anything, mock.Anything, []uuid.UUID{vuln.ID}, mock.Anything).Return(nil).Once()

	runner := &DaemonRunner{
		configService:                   configService,
		vexRuleRepository:               vexRuleRepository,
		vexRuleRecommendationRepository: recommendationRepository,
		dependencyVulnRepository:        dependencyVulnRepository,
	}
	require.ErrorContains(t, runner.RunVEXRuleRecommendationDaemon(context.Background()), "connection lost")
	configService.AssertNotCalled(t, "SetJSONConfig", mock.Anything, mock.Anything, mock.Anything)
}
