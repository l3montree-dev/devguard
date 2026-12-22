package tests

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/events"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/fx/fxtest"
)

func TestQueueLatestJobs(t *testing.T) {
	pool, terminate := InitRawDatabaseContainer("../initdb.sql")
	defer terminate()

	ctx := context.Background()
	migrator, err := rivermigrate.New(riverpgxv5.New(pool), nil)
	require.NoError(t, err)
	_, err = migrator.Migrate(ctx, rivermigrate.DirectionUp, nil)
	require.NoError(t, err)

	queue, err := events.NewQueue(fxtest.NewLifecycle(t), pool)
	require.NoError(t, err)

	assetID, otherAssetID := uuid.New(), uuid.New()
	enqueue := func(topic events.NotifyTopic, payload any) {
		require.NoError(t, queue.Notify(ctx, nil, topic, payload, nil))
	}
	finishAll := func() {
		_, err := pool.Exec(ctx, `UPDATE river_job SET state = 'completed', attempted_at = now(), finalized_at = now() WHERE finalized_at IS NULL`)
		require.NoError(t, err)
	}

	enqueue(events.TopicPipelineSyncTickets, events.AssetPipelinePayload{AssetID: assetID})
	enqueue(events.TopicPipelineCollectStats, events.AssetPipelinePayload{AssetID: assetID})
	finishAll()
	enqueue(events.TopicPipelineCollectStats, events.AssetPipelinePayload{AssetID: assetID})
	enqueue(events.TopicSBOMCreated, events.ArtifactPayload{AssetID: assetID, AssetVersionName: "main"})
	enqueue(events.TopicPipelineApplyVEXRules, events.AssetPipelinePayload{AssetID: otherAssetID})

	jobs, err := queue.LatestJobs(ctx, events.AssetPayload{AssetID: assetID})
	require.NoError(t, err)

	states := make(map[events.NotifyTopic]rivertype.JobState, len(jobs))
	for _, job := range jobs {
		states[job.Topic] = job.State
		assert.NotZero(t, job.ID)
		assert.Equal(t, job.State == rivertype.JobStateCompleted, job.FinalizedAt != nil)
	}
	assert.Len(t, jobs, 3)
	assert.Equal(t, map[events.NotifyTopic]rivertype.JobState{
		events.TopicPipelineSyncTickets:  rivertype.JobStateCompleted,
		events.TopicPipelineCollectStats: rivertype.JobStateAvailable,
		events.TopicSBOMCreated:          rivertype.JobStateAvailable,
	}, states)
}
