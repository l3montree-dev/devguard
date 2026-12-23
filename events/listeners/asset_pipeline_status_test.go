// Copyright (C) 2026 l3montree GmbH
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

package listeners

import (
	"testing"
	"time"

	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
)

func TestAssetPipelineStatus(t *testing.T) {
	earlier := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	later := earlier.Add(time.Minute)
	steps := []assetPipelineStep{{topic: "pipeline.a", stage: "A"}, {topic: "pipeline.b", stage: "B"}, {topic: "pipeline.c", stage: "C"}}

	finished := func(id int64, topic events.NotifyTopic, state rivertype.JobState, at time.Time) events.Job {
		return events.Job{ID: id, Topic: topic, State: state, AttemptedAt: &earlier, FinalizedAt: &at}
	}
	unfinished := func(topic events.NotifyTopic, state rivertype.JobState) events.Job {
		return events.Job{Topic: topic, State: state}
	}

	tests := []struct {
		name         string
		jobs         []events.Job
		running      bool
		lastFinished *int64
		states       []dtos.PipelineStepState
	}{
		{"no jobs", nil, false, nil,
			[]dtos.PipelineStepState{dtos.PipelineStepNotRun, dtos.PipelineStepNotRun, dtos.PipelineStepNotRun}},
		{"steps after an unfinished one wait, even if they finished in an earlier run",
			[]events.Job{finished(1, "pipeline.a", rivertype.JobStateCompleted, later), unfinished("pipeline.b", rivertype.JobStateRunning), finished(2, "pipeline.c", rivertype.JobStateCompleted, earlier)},
			true, new(int64(1)),
			[]dtos.PipelineStepState{dtos.PipelineStepCompleted, dtos.PipelineStepRunning, dtos.PipelineStepWaiting}},
		{"overlapping runs",
			[]events.Job{unfinished("pipeline.a", rivertype.JobStateRetryable), unfinished("pipeline.c", rivertype.JobStateAvailable)},
			true, nil,
			[]dtos.PipelineStepState{dtos.PipelineStepRetrying, dtos.PipelineStepWaiting, dtos.PipelineStepQueued}},
		{"discarded job",
			[]events.Job{finished(1, "pipeline.a", rivertype.JobStateDiscarded, later)},
			false, new(int64(1)),
			[]dtos.PipelineStepState{dtos.PipelineStepFailed, dtos.PipelineStepNotRun, dtos.PipelineStepNotRun}},
		{"a job which is not a step still counts as running",
			[]events.Job{unfinished(events.TopicSBOMCreated, rivertype.JobStateRunning)},
			true, nil,
			[]dtos.PipelineStepState{dtos.PipelineStepNotRun, dtos.PipelineStepNotRun, dtos.PipelineStepNotRun}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status := assetPipelineStatus(steps, tt.jobs)
			assert.Equal(t, tt.running, status.Running)
			assert.Equal(t, tt.lastFinished, status.LastFinishedJobID)
			states := make([]dtos.PipelineStepState, 0, len(status.Steps))
			for _, step := range status.Steps {
				states = append(states, step.State)
			}
			assert.Equal(t, tt.states, states)
		})
	}
}
