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
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events"
	"github.com/riverqueue/river/rivertype"
)

func (runner *DaemonRunner) AssetPipelineStatus(ctx context.Context, assetID uuid.UUID) (dtos.AssetPipelineDTO, error) {
	jobs, err := runner.broker.LatestJobs(ctx, events.AssetPayload{AssetID: assetID})
	if err != nil {
		return dtos.AssetPipelineDTO{}, err
	}
	return assetPipelineStatus(runner.assetPipelineSteps(), jobs), nil
}

func assetPipelineStatus(steps []assetPipelineStep, jobs []events.Job) dtos.AssetPipelineDTO {
	status := dtos.AssetPipelineDTO{Steps: make([]dtos.AssetPipelineStepDTO, 0, len(steps))}

	var lastFinishedAt time.Time
	jobByTopic := make(map[events.NotifyTopic]events.Job, len(jobs))
	for _, job := range jobs {
		jobByTopic[job.Topic] = job
		if job.FinalizedAt == nil {
			status.Running = true
		} else if status.LastFinishedJobID == nil || job.FinalizedAt.After(lastFinishedAt) {
			lastFinishedAt = *job.FinalizedAt
			status.LastFinishedJobID = &job.ID
		}
	}

	earlierStepUnfinished := false
	for _, step := range steps {
		job, found := jobByTopic[step.topic]
		dto := dtos.AssetPipelineStepDTO{Name: step.stage, State: dtos.PipelineStepNotRun}
		switch {
		case found && job.FinalizedAt == nil:
			dto.State = unfinishedStepState(job.State)
			dto.StartedAt = job.AttemptedAt
			earlierStepUnfinished = true
		case earlierStepUnfinished:
			dto.State = dtos.PipelineStepWaiting
		case found:
			dto.State = dtos.PipelineStepFailed
			if job.State == rivertype.JobStateCompleted {
				dto.State = dtos.PipelineStepCompleted
			}
			dto.StartedAt = job.AttemptedAt
			dto.FinishedAt = job.FinalizedAt
		}
		status.Steps = append(status.Steps, dto)
	}
	return status
}

func unfinishedStepState(state rivertype.JobState) dtos.PipelineStepState {
	switch state {
	case rivertype.JobStateRunning:
		return dtos.PipelineStepRunning
	case rivertype.JobStateRetryable:
		return dtos.PipelineStepRetrying
	default:
		return dtos.PipelineStepQueued
	}
}
