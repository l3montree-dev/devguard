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

package dtos

import "time"

type PipelineStepState string

const (
	// PipelineStepNotRun - there is no job of the step within the job retention
	PipelineStepNotRun PipelineStepState = "notRun"
	// PipelineStepWaiting - an earlier step is still unfinished and will enqueue this one
	PipelineStepWaiting   PipelineStepState = "waiting"
	PipelineStepQueued    PipelineStepState = "queued"
	PipelineStepRunning   PipelineStepState = "running"
	PipelineStepRetrying  PipelineStepState = "retrying"
	PipelineStepCompleted PipelineStepState = "completed"
	PipelineStepFailed    PipelineStepState = "failed"
)

type AssetPipelineStepDTO struct {
	Name       string            `json:"name"`
	State      PipelineStepState `json:"state"`
	StartedAt  *time.Time        `json:"startedAt"`
	FinishedAt *time.Time        `json:"finishedAt"`
}

type AssetPipelineDTO struct {
	// Running is also true for jobs of the asset which are not a pipeline step, e.g. notifying the integrations
	Running bool `json:"running"`
	// LastFinishedJobID changes whenever a job finished - clients which poll detect runs they missed in between
	LastFinishedJobID *int64                 `json:"lastFinishedJobId"`
	Steps             []AssetPipelineStepDTO `json:"steps"`
}
