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

package celrules

import (
	"fmt"
	"log/slog"
	"sync"

	"github.com/google/cel-go/cel"
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
)

var artifactLabelCelEnv = sync.OnceValues(func() (*cel.Env, error) {
	env, err := withRefs(baseEnv())
	if err != nil {
		return nil, err
	}
	return env.Extend(cel.Variable("artifact", cel.AnyType))
})

func CompileArtifactLabelRule(expression string) (cel.Program, error) {
	env, err := artifactLabelCelEnv()
	if err != nil {
		return nil, fmt.Errorf("failed to create CEL environment: %w", err)
	}
	return compile(env, expression)
}

func ArtifactLabels(assetVersions []models.AssetVersion, labels []models.Label) map[uuid.UUID][]uuid.UUID {
	type rule struct {
		labelID uuid.UUID
		prg     cel.Program
	}
	rules := make([]rule, 0, len(labels))
	for _, label := range labels {
		if label.CelExpression == nil || *label.CelExpression == "" {
			continue
		}
		prg, err := CompileArtifactLabelRule(*label.CelExpression)
		if err != nil {
			slog.Warn("could not compile artifact label rule, skipping it", "labelID", label.ID, "err", err)
			continue
		}
		rules = append(rules, rule{labelID: label.ID, prg: prg})
	}

	refs := NewRefs(assetVersions)
	labelIDs := make(map[uuid.UUID][]uuid.UUID)
	for _, assetVersion := range assetVersions {
		activation, err := refs.Activation(assetVersion.ID)
		if err != nil {
			slog.Warn("could not evaluate artifact label rules", "assetVersionID", assetVersion.ID, "err", err)
			continue
		}

		// the activation is reused for every artifact of the asset version, CEL only reads it during the evaluation
		for _, artifact := range assetVersion.Artifacts {
			activation["artifact"] = artifact.ToCELMap()
			for _, rule := range rules {
				matches, err := evalBool(rule.prg, activation)
				if err != nil {
					slog.Warn("could not evaluate artifact label rule", "labelID", rule.labelID, "artifactID", artifact.ID, "err", err)
					continue
				}
				if matches {
					labelIDs[artifact.ID] = append(labelIDs[artifact.ID], rule.labelID)
				}
			}
		}
	}
	return labelIDs
}
