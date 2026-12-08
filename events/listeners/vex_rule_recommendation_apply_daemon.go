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
	goerrors "errors"
	"log/slog"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/pkg/errors"
)

// Copies the recommendations reaching the threshold of their asset into the asset rules, only those change the
// state of a vuln. A copied rule stays, even if its dataset withdraws the statement later.
func (runner *DaemonRunner) RunVEXRuleRecommendationApplyDaemon(ctx context.Context) error {
	assets, err := runner.assetRepository.GetAllAssetsFromDB(ctx, nil)
	if err != nil {
		return errors.Wrap(err, "failed to fetch the assets")
	}
	var errs []error
	for _, asset := range assets {
		if asset.RecommendationConfidenceThreshold == nil {
			continue
		}
		if err := runner.applyVEXRuleRecommendations(ctx, asset); err != nil {
			errs = append(errs, errors.Wrapf(err, "failed to apply the recommendations of asset %s", asset.ID))
		}
	}
	return goerrors.Join(errs...)
}

// An existing rule keeps what the user made of it, e.g. disabled.
func (runner *DaemonRunner) applyVEXRuleRecommendations(ctx context.Context, asset models.Asset) error {
	recommendations, err := runner.vexRuleRecommendationRepository.FindAutoApplicable(ctx, nil, asset.ID, *asset.RecommendationConfidenceThreshold)
	if err != nil || len(recommendations) == 0 {
		return err
	}
	existing, err := runner.vexRuleRepository.FindByAssetID(ctx, nil, asset.ID)
	if err != nil {
		return err
	}
	existingIDs := make(map[string]struct{}, len(existing))
	for _, rule := range existing {
		existingIDs[rule.ID] = struct{}{}
	}

	var applied []models.VEXRule
	for _, recommendation := range recommendations {
		rule, ok := transformer.RecommendationToVEXRule(recommendation, "system")
		if !ok {
			continue
		}
		if _, ok := existingIDs[rule.ID]; ok {
			continue
		}
		existingIDs[rule.ID] = struct{}{}
		applied = append(applied, rule)
	}
	if len(applied) == 0 {
		return nil
	}

	if err := runner.vexRuleRepository.CreateIfNotExists(ctx, nil, applied); err != nil {
		return errors.Wrap(err, "failed to copy the recommendations into the rules of the asset")
	}
	runner.applyVEXRules(ctx, asset, applied)
	slog.Info("applied VEX rule recommendations", "assetID", asset.ID, "rules", len(applied))
	return nil
}
