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
	"slices"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/pkg/errors"
)

// Deletes the copies their dataset no longer lists and copies the recommendations reaching the threshold of their asset
// into the asset rules, only those change the state of a vuln.
func (runner *DaemonRunner) RunVEXRuleRecommendationApplyDaemon(ctx context.Context) error {
	assets, err := runner.assetRepository.GetAllAssetsFromDB(ctx, nil)
	if err != nil {
		return errors.Wrap(err, "failed to fetch the assets")
	}
	var errs []error
	if err := runner.deleteUnlistedRecommendedVEXRules(ctx, utils.Map(assets, func(asset models.Asset) uuid.UUID { return asset.ID })); err != nil {
		errs = append(errs, errors.Wrap(err, "failed to delete the unlisted recommended rules"))
	}
	// only few assets have recommendations, a query per asset took seconds
	var recommendedAssetIDs []uuid.UUID
	if err := runner.db.WithContext(ctx).Model(&models.VEXRuleRecommendation{}).Distinct("asset_id").Pluck("asset_id", &recommendedAssetIDs).Error; err != nil {
		return goerrors.Join(append(errs, errors.Wrap(err, "failed to fetch the assets with recommendations"))...)
	}
	for _, asset := range assets {
		if !slices.Contains(recommendedAssetIDs, asset.ID) {
			continue
		}
		if err := runner.applyVEXRuleRecommendations(ctx, asset); err != nil {
			errs = append(errs, errors.Wrapf(err, "failed to apply the recommendations of asset %s", asset.ID))
		}
	}
	return goerrors.Join(errs...)
}

func (runner *DaemonRunner) deleteUnlistedRecommendedVEXRules(ctx context.Context, assetIDs []uuid.UUID) error {
	tx := runner.db.Begin() // nosemgrep: tx-begin-without-defer-rollback
	if err := services.DeleteUnlistedRecommendedVEXRules(ctx, tx, runner.vexRuleRepository, runner.dependencyVulnRepository, assetIDs); err != nil {
		tx.Rollback()
		return err
	}
	runner.finishTx(tx)
	return nil
}

func (runner *DaemonRunner) applyVEXRuleRecommendations(ctx context.Context, asset models.Asset) error {
	applied, err := services.CopyAutoApplicableRecommendations(ctx, nil, runner.vexRuleRepository, runner.vexRuleRecommendationRepository, asset)
	if err != nil || len(applied) == 0 {
		return err
	}
	runner.applyVEXRules(ctx, asset, applied)
	slog.Info("applied VEX rule recommendations", "assetID", asset.ID, "rules", len(applied))
	return nil
}
