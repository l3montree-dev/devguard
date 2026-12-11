package listeners

import (
	"context"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/shared"
)

func (runner *DaemonRunner) ingestVEXRules(ctx context.Context, tx shared.DB, assetsByID map[uuid.UUID]models.Asset, rulesByAssetID map[uuid.UUID][]models.VEXRule) error {
	assetIDs := make([]uuid.UUID, 0, len(rulesByAssetID))
	var newRules []models.VEXRule
	for assetID, rules := range rulesByAssetID {
		if len(rules) == 0 {
			continue
		}
		services.SetVEXRulesEnabledFromParanoidMode(rules, assetsByID[assetID].ParanoidMode)
		assetIDs = append(assetIDs, assetID)
		newRules = append(newRules, rules...)
	}
	if len(assetIDs) == 0 {
		return nil
	}

	_, err := services.StoreVEXRules(ctx, runner.vexRuleRepository, tx, newRules)
	return err
}
