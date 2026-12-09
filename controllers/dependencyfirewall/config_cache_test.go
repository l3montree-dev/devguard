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

package dependencyfirewall

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/l3montree-dev/devguard/events"
	"github.com/stretchr/testify/assert"
)

func TestInvalidateConfigCache(t *testing.T) {
	orgID, parentProjectID, projectID, assetID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	otherAssetID := uuid.New()

	fill := func() *DependencyProxyController {
		d := &DependencyProxyController{configCache: expirable.NewLRU[string, DependencyProxyConfigs](0, nil, 5*time.Minute)}
		d.configCache.Add("org", DependencyProxyConfigs{modelID: orgID, secretScopeIDs: []uuid.UUID{orgID}})
		d.configCache.Add("project", DependencyProxyConfigs{modelID: projectID, secretScopeIDs: []uuid.UUID{orgID, projectID, parentProjectID}})
		d.configCache.Add("asset", DependencyProxyConfigs{modelID: assetID, secretScopeIDs: []uuid.UUID{orgID, projectID, parentProjectID, assetID}})
		d.configCache.Add("other-asset", DependencyProxyConfigs{modelID: otherAssetID, secretScopeIDs: []uuid.UUID{orgID, otherAssetID}})
		// a proxy without a config file does not replace any secrets
		d.configCache.Add("asset-without-config", DependencyProxyConfigs{modelID: uuid.New()})
		return d
	}

	invalidate := func(d *DependencyProxyController, payload any) []string {
		raw, err := json.Marshal(payload)
		assert.NoError(t, err)
		d.invalidateConfigCache(context.Background(), raw)
		return d.configCache.Keys()
	}

	t.Run("config change only invalidates the proxy of the model itself", func(t *testing.T) {
		remaining := invalidate(fill(), events.DependencyProxyConfigChangedPayload{ModelID: projectID})
		assert.ElementsMatch(t, []string{"org", "asset", "other-asset", "asset-without-config"}, remaining)
	})

	t.Run("org config change does not invalidate the proxies below the org", func(t *testing.T) {
		remaining := invalidate(fill(), events.DependencyProxyConfigChangedPayload{ModelID: orgID})
		assert.ElementsMatch(t, []string{"project", "asset", "other-asset", "asset-without-config"}, remaining)
	})

	t.Run("secret change invalidates every proxy inheriting the secret", func(t *testing.T) {
		remaining := invalidate(fill(), events.DependencyProxyConfigChangedPayload{ModelID: parentProjectID, IncludeDescendants: true})
		assert.ElementsMatch(t, []string{"org", "other-asset", "asset-without-config"}, remaining)
	})

	t.Run("org secret change invalidates every proxy with a config file", func(t *testing.T) {
		remaining := invalidate(fill(), events.DependencyProxyConfigChangedPayload{ModelID: orgID, IncludeDescendants: true})
		assert.ElementsMatch(t, []string{"asset-without-config"}, remaining)
	})

	t.Run("unparsable payload purges the whole cache", func(t *testing.T) {
		d := fill()
		d.invalidateConfigCache(context.Background(), json.RawMessage(`"not an object"`))
		assert.Empty(t, d.configCache.Keys())
	})
}
