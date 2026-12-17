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

package services

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestSyncIssuesLoadsRefsOnlyOnce(t *testing.T) {
	t.Setenv("DISABLE_TICKET_SYNC", "")

	asset := models.Asset{Model: models.Model{ID: uuid.New()}}
	assetVersionRepository := mocks.NewAssetVersionRepository(t)
	assetVersionRepository.On("GetAssetVersionsByAssetID", mock.Anything, mock.Anything, asset.ID).
		Return([]models.AssetVersion{{Name: "main", AssetID: asset.ID}}, nil).Once()

	thirdPartyIntegration := mocks.NewIntegrationAggregate(t)
	thirdPartyIntegration.On("UpdateIssue", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything,
		mock.MatchedBy(func(refs *celrules.Refs) bool { return refs != nil }), mock.Anything).
		Return(nil).Times(3)

	vulns := make([]models.DependencyVuln, 3)
	for i := range vulns {
		vulns[i].ID = uuid.New()
		vulns[i].TicketID = new("gitlab:1/" + vulns[i].ID.String())
	}

	s := NewDependencyVulnService(nil, nil, thirdPartyIntegration, assetVersionRepository)
	err := s.SyncIssues(context.Background(), models.Org{}, models.Project{}, asset, models.AssetVersion{Slug: "main"}, vulns, nil)
	assert.NoError(t, err)
}
