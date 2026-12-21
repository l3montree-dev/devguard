package gitlabint

import (
	"testing"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/stretchr/testify/assert"
	gitlab "gitlab.com/gitlab-org/api/client-go"
)

func TestProjectToAssetState(t *testing.T) {
	tests := map[string]struct {
		project  gitlab.Project
		expected models.AssetState
	}{
		"regular project is active":  {gitlab.Project{Name: "api", Path: "api"}, models.AssetStateActive},
		"archived project":           {gitlab.Project{Name: "api", Path: "api", Archived: true}, models.AssetStateArchived},
		"scheduled for deletion":     {gitlab.Project{Name: "api-deletion_scheduled-1", Path: "api"}, models.AssetStateDeleted},
		"deletion wins over archive": {gitlab.Project{Name: "api-deletion_scheduled-1", Path: "api", Archived: true}, models.AssetStateDeleted},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			asset := projectToAsset(nil, &tc.project, "gitlab-provider")
			assert.Equal(t, tc.expected, asset.State)
		})
	}
}
