package dtos

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestDataTransferImportOptionsValidate(t *testing.T) {
	org := uuid.New()
	project := uuid.New()

	cases := []struct {
		name    string
		options DataTransferImportOptions
		valid   bool
	}{
		{"org archive", DataTransferImportOptions{EntityType: DataTransferEntityOrg, OwnerID: "owner"}, true},
		{"org archive with target org", DataTransferImportOptions{EntityType: DataTransferEntityOrg, OwnerID: "owner", TargetOrgID: org}, false},
		{"org archive with target project", DataTransferImportOptions{EntityType: DataTransferEntityOrg, OwnerID: "owner", TargetProjectID: &project}, false},
		{"project archive into org", DataTransferImportOptions{EntityType: DataTransferEntityProject, OwnerID: "owner", TargetOrgID: org}, true},
		{"project archive into project", DataTransferImportOptions{EntityType: DataTransferEntityProject, OwnerID: "owner", TargetProjectID: &project}, true},
		{"project archive without target", DataTransferImportOptions{EntityType: DataTransferEntityProject, OwnerID: "owner"}, false},
		{"project archive with both targets", DataTransferImportOptions{EntityType: DataTransferEntityProject, OwnerID: "owner", TargetOrgID: org, TargetProjectID: &project}, false},
		{"asset archive into project", DataTransferImportOptions{EntityType: DataTransferEntityAsset, OwnerID: "owner", TargetProjectID: &project}, true},
		{"asset archive without target project", DataTransferImportOptions{EntityType: DataTransferEntityAsset, OwnerID: "owner", TargetOrgID: org}, false},
		{"missing owner", DataTransferImportOptions{EntityType: DataTransferEntityOrg}, false},
		{"unknown type", DataTransferImportOptions{EntityType: "team", OwnerID: "owner"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.options.Validate()
			if c.valid {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}
