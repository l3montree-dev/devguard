package repositories

import (
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/stretchr/testify/assert"
)

func TestSplitProjectsByExistence(t *testing.T) {
	t.Run("existing projects get the id of the existing row, new projects keep no id", func(t *testing.T) {
		existingID := uuid.New()
		existingExternalID := "123"
		newExternalID := "456"
		existing := &models.Project{ExternalEntityID: &existingExternalID}
		fresh := &models.Project{ExternalEntityID: &newExternalID}

		created, updated := splitProjectsByExistence(
			[]*models.Project{existing, fresh},
			map[string]uuid.UUID{existingExternalID: existingID},
		)

		assert.Len(t, created, 1)
		assert.Len(t, updated, 1)
		assert.Equal(t, existingID, updated[0].ID)
		assert.NotEqual(t, uuid.Nil, updated[0].ID)
		assert.Equal(t, uuid.Nil, created[0].ID)
	})
}
