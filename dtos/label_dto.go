package dtos

import (
	"time"

	"github.com/google/uuid"
)

type Label struct {
	ID              uuid.UUID  `json:"id"`
	OrganizationID  uuid.UUID  `json:"organizationID"`
	ProjectID       *uuid.UUID `json:"projectID"`
	AssetID         *uuid.UUID `json:"assetID"`
	Label           string     `json:"label"`
	Description     string     `json:"description"`
	BackgroundColor string     `json:"backgroundColor"`
	CelExpression   *string    `json:"celExpression"`
	CreatedAt       time.Time  `json:"createdAt"`
}

type LabelRequest struct {
	Label           string  `json:"label" validate:"required,max=256"`
	Description     string  `json:"description" validate:"max=2000"`
	BackgroundColor string  `json:"backgroundColor" validate:"required,hexcolor,max=7"`
	CelExpression   *string `json:"celExpression" validate:"omitempty,max=4000"`
}

type AttachLabelRequest struct {
	Labels []string `json:"label" validate:"required,min=1,max=256,dive,max=256" maxLength:"256"`
}
