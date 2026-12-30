// Copyright 2026 l3montree GmbH.
// SPDX-License-Identifier: 	AGPL-3.0-or-later

package models

import (
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/dtos"
)

type ExternalReference struct {
	AssetID uuid.UUID                  `json:"assetId" gorm:"primarykey;type:uuid;not null;index"`
	URL     string                     `json:"url" gorm:"primarykey;type:text;not null"`
	Type    dtos.ExternalReferenceType `json:"type" gorm:"type:text;not null"` // "cyclonedx", "csaf", etc.
	// every reference has a dataset, even if its document was never read or has no rules
	DatasetID uuid.UUID `json:"datasetId" gorm:"type:uuid;not null"`
	Asset     Asset     `json:"asset" gorm:"foreignKey:AssetID;references:ID;constraint:OnDelete:CASCADE;"`
	Error     *string   `gorm:"type:text"` // optional error message if the reference could not be processed
	// the products the document is made for, a purl or, without one, the name
	Products []string `json:"products" gorm:"type:jsonb;serializer:json"`
}

func (e ExternalReference) TableName() string {
	return "external_references"
}
