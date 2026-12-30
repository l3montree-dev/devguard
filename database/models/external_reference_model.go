// Copyright 2026 l3montree GmbH.
// SPDX-License-Identifier: 	AGPL-3.0-or-later

package models

import (
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/dtos"
)

type ExternalReference struct {
	// Every reference has a dataset, even if its document was never read or has no rules. It belongs to the organization,
	// project or asset of its dataset.
	DatasetID uuid.UUID                  `json:"datasetId" gorm:"primarykey;type:uuid;not null"`
	URL       string                     `json:"url" gorm:"type:text;not null"`
	Type      dtos.ExternalReferenceType `json:"type" gorm:"type:text;not null"` // "cyclonedx", "csaf", etc.
	Error     *string                    `gorm:"type:text"`                      // optional error message if the reference could not be processed
	// the products the document is made for, a purl or, without one, the name
	Products []string `json:"products" gorm:"type:jsonb;serializer:json"`
}

func (e ExternalReference) TableName() string {
	return "external_references"
}
