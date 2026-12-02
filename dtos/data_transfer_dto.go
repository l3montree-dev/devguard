package dtos

import (
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

type DataTransferEntityType string

const (
	DataTransferEntityOrg     DataTransferEntityType = "org"
	DataTransferEntityProject DataTransferEntityType = "project"
	DataTransferEntityAsset   DataTransferEntityType = "asset"
)

// the exported entity is exported as a whole, including everything below it
type DataTransferExportOptions struct {
	EntityType DataTransferEntityType
	EntityID   uuid.UUID
}

type DataTransferImportOptions struct {
	EntityType      DataTransferEntityType // scope of the data transfer
	OwnerID         string                 // gets the highest role on all imported entities
	TargetOrgID     uuid.UUID              // target org the project gets attached to
	TargetProjectID *uuid.UUID             // target project a project or asset gets attached to
}

func (o DataTransferImportOptions) Validate() error {
	if o.OwnerID == "" {
		return errors.New("an owner is required")
	}
	hasTargetOrg := o.TargetOrgID != uuid.Nil
	hasTargetProject := o.TargetProjectID != nil
	switch o.EntityType {
	case DataTransferEntityOrg:
		if hasTargetOrg || hasTargetProject {
			return errors.New("an org archive is imported as a new org and takes no target org or target project")
		}
	case DataTransferEntityProject:
		if hasTargetOrg == hasTargetProject {
			return errors.New("a project archive needs either a target org or a target project")
		}
	case DataTransferEntityAsset:
		if !hasTargetProject || hasTargetOrg {
			return errors.New("an asset archive needs a target project and no target org")
		}
	default:
		return fmt.Errorf("invalid type %q, expected org, project or asset", o.EntityType)
	}
	return nil
}

type DataTransferMetadata struct {
	ExportVersion         int                    `json:"export_version"`
	DatabaseSchemaVersion string                 `json:"database_schema_version"`
	ExportTimestamp       time.Time              `json:"export_timestamp"`
	EntityType            DataTransferEntityType `json:"entity_type"`
	EntityID              uuid.UUID              `json:"entity_id"`
}
