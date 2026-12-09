package models

import (
	"github.com/google/uuid"

	databasetypes "github.com/l3montree-dev/devguard/database/types"
	"github.com/l3montree-dev/devguard/dtos"
)

type AssetType string

const (
	AssetTypeApplication    AssetType = "application"
	AssetTypeInfrastructure AssetType = "infrastructure"
)

type AssetState string

const (
	AssetStateActive   AssetState = "active"
	AssetStateArchived AssetState = "archived"
	AssetStateDeleted  AssetState = "deleted"
)

type AssetTuple = struct {
	AssetID          string
	AssetVersionName string
}

type Asset struct {
	Model
	Name          string         `json:"name" gorm:"type:text"`
	Avatar        *string        `json:"avatar" gorm:"type:text"`
	Slug          string         `json:"slug" gorm:"type:text;uniqueIndex:idx_app_project_slug;not null;"`
	ProjectID     uuid.UUID      `json:"projectId" gorm:"uniqueIndex:idx_app_project_slug;not null;type:uuid;"`
	Description   string         `json:"description" gorm:"type:text"`
	Type          AssetType      `json:"type" gorm:"type:text;not null;"`
	AssetVersions []AssetVersion `json:"refs" gorm:"foreignKey:AssetID;references:ID;constraint:OnDelete:CASCADE;"`
	Project       Project        `json:"project" gorm:"foreignKey:ProjectID;references:ID;constraint:OnDelete:CASCADE;"`
	Importance    int            `json:"importance" gorm:"default:1;"`
	dtos.Environmental
	RepositoryID                 *string             `json:"repositoryId" gorm:"type:text;"` // the id will be prefixed with the provider name, e.g. github:<github app installation id>:123456
	RepositoryName               *string             `json:"repositoryName" gorm:"type:text;"`
	CVSSAutomaticTicketThreshold *float64            `json:"cvssAutomaticTicketThreshold" gorm:"type:decimal(4,2);"`
	RiskAutomaticTicketThreshold *float64            `json:"riskAutomaticTicketThreshold" gorm:"type:decimal(4,2);"`
	SigningPubKey                *string             `json:"signingPubKey" gorm:"type:text;"`
	ConfigFiles                  databasetypes.JSONB `json:"configFiles" gorm:"type:jsonb"`
	WebhookSecret                *uuid.UUID          `json:"webhookSecret" gorm:"type:uuid;default:gen_random_uuid();"`
	ExternalEntityID             *string             `json:"externalEntityId" gorm:"uniqueIndex:asset_unique_external_entity;type:text"`
	ExternalEntityProviderID     *string             `json:"externalEntityProviderId" gorm:"uniqueIndex:asset_unique_external_entity;type:text"`
	// recommendations reaching it are applied automatically, a recommendation without confidence always does. Without
	// a threshold none is applied.
	RecommendationConfidenceThreshold *float64             `json:"recommendationConfidenceThreshold" gorm:"default:1;"`
	Webhooks                          []WebhookIntegration `json:"webhooks" gorm:"foreignKey:AssetID;"`

	RepositoryProvider          *string             `json:"repositoryProvider" gorm:"type:text;"`
	Metadata                    databasetypes.JSONB `json:"metadata" gorm:"column:metadata;type:jsonb;"`
	IsPublic                    bool                `json:"isPublic" gorm:"default:false;not null;"`
	ParanoidMode                bool                `json:"paranoidMode" gorm:"default:false;not null;"`
	SharesInformation           bool                `json:"shareInformation" gorm:"default:false;not null;"`
	AssetVersionRetentionPolicy string              `json:"assetVersionRetentionPolicy" gorm:"type:text;not null;default:(-)"` // the default lives in the database, see celrules.DefaultAssetVersionRetentionPolicy

	State AssetState `json:"state" gorm:"type:text;default:'active';not null;"`
}

func (m Asset) TableName() string {
	return "assets"
}

func (m *Asset) Same(other *Asset) bool {
	if m == nil || other == nil {
		return m == other
	}

	return sameExternalEntityOrID(
		m.ID, other.ID,
		m.ExternalEntityID, other.ExternalEntityID,
		m.ExternalEntityProviderID, other.ExternalEntityProviderID,
	)
}

func (m *Asset) GetSlug() string {
	return m.Slug
}
func (m *Asset) SetSlug(slug string) {
	m.Slug = slug
}

func (m *Asset) DefaultEnableVexRules() bool {
	return !m.ParanoidMode
}
