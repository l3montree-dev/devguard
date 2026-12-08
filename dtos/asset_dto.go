package dtos

import (
	"encoding/json"

	"github.com/google/uuid"
)

type RequirementLevel string

const (
	RequirementLevelLow    RequirementLevel = "low"
	RequirementLevelMedium RequirementLevel = "medium"
	RequirementLevelHigh   RequirementLevel = "high"
)

type ModifiedRequirementLevel string

const (
	MRLNotDefined ModifiedRequirementLevel = "X"
	MRLNone       ModifiedRequirementLevel = "none"
	MRLLow        ModifiedRequirementLevel = "low"
	MRLHigh       ModifiedRequirementLevel = "high"
)

type ModifiedAttackVector string

const (
	MAVNetwork         ModifiedAttackVector = "network"
	MAVAdjacentNetwork ModifiedAttackVector = "adjacent"
	MAVLocal           ModifiedAttackVector = "local"
	MAVPhysical        ModifiedAttackVector = "physical"
	MAVNotDefined      ModifiedAttackVector = "X"
)

type ModifiedAttackComplexity string

const (
	MACLow        ModifiedAttackComplexity = "low"
	MACHigh       ModifiedAttackComplexity = "high"
	MACNotDefined ModifiedAttackComplexity = "X"
)

type ModifiedPrivilegesRequired string

const (
	MPRNone       ModifiedPrivilegesRequired = "none"
	MPRLow        ModifiedPrivilegesRequired = "low"
	MPRHigh       ModifiedPrivilegesRequired = "high"
	MPRNotDefined ModifiedPrivilegesRequired = "X"
)

type ModifiedScope string

const (
	MSUnchanged  ModifiedScope = "unchanged"
	MSChanged    ModifiedScope = "changed"
	MSNotDefined ModifiedScope = "X"
)

type ModifiedUserInteraction string

const (
	MUINotDefined ModifiedUserInteraction = "X"
	MUINone       ModifiedUserInteraction = "none"
	MUIRequired   ModifiedUserInteraction = "required"
)

var cvssMapping = map[string]string{
	"low":       "L",
	"medium":    "M",
	"high":      "H",
	"none":      "N",
	"required":  "R",
	"network":   "N",
	"adjacent":  "A",
	"local":     "L",
	"physical":  "P",
	"unchanged": "U",
	"changed":   "C",
}

func ToCVSS[T ~string](v T) string {
	return cvssMapping[string(v)]
}

type LookupResponse struct {
	Org     string `json:"org"`
	Project string `json:"project"`
	Asset   string `json:"asset"`
	Link    string `json:"link"`
}

type AssetChangeRoleRequest struct {
	Role string `json:"role" validate:"required,oneof=member admin"`
}

type AssetInviteToAssetRequest struct {
	Ids []string `json:"ids" validate:"required,max=100,dive,max=256"`
}

type Environmental struct {
	ConfidentialityRequirement RequirementLevel           `json:"confidentialityRequirement" gorm:"default:'high';not null;type:text;"`
	IntegrityRequirement       RequirementLevel           `json:"integrityRequirement" gorm:"default:'high';not null;type:text;"`
	AvailabilityRequirement    RequirementLevel           `json:"availabilityRequirement" gorm:"default:'high';not null;type:text;"`
	ModifiedAttackVector       ModifiedAttackVector       `json:"modifiedAttackVector" gorm:"default:'X';type:text;"`
	ModifiedAttackComplexity   ModifiedAttackComplexity   `json:"modifiedAttackComplexity" gorm:"default:'X';type:text;"`
	ModifiedPrivilegesRequired ModifiedPrivilegesRequired `json:"modifiedPrivilegesRequired" gorm:"default:'X';type:text;"`
	ModifiedScope              ModifiedScope              `json:"modifiedScope" gorm:"default:'X';type:text;"`
	ModifiedUserInteraction    ModifiedUserInteraction    `json:"modifiedUserInteraction" gorm:"default:'X';type:text;"`
	ModifiedConfidentiality    ModifiedRequirementLevel   `json:"modifiedConfidentiality" gorm:"default:'X';type:text;"`
	ModifiedIntegrity          ModifiedRequirementLevel   `json:"modifiedIntegrity" gorm:"default:'X';type:text;"`
	ModifiedAvailability       ModifiedRequirementLevel   `json:"modifiedAvailability" gorm:"default:'X';type:text;"`
}

type Asset struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Avatar      *string   `json:"avatar,omitempty"`
	Slug        string    `json:"slug"`
	Description string    `json:"description"`
	ProjectID   uuid.UUID `json:"projectId"`

	Environmental

	RepositoryID   *string `json:"repositoryId"`
	RepositoryName *string `json:"repositoryName"`

	SigningPubKey                *string        `json:"signingPubKey"`
	EnableTicketRange            bool           `json:"enableTicketRange"`
	CVSSAutomaticTicketThreshold *float64       `json:"cvssAutomaticTicketThreshold"`
	RiskAutomaticTicketThreshold *float64       `json:"riskAutomaticTicketThreshold"`
	AssetVersions                []AssetVersion `json:"refs"`

	ExternalEntityProviderID *string `json:"externalEntityProviderId,omitempty"`
	ExternalEntityID         *string `json:"externalEntityId,omitempty"`
	ExternalBotUserLink      *string `json:"externalBotUserLink,omitempty"`

	RepositoryProvider                *string  `json:"repositoryProvider,omitempty"`
	IsPublic                          bool     `json:"isPublic"`
	ParanoidMode                      bool     `json:"paranoidMode"`
	SharesInformation                 bool     `json:"sharesInformation"`
	RecommendationConfidenceThreshold *float64 `json:"recommendationConfidenceThreshold"`
	CentralDependencyVulnManagement   bool     `json:"centralDependencyVulnManagement"`
	State                             string   `json:"state"`
	AssetVersionRetentionPolicy       string   `json:"assetVersionRetentionPolicy"`
}

type AssetWithSecrets struct {
	Asset
	WebhookSecret *uuid.UUID `json:"webhookSecret"`
}

type AssetDetails struct {
	Asset
	Members  []User               `json:"members"`
	Webhooks []WebhookIntegration `json:"webhooks"`
}

type AssetDetailsWithSecrets struct {
	AssetWithSecrets
	Members []User `json:"members"`
}

type AssetCreateRequest struct {
	Name        string `json:"name" validate:"required,max=256"`
	Description string `json:"description" validate:"max=4000"`

	CVSSAutomaticTicketThreshold *float64 `json:"cvssAutomaticTicketThreshold"`
	RiskAutomaticTicketThreshold *float64 `json:"riskAutomaticTicketThreshold"`
	EnableTicketRange            bool     `json:"enableTicketRange"`

	CentralDependencyVulnManagement bool `json:"centralDependencyVulnManagement"`

	Importance int `json:"importance"`

	ConfidentialityRequirement RequirementLevel           `json:"confidentialityRequirement" validate:"required,oneof=low medium high"`
	IntegrityRequirement       RequirementLevel           `json:"integrityRequirement" validate:"required,oneof=low medium high"`
	AvailabilityRequirement    RequirementLevel           `json:"availabilityRequirement" validate:"required,oneof=low medium high"`
	ModifiedAttackVector       ModifiedAttackVector       `json:"modifiedAttackVector" validate:"omitempty,oneof=X network adjacent local physical"`
	ModifiedAttackComplexity   ModifiedAttackComplexity   `json:"modifiedAttackComplexity" validate:"omitempty,oneof=X low high"`
	ModifiedPrivilegesRequired ModifiedPrivilegesRequired `json:"modifiedPrivilegesRequired" validate:"omitempty,oneof=X none low high"`
	ModifiedScope              ModifiedScope              `json:"modifiedScope" validate:"omitempty,oneof=X unchanged changed"`
	ModifiedUserInteraction    ModifiedUserInteraction    `json:"modifiedUserInteraction" validate:"omitempty,oneof=X none required"`
	ModifiedConfidentiality    ModifiedRequirementLevel   `json:"modifiedConfidentiality" validate:"omitempty,oneof=X none low high"`
	ModifiedIntegrity          ModifiedRequirementLevel   `json:"modifiedIntegrity" validate:"omitempty,oneof=X none low high"`
	ModifiedAvailability       ModifiedRequirementLevel   `json:"modifiedAvailability" validate:"omitempty,oneof=X none low high"`

	RepositoryProvider *string `json:"repositoryProvider" validate:"omitempty,oneof=github gitlab"` // either null or github or gitlab, etc.
}

type AssetPatchRequest struct {
	Name        *string `json:"name" validate:"omitempty,max=256"`
	Description *string `json:"description" validate:"omitempty,max=4000"`

	CVSSAutomaticTicketThreshold *float64 `json:"cvssAutomaticTicketThreshold"`
	RiskAutomaticTicketThreshold *float64 `json:"riskAutomaticTicketThreshold"`
	EnableTicketRange            *bool    `json:"enableTicketRange"`

	CentralDependencyVulnManagement *bool `json:"centralDependencyVulnManagement"`

	ConfidentialityRequirement *RequirementLevel           `json:"confidentialityRequirement" validate:"omitempty,oneof=low medium high"`
	IntegrityRequirement       *RequirementLevel           `json:"integrityRequirement" validate:"omitempty,oneof=low medium high"`
	AvailabilityRequirement    *RequirementLevel           `json:"availabilityRequirement" validate:"omitempty,oneof=low medium high"`
	ModifiedAttackVector       *ModifiedAttackVector       `json:"modifiedAttackVector" validate:"omitempty,oneof=X network adjacent local physical"`
	ModifiedAttackComplexity   *ModifiedAttackComplexity   `json:"modifiedAttackComplexity" validate:"omitempty,oneof=X low high"`
	ModifiedPrivilegesRequired *ModifiedPrivilegesRequired `json:"modifiedPrivilegesRequired" validate:"omitempty,oneof=X none low high"`
	ModifiedScope              *ModifiedScope              `json:"modifiedScope" validate:"omitempty,oneof=X unchanged changed"`
	ModifiedUserInteraction    *ModifiedUserInteraction    `json:"modifiedUserInteraction" validate:"omitempty,oneof=X none required"`
	ModifiedConfidentiality    *ModifiedRequirementLevel   `json:"modifiedConfidentiality" validate:"omitempty,oneof=X none low high"`
	ModifiedIntegrity          *ModifiedRequirementLevel   `json:"modifiedIntegrity" validate:"omitempty,oneof=X none low high"`
	ModifiedAvailability       *ModifiedRequirementLevel   `json:"modifiedAvailability" validate:"omitempty,oneof=X none low high"`

	RepositoryID   *string `json:"repositoryId" validate:"omitempty,max=256"`
	RepositoryName *string `json:"repositoryName" validate:"omitempty,max=256"`

	ConfigFiles *map[string]any `json:"configFiles"`

	WebhookSecret *string `json:"webhookSecret" validate:"omitempty,max=1024"`

	RepositoryProvider *string `json:"repositoryProvider" validate:"omitempty,oneof=github gitlab"` // either null or github or gitlab, etc.
	IsPublic           *bool   `json:"isPublic"`
	ParanoidMode       *bool   `json:"paranoidMode"`

	SharesInformation *bool `json:"sharesInformation"`

	// null turns the automatic apply of recommendations off, a missing field keeps the threshold
	RecommendationConfidenceThreshold Nullable[float64] `json:"recommendationConfidenceThreshold,omitzero" swaggertype:"number"`

	// an empty string resets to the default policy
	AssetVersionRetentionPolicy *string `json:"assetVersionRetentionPolicy" validate:"omitempty,max=4000"`
}

type TestAssetVersionRetentionPolicyRequest struct {
	AssetVersionRetentionPolicy string `json:"assetVersionRetentionPolicy" validate:"required,max=4000"`
}

type TestAssetVersionRetentionPolicyResponse struct {
	ToDelete []AssetVersion `json:"toDelete"`
	Kept     []AssetVersion `json:"kept"`
}

// Tells a field set to null apart from a missing one, a pointer is nil for both.
type Nullable[T any] struct {
	Set   bool
	Value *T
}

func (n Nullable[T]) MarshalJSON() ([]byte, error) {
	return json.Marshal(n.Value)
}

func (n *Nullable[T]) UnmarshalJSON(data []byte) error {
	n.Set = true
	if string(data) == "null" {
		n.Value = nil
		return nil
	}
	var value T
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	n.Value = &value
	return nil
}
