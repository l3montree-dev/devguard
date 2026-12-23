package shared

import (
	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
)

type ManualMitigateEvent struct {
	Ctx           Context
	Justification string
}

type VulnEvent struct {
	Ctx   Context
	Event models.VulnEvent
}

type SBOMCreatedEvent struct {
	SBOM         *cdx.BOM           `json:"sbom"`
	Org          OrgObject          `json:"org"`
	Project      ProjectObject      `json:"project"`
	Asset        AssetObject        `json:"asset"`
	AssetVersion AssetVersionObject `json:"assetVersion"`
	Artifact     ArtifactObject     `json:"artifact"`
}

type DependencyVulnsDetectedEvent struct {
	Vulns        any // []dtos.DependencyVuln
	Org          OrgObject
	Project      ProjectObject
	Asset        AssetObject
	Artifact     ArtifactObject
	AssetVersion AssetVersionObject
}

type FirstPartyVulnsDetectedEvent struct {
	Vulns        any //[]dtos.FirstPartyVuln
	Org          OrgObject
	Project      ProjectObject
	Asset        AssetObject
	AssetVersion AssetVersionObject
}

// The objects below are sent to external systems (e.g. webhooks).
// Keep them minimal: only the details needed to identify the entity and associate the payload with an asset.
type OrgObject struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
	Slug string    `json:"slug"`
}

type ProjectObject struct {
	ID       uuid.UUID  `json:"id"`
	Name     string     `json:"name"`
	Slug     string     `json:"slug"`
	ParentID *uuid.UUID `json:"parentId,omitempty"`

	RepositoryID   *string `json:"repositoryId"`
	RepositoryName *string `json:"repositoryName"`

	ExternalEntityProviderID *string `json:"externalEntityProviderId,omitempty"`
	ExternalEntityID         *string `json:"externalEntityId,omitempty"`
}

type AssetObject struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	ProjectID uuid.UUID `json:"projectId"`

	RepositoryID   *string `json:"repositoryId"`
	RepositoryName *string `json:"repositoryName"`

	ExternalEntityProviderID *string `json:"externalEntityProviderId,omitempty"`
	ExternalEntityID         *string `json:"externalEntityId,omitempty"`
}

type AssetVersionObject struct {
	Name          string    `json:"name"`
	AssetID       uuid.UUID `json:"assetId"`
	Slug          string    `json:"slug"`
	DefaultBranch bool      `json:"defaultBranch"`
	Type          string    `json:"type"`
}

type ArtifactObject struct {
	ArtifactName string `json:"artifactName"`
}

func ToAssetVersionObject(av models.AssetVersion) AssetVersionObject {
	return AssetVersionObject{
		Name:          av.Name,
		AssetID:       av.AssetID,
		Slug:          av.Slug,
		DefaultBranch: av.DefaultBranch,
		Type:          string(av.Type),
	}
}

func ToAssetObject(a models.Asset) AssetObject {
	return AssetObject{
		ID:        a.ID,
		Name:      a.Name,
		Slug:      a.Slug,
		ProjectID: a.ProjectID,

		RepositoryID:   a.RepositoryID,
		RepositoryName: a.RepositoryName,

		ExternalEntityProviderID: a.ExternalEntityProviderID,
		ExternalEntityID:         a.ExternalEntityID,
	}
}

func ToProjectObject(p models.Project) ProjectObject {
	return ProjectObject{
		ID:       p.ID,
		Name:     p.Name,
		Slug:     p.Slug,
		ParentID: p.ParentID,

		RepositoryID:   p.RepositoryID,
		RepositoryName: p.RepositoryName,

		ExternalEntityProviderID: p.ExternalEntityProviderID,
		ExternalEntityID:         p.ExternalEntityID,
	}
}

func ToOrgObject(o models.Org) OrgObject {
	return OrgObject{
		ID:   o.ID,
		Name: o.Name,
		Slug: o.Slug,
	}
}
