// Copyright (C) 2026 l3montree GmbH
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package mcpserver

import (
	"context"
	"fmt"
	"net/http"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type projectArgs struct {
	orgArgs
	Project string `json:"project" jsonschema:"project slug"`
}

type assetArgs struct {
	projectArgs
	Asset string `json:"asset" jsonschema:"asset slug"`
}

type createAssetArgs struct {
	projectArgs
	Name                       string                `json:"name" jsonschema:"asset name"`
	Description                string                `json:"description,omitempty" jsonschema:"asset description"`
	ConfidentialityRequirement dtos.RequirementLevel `json:"confidentialityRequirement" jsonschema:"confidentiality requirement of the asset"`
	IntegrityRequirement       dtos.RequirementLevel `json:"integrityRequirement" jsonschema:"integrity requirement of the asset"`
	AvailabilityRequirement    dtos.RequirementLevel `json:"availabilityRequirement" jsonschema:"availability requirement of the asset"`
}

type assetVersionSummary struct {
	Name          string `json:"name"`
	Slug          string `json:"slug"`
	Type          string `json:"type"`
	DefaultBranch bool   `json:"defaultBranch"`
}

func assetVersionToSummary(assetVersion dtos.AssetVersion) assetVersionSummary {
	return assetVersionSummary{
		Name:          assetVersion.Name,
		Slug:          assetVersion.Slug,
		Type:          assetVersion.Type,
		DefaultBranch: assetVersion.DefaultBranch,
	}
}

func registerAssetTools(srv *mcp.Server, client APIClient) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_assets",
		Description: "List all assets within a project",
		InputSchema: inputSchema[projectArgs](nil),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, listAssets(client))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_asset_versions",
		Description: "List all asset versions (branches and tags) of an asset. Other tools expect the slug, not the name (e.g. name 'feature/x' has the slug 'feature-x').",
		InputSchema: inputSchema[assetArgs](nil),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, listAssetVersions(client))

	requirementLevels := []any{dtos.RequirementLevelLow, dtos.RequirementLevelMedium, dtos.RequirementLevelHigh}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "create_asset",
		Description: "Create a new asset within a project",
		// limits of dtos.AssetCreateRequest
		InputSchema: inputSchema[createAssetArgs](func(p map[string]*jsonschema.Schema) {
			p["name"].MaxLength = new(256)
			p["description"].MaxLength = new(4000)
			p["confidentialityRequirement"].Enum = requirementLevels
			p["integrityRequirement"].Enum = requirementLevels
			p["availabilityRequirement"].Enum = requirementLevels
		}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false)},
	}, createAsset(client))
}

func listAssets(client APIClient) mcp.ToolHandlerFor[projectArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args projectArgs) (*mcp.CallToolResult, any, error) {
		path, err := projectPath(args.Organization, args.Project)
		if err != nil {
			return nil, nil, err
		}
		var assets []dtos.Asset
		if err := client.Do(ctx, req, http.MethodGet, path+"/assets/", nil, &assets); err != nil {
			return nil, nil, fmt.Errorf("could not fetch assets: %w", err)
		}
		return nil, map[string]any{"assets": utils.Map(assets, assetToSummary)}, nil
	}
}

func listAssetVersions(client APIClient) mcp.ToolHandlerFor[assetArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args assetArgs) (*mcp.CallToolResult, any, error) {
		path, err := assetPath(args.Organization, args.Project, args.Asset)
		if err != nil {
			return nil, nil, err
		}
		var assetVersions []dtos.AssetVersion
		if err := client.Do(ctx, req, http.MethodGet, path+"/refs/", nil, &assetVersions); err != nil {
			return nil, nil, fmt.Errorf("could not fetch asset versions: %w", err)
		}
		return nil, map[string]any{"assetVersions": utils.Map(assetVersions, assetVersionToSummary)}, nil
	}
}

func createAsset(client APIClient) mcp.ToolHandlerFor[createAssetArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args createAssetArgs) (*mcp.CallToolResult, any, error) {
		path, err := projectPath(args.Organization, args.Project)
		if err != nil {
			return nil, nil, err
		}
		body := dtos.AssetCreateRequest{
			Name:                       args.Name,
			Description:                args.Description,
			ConfidentialityRequirement: args.ConfidentialityRequirement,
			IntegrityRequirement:       args.IntegrityRequirement,
			AvailabilityRequirement:    args.AvailabilityRequirement,
		}
		var asset dtos.Asset
		if err := client.Do(ctx, req, http.MethodPost, path+"/assets/", body, &asset); err != nil {
			return nil, nil, fmt.Errorf("could not create asset: %w", err)
		}
		return nil, assetToSummary(asset), nil
	}
}
