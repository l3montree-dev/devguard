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

	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// the dtos contain integrations, config files etc. - the tools only return
// what the LLM needs to navigate, everything else just costs tokens

type orgSummary struct {
	Name        string           `json:"name"`
	Slug        string           `json:"slug"`
	Description string           `json:"description"`
	Projects    []projectSummary `json:"projects,omitempty"`
}

type projectSummary struct {
	Name        string         `json:"name"`
	Slug        string         `json:"slug"`
	Description string         `json:"description"`
	Assets      []assetSummary `json:"assets,omitempty"`
}

type assetSummary struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
}

func orgToSummary(org dtos.Org) orgSummary {
	return orgSummary{Name: org.Name, Slug: org.Slug, Description: org.Description}
}

func projectToSummary(project dtos.Project) projectSummary {
	return projectSummary{
		Name:        project.Name,
		Slug:        project.Slug,
		Description: project.Description,
		Assets:      utils.Map(project.Assets, assetToSummary),
	}
}

func assetToSummary(asset dtos.Asset) assetSummary {
	return assetSummary{Name: asset.Name, Slug: asset.Slug, Description: asset.Description}
}

func registerOrgTools(srv *mcp.Server, client APIClient) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_organizations",
		Description: "List all organizations the authenticated user has access to",
		InputSchema: inputSchema[struct{}](nil),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, listOrganizations(client))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_all_assets",
		Description: "List all assets across all organizations and projects the authenticated user has access to. Use this to find the organization, project and asset slugs when the user does not name them explicitly.",
		InputSchema: inputSchema[struct{}](nil),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, listAllAssets(client))
}

func listOrgs(ctx context.Context, req *mcp.CallToolRequest, client APIClient) ([]orgSummary, error) {
	var orgs []dtos.Org
	if err := client.Do(ctx, req, http.MethodGet, "/organizations/", nil, &orgs); err != nil {
		return nil, fmt.Errorf("could not fetch organizations: %w", err)
	}
	return utils.Map(orgs, orgToSummary), nil
}

func listOrganizations(client APIClient) mcp.ToolHandlerFor[struct{}, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		orgs, err := listOrgs(ctx, req, client)
		if err != nil {
			return nil, nil, err
		}
		return nil, map[string]any{"organizations": orgs}, nil
	}
}

func listAllAssets(client APIClient) mcp.ToolHandlerFor[struct{}, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		orgs, err := listOrgs(ctx, req, client)
		if err != nil {
			return nil, nil, err
		}

		for i, org := range orgs {
			path, err := orgPath(org.Slug)
			if err != nil {
				return nil, nil, err
			}
			// the content tree already contains the assets of every project
			var projects []dtos.Project
			if err := client.Do(ctx, req, http.MethodGet, path+"/content-tree/", nil, &projects); err != nil {
				return nil, nil, fmt.Errorf("could not fetch projects of organization %s: %w", org.Slug, err)
			}
			orgs[i].Projects = utils.Map(projects, projectToSummary)
		}
		return nil, map[string]any{"organizations": orgs}, nil
	}
}
