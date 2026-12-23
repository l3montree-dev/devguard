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

type orgArgs struct {
	Organization string `json:"organization" jsonschema:"organization slug"`
}

type createProjectArgs struct {
	orgArgs
	Name        string `json:"name" jsonschema:"project name"`
	Description string `json:"description,omitempty" jsonschema:"project description"`
}

func registerProjectTools(srv *mcp.Server, client APIClient) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_projects",
		Description: "List all projects (including their assets) within an organization",
		InputSchema: inputSchema[orgArgs](nil),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, listProjects(client))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "create_project",
		Description: "Create a new project within an organization",
		// limits of dtos.ProjectCreateRequest
		InputSchema: inputSchema[createProjectArgs](func(p map[string]*jsonschema.Schema) {
			p["name"].MaxLength = new(256)
			p["description"].MaxLength = new(4000)
		}),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false)},
	}, createProject(client))
}

func listProjects(client APIClient) mcp.ToolHandlerFor[orgArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args orgArgs) (*mcp.CallToolResult, any, error) {
		path, err := orgPath(args.Organization)
		if err != nil {
			return nil, nil, err
		}
		var projects []dtos.Project
		if err := client.Do(ctx, req, http.MethodGet, path+"/content-tree/", nil, &projects); err != nil {
			return nil, nil, fmt.Errorf("could not fetch projects: %w", err)
		}
		return nil, map[string]any{"projects": utils.Map(projects, projectToSummary)}, nil
	}
}

func createProject(client APIClient) mcp.ToolHandlerFor[createProjectArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args createProjectArgs) (*mcp.CallToolResult, any, error) {
		path, err := orgPath(args.Organization)
		if err != nil {
			return nil, nil, err
		}
		body := dtos.ProjectCreateRequest{
			Name:        args.Name,
			Description: args.Description,
		}
		var project dtos.Project
		if err := client.Do(ctx, req, http.MethodPost, path+"/projects/", body, &project); err != nil {
			return nil, nil, fmt.Errorf("could not create project: %w", err)
		}
		return nil, projectToSummary(project), nil
	}
}
