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

// Package mcpserver exposes the DevGuard API as Model Context Protocol tools.
//
// The tools do not call the services directly but the regular REST routes
// in-process (see loopbackClient). Authentication, scopes and RBAC live in the
// echo middlewares - calling the services would mean re-implementing them, and
// every gap would be a privilege escalation.
package mcpserver

import (
	"github.com/l3montree-dev/devguard/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func NewServer(client APIClient) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "devguard",
		Version: config.Version,
	}, nil)

	registerOrgTools(srv, client)
	registerProjectTools(srv, client)
	registerAssetTools(srv, client)
	registerVulnTools(srv, client)
	return srv
}
