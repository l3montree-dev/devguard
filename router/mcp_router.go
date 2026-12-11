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

package router

import (
	"log/slog"
	"os"

	"github.com/l3montree-dev/devguard/controllers"
	"github.com/l3montree-dev/devguard/middlewares"
	"github.com/l3montree-dev/devguard/shared"
)

type MCPRouter struct{}

func NewMCPRouter(
	apiV1Router APIV1Router,
	mcpController *controllers.MCPController,
	configService shared.ConfigService,
	patVerifier shared.PersonalAccessTokenService,
) MCPRouter {
	if os.Getenv("MCP_ENABLED") == "false" {
		slog.Info("mcp endpoint disabled")
		return MCPRouter{}
	}

	apiV1Router.POST("/mcp/", mcpController.Handle, middlewares.BearerTokenAuthMiddleware(configService, patVerifier))
	return MCPRouter{}
}
