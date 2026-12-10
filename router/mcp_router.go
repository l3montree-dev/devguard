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
	"net/http"
	"os"

	"github.com/l3montree-dev/devguard/middlewares"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type MCPRouter struct{}

func NewMCPRouter(
	apiV1Router APIV1Router,
	mcpServer *mcp.Server,
	configService shared.ConfigService,
	patVerifier shared.PersonalAccessTokenService,
) MCPRouter {
	if os.Getenv("MCP_ENABLED") == "false" {
		slog.Info("mcp endpoint disabled")
		return MCPRouter{}
	}

	// must stay stateless: the tools run with the context of the current HTTP request
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return mcpServer
	}, &mcp.StreamableHTTPOptions{Stateless: true})

	apiV1Router.POST("/mcp/", echo.WrapHandler(handler), middlewares.BearerTokenAuthMiddleware(configService, patVerifier))
	return MCPRouter{}
}
