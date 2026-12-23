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

package controllers

import (
	"net/http"

	"github.com/l3montree-dev/devguard/shared"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type MCPController struct {
	handler http.Handler
}

func NewMCPController(mcpServer *mcp.Server) *MCPController {
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return mcpServer
	}, &mcp.StreamableHTTPOptions{Stateless: true})

	return &MCPController{handler: handler}
}

// @Summary Model Context Protocol endpoint
// @Description Streamable HTTP transport (stateless) of the DevGuard MCP server. Accepts JSON-RPC messages as defined by the Model Context Protocol.
// @Tags MCP
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param body body object true "JSON-RPC request"
// @Success 200 {object} object
// @Router /mcp/ [post]
func (m *MCPController) Handle(ctx shared.Context) error {
	m.handler.ServeHTTP(ctx.Response(), ctx.Request())
	return nil
}
