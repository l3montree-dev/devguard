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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/l3montree-dev/devguard/cmd/devguard/api"
	"github.com/labstack/echo/v4"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type APIClient interface {
	Do(ctx context.Context, toolReq *mcp.CallToolRequest, method, path string, body any, response any) error
}

type loopbackClient struct {
	e *echo.Echo
}

func NewLoopbackClient(srv api.Server) APIClient {
	return &loopbackClient{e: srv.Echo}
}

var _ APIClient = (*loopbackClient)(nil)

func (c *loopbackClient) Do(ctx context.Context, toolReq *mcp.CallToolRequest, method, path string, body any, response any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("could not marshal request body: %w", err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "/api/v1"+path, reader)
	if err != nil {
		return fmt.Errorf("could not create request: %w", err)
	}

	req.Header.Set("User-Agent", "devguard-mcp-server")
	req.Header.Set("Accept", "application/json")
	if toolReq != nil && toolReq.Extra != nil {
		if authorization := toolReq.Extra.Header.Get("Authorization"); authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	rec := httptest.NewRecorder()
	c.e.ServeHTTP(rec, req)

	if rec.Code < 200 || rec.Code > 299 {
		return fmt.Errorf("unexpected response for %s %s: %d %s %s", method, path, rec.Code, http.StatusText(rec.Code), strings.TrimSpace(rec.Body.String()))
	}

	if response == nil {
		return nil
	}
	if err := json.Unmarshal(rec.Body.Bytes(), response); err != nil {
		return fmt.Errorf("could not decode response of %s %s: %w", method, path, err)
	}
	return nil
}
