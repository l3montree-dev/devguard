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

package tests

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const mcpEndpoint = "/api/v1/mcp/"

// bearerTransport authenticates every request with a bearer token the mocked
// PersonalAccessTokenService of buildFullRouterServer understands ("<actor>:<scopes>").
type bearerTransport struct {
	token string
}

func (b bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(req)
}

func connectMCP(t *testing.T, serverURL, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             serverURL + mcpEndpoint,
		HTTPClient:           &http.Client{Transport: bearerTransport{token: token}},
		DisableStandaloneSSE: true,
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func callMCPTool(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	require.NoError(t, err)
	var sb strings.Builder
	for _, c := range res.Content {
		if text, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(text.Text)
		}
	}
	return sb.String(), res.IsError
}

func TestMCPEndpoint(t *testing.T) {
	e, app := buildFullRouterServer(t, false)
	seed := seedRBACFixture(t, e, app, false, "mcp")
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)

	acceptVulnArgs := map[string]any{
		"organization":  seed.orgSlug,
		"project":       seed.projectSlug,
		"asset":         seed.assetSlug,
		"assetVersion":  seed.assetVersionSlug,
		"vulnType":      "dependency",
		"vulnID":        uuid.NewString(),
		"justification": "not reachable",
	}

	t.Run("should only accept bearer tokens", func(t *testing.T) {
		for name, setAuth := range map[string]func(*http.Request){
			"no credentials": func(*http.Request) {},
			// a cookie authenticated endpoint could be triggered cross-site
			"session cookie": func(req *http.Request) {
				req.AddCookie(&http.Cookie{Name: "ory_kratos_session", Value: "session"})
			},
			"invalid bearer token": func(req *http.Request) {
				req.Header.Set("Authorization", "Bearer "+actorPublicVisitor+":scan")
			},
		} {
			t.Run(name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, mcpEndpoint, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
				req.Header.Set("Content-Type", "application/json")
				setAuth(req)
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, req)

				assert.Equal(t, http.StatusUnauthorized, rec.Code)
				assert.NotEmpty(t, rec.Header().Get("WWW-Authenticate"))
			})
		}
	})

	t.Run("should list the organizations of the token owner", func(t *testing.T) {
		session := connectMCP(t, srv.URL, actorReadOnlyMemberID+":scan")

		text, isError := callMCPTool(t, session, "list_organizations", nil)
		require.False(t, isError, text)
		assert.Contains(t, text, seed.orgSlug)
	})

	t.Run("should not expose resources of other organizations", func(t *testing.T) {
		session := connectMCP(t, srv.URL, uuid.NewString()+":manage,scan")

		text, isError := callMCPTool(t, session, "list_organizations", nil)
		require.False(t, isError, text)
		assert.NotContains(t, text, seed.orgSlug)

		text, isError = callMCPTool(t, session, "list_assets", map[string]any{
			"organization": seed.orgSlug,
			"project":      seed.projectSlug,
		})
		assert.True(t, isError, text)
	})

	t.Run("should require the manage scope to change a vuln", func(t *testing.T) {
		session := connectMCP(t, srv.URL, actorOwnerID+":scan")

		text, isError := callMCPTool(t, session, "accept_vuln", acceptVulnArgs)
		assert.True(t, isError)
		assert.Contains(t, text, "403")
	})

	t.Run("should pass the scope check with the manage scope", func(t *testing.T) {
		session := connectMCP(t, srv.URL, actorOwnerID+":manage,scan")

		// the vuln does not exist - but the request made it past scope and RBAC checks
		text, isError := callMCPTool(t, session, "accept_vuln", acceptVulnArgs)
		assert.True(t, isError)
		assert.Contains(t, text, "404")
	})
}
