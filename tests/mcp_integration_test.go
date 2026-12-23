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
	"github.com/l3montree-dev/devguard/shared"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const mcpEndpoint = "/api/v1/mcp/"

// authTransport sets the credentials of every request of the mcp client.
type authTransport struct {
	setAuth func(*http.Request)
}

func (a authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	a.setAuth(req)
	return http.DefaultTransport.RoundTrip(req)
}

// bearer returns a bearer token the mocked PersonalAccessTokenService of
// buildFullRouterServer understands ("<actor>:<scopes>").
func bearer(token string) func(*http.Request) {
	return func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func connectMCP(t *testing.T, serverURL string, setAuth func(*http.Request)) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             serverURL + mcpEndpoint,
		HTTPClient:           &http.Client{Transport: authTransport{setAuth: setAuth}},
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
	owned := seedWorld(t, app, false, actor{name: "mcp-owner", kind: user, orgRole: shared.RoleOwner})
	membership := seedWorld(t, app, false, actor{name: "mcp-member", kind: user, orgRole: shared.RoleMember})
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)

	acceptVulnArgs := map[string]any{
		"organization":  owned.org.orgSlug,
		"project":       owned.project.projectSlug,
		"asset":         owned.asset.assetSlug,
		"assetVersion":  "main",
		"vulnType":      "dependency",
		"vulnID":        uuid.NewString(),
		"justification": "not reachable",
	}

	t.Run("should run the tools as anonymous without a valid bearer token", func(t *testing.T) {
		for name, setAuth := range map[string]func(*http.Request){
			"no credentials": func(*http.Request) {},
			// the cookie is not forwarded to the loopback requests
			"session cookie": func(req *http.Request) {
				req.AddCookie(&http.Cookie{Name: "ory_kratos_session", Value: "session"})
			},
			"invalid bearer token": bearer("invalid"),
		} {
			t.Run(name, func(t *testing.T) {
				session := connectMCP(t, srv.URL, setAuth)

				text, isError := callMCPTool(t, session, "list_organizations", nil)
				require.False(t, isError, text)
				assert.NotContains(t, text, owned.org.orgSlug)

				text, isError = callMCPTool(t, session, "list_assets", map[string]any{
					"organization": owned.org.orgSlug,
					"project":      owned.project.projectSlug,
				})
				assert.True(t, isError, text)
			})
		}
	})

	t.Run("should list the organizations of the token owner", func(t *testing.T) {
		session := connectMCP(t, srv.URL, bearer(membership.userID+":scan"))

		text, isError := callMCPTool(t, session, "list_organizations", nil)
		require.False(t, isError, text)
		assert.Contains(t, text, membership.org.orgSlug)
	})

	t.Run("should not expose resources of other organizations", func(t *testing.T) {
		session := connectMCP(t, srv.URL, bearer(uuid.NewString()+":manage,scan"))

		text, isError := callMCPTool(t, session, "list_organizations", nil)
		require.False(t, isError, text)
		assert.NotContains(t, text, owned.org.orgSlug)

		text, isError = callMCPTool(t, session, "list_assets", map[string]any{
			"organization": owned.org.orgSlug,
			"project":      owned.project.projectSlug,
		})
		assert.True(t, isError, text)
	})

	t.Run("should require the manage scope to change a vuln", func(t *testing.T) {
		session := connectMCP(t, srv.URL, bearer(owned.userID+":scan"))

		text, isError := callMCPTool(t, session, "accept_vuln", acceptVulnArgs)
		assert.True(t, isError)
		assert.Contains(t, text, "403")
	})

	t.Run("should pass the scope check with the manage scope", func(t *testing.T) {
		session := connectMCP(t, srv.URL, bearer(owned.userID+":manage,scan"))

		// the vuln does not exist - but the request made it past scope and RBAC checks
		text, isError := callMCPTool(t, session, "accept_vuln", acceptVulnArgs)
		assert.True(t, isError)
		assert.Contains(t, text, "404")
	})
}
