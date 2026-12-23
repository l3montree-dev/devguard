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
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeClient records the requested paths and answers every request with response.
type fakeClient struct {
	paths    []string
	bodies   []any
	response string
}

func (c *fakeClient) Do(_ context.Context, _ *mcp.CallToolRequest, _, path string, body any, response any) error {
	c.paths = append(c.paths, path)
	if body != nil {
		c.bodies = append(c.bodies, body)
	}
	if response == nil || c.response == "" {
		return nil
	}
	return json.Unmarshal([]byte(c.response), response)
}

func connect(t *testing.T, client APIClient) *mcp.ClientSession {
	t.Helper()
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	_, err := NewServer(client).Connect(t.Context(), serverTransport, nil)
	require.NoError(t, err)

	session, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(t.Context(), clientTransport, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func callTool(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	require.NoError(t, err)
	return res
}

func resultText(res *mcp.CallToolResult) string {
	var sb strings.Builder
	for _, c := range res.Content {
		if text, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(text.Text)
		}
	}
	return sb.String()
}

func vulnToolArgs(vulnType string) map[string]any {
	return map[string]any{
		"organization": "org",
		"project":      "project",
		"asset":        "asset",
		"assetVersion": "main",
		"vulnType":     vulnType,
		"vulnID":       uuid.NewString(),
	}
}

func TestNewServer(t *testing.T) {
	t.Run("should register all tools with valid input schemas", func(t *testing.T) {
		session := connect(t, &fakeClient{})

		tools, err := session.ListTools(t.Context(), nil)
		require.NoError(t, err)

		names := make([]string, 0, len(tools.Tools))
		for _, tool := range tools.Tools {
			names = append(names, tool.Name)
		}
		assert.ElementsMatch(t, []string{
			"list_organizations", "list_all_assets",
			"list_projects", "create_project",
			"list_assets", "list_asset_versions", "create_asset",
			"list_dependency_vulns", "list_first_party_vulns", "get_vuln_details", "accept_vuln", "mark_vuln_false_positive", "comment_vuln",
		}, names)
	})
}

func TestListDependencyVulns(t *testing.T) {
	args := map[string]any{"organization": "org", "project": "project", "asset": "asset", "assetVersion": "main"}

	t.Run("should only request one page of open vulns sorted by cvss by default", func(t *testing.T) {
		client := &fakeClient{response: `{"data":[],"total":0,"page":1,"pageSize":20}`}
		res := callTool(t, connect(t, client), "list_dependency_vulns", args)
		require.False(t, res.IsError, resultText(res))

		require.Len(t, client.paths, 1)
		path, rawQuery, _ := strings.Cut(client.paths[0], "?")
		assert.Equal(t, "/organizations/org/projects/project/assets/asset/refs/main/dependency-vulns/", path)
		query, err := url.ParseQuery(rawQuery)
		require.NoError(t, err)
		assert.Equal(t, "true", query.Get("flat"))
		assert.Equal(t, "1", query.Get("page"))
		assert.Equal(t, "20", query.Get("pageSize"))
		assert.Equal(t, "open", query.Get("filterQuery[state][is]"))
		assert.Equal(t, "desc", query.Get("sort[CVE.cvss]"))
	})

	t.Run("should not filter by state if all states are requested", func(t *testing.T) {
		client := &fakeClient{response: `{"data":[]}`}
		res := callTool(t, connect(t, client), "list_dependency_vulns", map[string]any{
			"organization": "org", "project": "project", "asset": "asset", "assetVersion": "main",
			"state": "all", "page": 3, "pageSize": 50,
		})
		require.False(t, res.IsError, resultText(res))

		_, rawQuery, _ := strings.Cut(client.paths[0], "?")
		query, err := url.ParseQuery(rawQuery)
		require.NoError(t, err)
		assert.False(t, query.Has("filterQuery[state][is]"))
		assert.Equal(t, "3", query.Get("page"))
		assert.Equal(t, "50", query.Get("pageSize"))
	})

	t.Run("should reject a page size above the api limit", func(t *testing.T) {
		client := &fakeClient{}
		res := callTool(t, connect(t, client), "list_dependency_vulns", map[string]any{
			"organization": "org", "project": "project", "asset": "asset", "assetVersion": "main",
			"pageSize": 1000,
		})
		assert.True(t, res.IsError)
		assert.Empty(t, client.paths)
	})
}

func TestGetVulnDetails(t *testing.T) {
	t.Run("should fetch hints for dependency vulns", func(t *testing.T) {
		client := &fakeClient{response: `{}`}
		res := callTool(t, connect(t, client), "get_vuln_details", vulnToolArgs(vulnTypeDependency))
		require.False(t, res.IsError, resultText(res))

		require.Len(t, client.paths, 2)
		assert.Contains(t, client.paths[0], "/dependency-vulns/")
		assert.True(t, strings.HasSuffix(client.paths[1], "/hints/"))
	})

	t.Run("should not fetch hints for first-party vulns - the route does not exist", func(t *testing.T) {
		client := &fakeClient{response: `{"ruleId":"go/sql-injection","uri":"main.go"}`}
		res := callTool(t, connect(t, client), "get_vuln_details", vulnToolArgs(vulnTypeFirstParty))
		require.False(t, res.IsError, resultText(res))

		require.Len(t, client.paths, 1)
		assert.Contains(t, client.paths[0], "/first-party-vulns/")
		// decoded as first-party vuln - the rule must not get lost
		assert.Contains(t, resultText(res), "go/sql-injection")
	})
}

func TestMarkVulnFalsePositive(t *testing.T) {
	t.Run("should send the mechanical justification", func(t *testing.T) {
		client := &fakeClient{response: `{}`}
		args := vulnToolArgs(vulnTypeDependency)
		args["justification"] = "only used in testdata/"
		args["mechanicalJustification"] = "component_not_present"

		res := callTool(t, connect(t, client), "mark_vuln_false_positive", args)
		require.False(t, res.IsError, resultText(res))

		require.Len(t, client.bodies, 1)
		body, err := json.Marshal(client.bodies[0])
		require.NoError(t, err)
		assert.JSONEq(t, `{"status":"falsePositive","justification":"only used in testdata/","mechanicalJustification":"component_not_present"}`, string(body))
	})

	t.Run("should reject requests the api would reject", func(t *testing.T) {
		tooLong := vulnToolArgs(vulnTypeDependency)
		tooLong["justification"] = strings.Repeat("a", 4001)
		tooLong["mechanicalJustification"] = "component_not_present"

		unknownJustification := vulnToolArgs(vulnTypeDependency)
		unknownJustification["justification"] = "because"
		unknownJustification["mechanicalJustification"] = "trust me"

		missingJustification := vulnToolArgs(vulnTypeDependency)
		missingJustification["mechanicalJustification"] = "component_not_present"

		for name, args := range map[string]map[string]any{
			"justification too long":           tooLong,
			"unknown mechanical justification": unknownJustification,
			"missing justification":            missingJustification,
		} {
			t.Run(name, func(t *testing.T) {
				client := &fakeClient{}
				res := callTool(t, connect(t, client), "mark_vuln_false_positive", args)
				assert.True(t, res.IsError)
				assert.Empty(t, client.paths)
			})
		}
	})
}

func TestVulnPath(t *testing.T) {
	t.Run("should escape every path segment", func(t *testing.T) {
		path, err := vulnPath("org/../../admin", "project?x=y", "asset", "main", vulnTypeDependency, "6f1a2b3c-0000-4000-8000-000000000000")
		require.NoError(t, err)
		assert.Equal(t, "/organizations/org%2F..%2F..%2Fadmin/projects/project%3Fx=y/assets/asset/refs/main/dependency-vulns/6f1a2b3c-0000-4000-8000-000000000000/", path)
	})

	t.Run("should reject invalid input", func(t *testing.T) {
		_, err := vulnPath("", "project", "asset", "main", vulnTypeDependency, uuid.NewString())
		assert.Error(t, err)

		_, err = vulnPath("org", "project", "asset", "main", "license", uuid.NewString())
		assert.Error(t, err)

		_, err = vulnPath("org", "project", "asset", "main", vulnTypeDependency, "../../admin")
		assert.Error(t, err)
	})
}
