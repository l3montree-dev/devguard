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
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	vulnTypeDependency = "dependency"
	vulnTypeFirstParty = "first-party"

	// lists are paged - an asset can have thousands of vulnerabilities, returning
	// all of them at once would blow up the context of the LLM
	defaultPageSize = 20
	maxPageSize     = 100 // shared.GetPageInfo caps the page size at 100

	// not a vuln state - disables the state filter
	stateAll = "all"
)

type assetVersionArgs struct {
	assetArgs
	AssetVersion string `json:"assetVersion" jsonschema:"asset version slug (branch or tag ref, e.g. 'main'), see list_asset_versions"`
}

type listVulnsArgs struct {
	assetVersionArgs
	State    string `json:"state,omitempty" jsonschema:"only return vulnerabilities in this state, defaults to 'open'"`
	Page     int    `json:"page,omitempty" jsonschema:"page number, starts at 1"`
	PageSize int    `json:"pageSize,omitempty" jsonschema:"number of vulnerabilities per page, defaults to 20"`
}

type vulnArgs struct {
	assetVersionArgs
	VulnType string `json:"vulnType" jsonschema:"'dependency' for dependency vulnerabilities (SCA) or 'first-party' for first-party vulnerabilities (SAST, secrets, IaC)"`
	VulnID   string `json:"vulnID" jsonschema:"vulnerability ID (UUID)"`
}

func (a vulnArgs) path() (string, error) {
	return vulnPath(a.Organization, a.Project, a.Asset, a.AssetVersion, a.VulnType, a.VulnID)
}

type acceptVulnArgs struct {
	vulnArgs
	Justification string `json:"justification" jsonschema:"justification for the status change. Supports Markdown formatting (headings, bullet lists, code blocks, bold/italic). Write a clear, structured explanation of the reasoning."`
}

type commentVulnArgs struct {
	vulnArgs
	Comment string `json:"comment" jsonschema:"the comment, e.g. the result of the analysis. Supports Markdown formatting (headings, bullet lists, code blocks, bold/italic)."`
}

type falsePositiveArgs struct {
	acceptVulnArgs
	MechanicalJustification dtos.MechanicalJustificationType `json:"mechanicalJustification" jsonschema:"machine readable VEX justification, exported in the VEX report"`
}

type vulnPage[T any] struct {
	Vulnerabilities []T    `json:"vulnerabilities"`
	Total           int64  `json:"total"`
	Page            int    `json:"page"`
	PageSize        int    `json:"pageSize"`
	NextStep        string `json:"next_step,omitempty"`
}

func registerVulnTools(srv *mcp.Server, client APIClient) {
	mcp.AddTool(srv, &mcp.Tool{
		Name: "list_dependency_vulns",
		Description: `List dependency vulnerabilities (SCA) for a specific asset version, sorted by CVSS (highest first). The result is paged - check total and request further pages if needed.

If the user confirms assessment, process open vulnerabilities grouped by severity — in this order: CRITICAL (CVSS ≥ 9.0), HIGH (7.0–8.9), MEDIUM (4.0–6.9), LOW (< 4.0).
Within each severity group, call get_vuln_details for each vulnerability and apply the assessment logic described there before moving to the next group.
This grouping ensures expensive reachability analysis is spent on the highest-risk issues first.`,
		InputSchema: listVulnsSchema(),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, listDependencyVulns(client))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_first_party_vulns",
		Description: "List first-party vulnerabilities (SAST, secrets, IaC) for a specific asset version. The result is paged - check total and request further pages if needed.",
		InputSchema: listVulnsSchema(),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, listFirstPartyVulns(client))

	mcp.AddTool(srv, &mcp.Tool{
		Name: "get_vuln_details",
		Description: `Fetch full details of a single vulnerability. For dependency vulnerabilities this includes CVE description, CVSS, EPSS score, attack vector, exploit availability, dependency path, fix version, event history and how often the vulnerability was accepted or marked as false positive in other assets (hints). For first-party vulnerabilities this includes the rule, the affected file and code snippets.

ASSESSMENT LOGIC (dependency vulnerabilities) — apply this after fetching details:

1. FIX (highest priority):
   If directDependencyFixedVersion is set → always recommend fixing, regardless of reachability or severity.

2. FALSE POSITIVE — VERIFY THE PACKAGE IS A REAL PRODUCTION DEPENDENCY (always do this first):
   Parse the componentPurl to extract the package name and version (e.g. pkg:npm/lodash@4.17.21 → name: lodash, pkg:golang/github.com/foo/bar@v1.2.3 → module path: github.com/foo/bar).

   STEP A — Find the canonical dependency declaration:
   Search for where this package is declared as an actual dependency in the project's dependency manifest files:
   - JavaScript/TypeScript: package.json (dependencies, peerDependencies), package-lock.json, yarn.lock, pnpm-lock.yaml
   - Go: go.mod, go.sum
   - Python: requirements.txt, pyproject.toml, setup.py, Pipfile, poetry.lock
   - Java/Kotlin: pom.xml, build.gradle, gradle.lockfile
   - Rust: Cargo.toml, Cargo.lock
   - Ruby: Gemfile, Gemfile.lock
   - .NET: *.csproj, packages.lock.json

   STEP B — Determine the source context of those manifest files:
   Check whether the manifest files that declare this package are themselves inside a non-production directory:
   - testdata/, test-fixtures/, fixtures/, __fixtures__/, testfiles/, sample-data/, examples/, demo/
   - Any directory whose path contains: test, spec, mock, stub, fake, example, sample, demo
   - SBOM/CycloneDX/SPDX fixture files (*.cdx.json, *.sbom.json, *.spdx.json, large-sbom*.json, etc.) that serve as test input data for the scanner itself

   If the ONLY references to this package are inside such non-production directories or fixture files, the package is NOT part of the actual software being shipped → call mark_vuln_false_positive with mechanicalJustification "component_not_present" and justification: "package [name] only appears in [file path(s)], which are test fixture/sample data files, not a real installed dependency of the project".

   STEP C — Check production vs. dev scope within real manifests:
   If the package IS in a real manifest, check whether it is scoped exclusively to dev/test:
   - npm: only in devDependencies (never in dependencies or peerDependencies)
   - Maven: scope=test or scope=provided only
   - Gradle: testImplementation / testRuntimeOnly only
   - Python: only in [dev-dependencies] / extras = ["dev"] groups
   - Go: only imported in *_test.go files
   → If dev/test-only → call mark_vuln_false_positive with mechanicalJustification "component_not_present" and justification "package only declared as dev/test dependency, not part of production build".

   If the package is a legitimate production dependency → continue to step 3.

3. FALSE POSITIVE — REACHABILITY ANALYSIS:
   Only if you are certain the vulnerable code is NOT reachable in production.
   Perform reachability analysis in stages based on the vulnerabilityPath:

   STAGE A — Direct dependency:
   If vulnerabilityPath has only 1 hop (direct dependency):
   - Extract the specific vulnerable function/class/method from the CVE description.
   - Search the codebase using grep/ripgrep for: the exact function name, common call patterns, and any import of the package.
   - If the vulnerable function is definitively not called anywhere → call mark_vuln_false_positive with mechanicalJustification "vulnerable_code_not_in_execute_path".

   STAGE B — Transitive dependency (vulnerabilityPath has 2+ hops):
   The path looks like: [your-project → direct-dep → ... → vulnerable-pkg]
   Work through the chain step by step:
   Step 1: Identify the vulnerable function in vulnerable-pkg from the CVE description.
   Step 2: Search the intermediate dependency (the package one level above vulnerable-pkg in the path) for calls to that function. Look in vendor/, node_modules/, or the package source if available. Identify which function(s) in the intermediate package call the vulnerable function.
   Step 3: Search the project source code for calls to those intermediate functions (the ones found in Step 2).
   Step 4: If the project does not call any of those intermediate functions → the vulnerability is not reachable → call mark_vuln_false_positive with mechanicalJustification "vulnerable_code_not_in_execute_path" and a justification summarizing the call-chain analysis.
   Step 5: If the project does call those functions, check WHICH project functions make those calls, and whether those project functions are themselves reachable (e.g. not dead code, not test-only). If they are unreachable/dead code → call mark_vuln_false_positive. If reachable → the vulnerability is reachable, proceed to step 4.

   For large transitive chains (3+ hops), repeat the pattern: find the callers at each level until you either confirm reachability or confirm it is not reachable.
   Use mark_vuln_false_positive sparingly: when in doubt or if the analysis is inconclusive, prefer accept_vuln.

4. ACCEPT:
   The vulnerability is real and potentially reachable, but risk is consciously accepted. Call accept_vuln when ALL of the following apply:
   - No fix available
   - Not clearly unreachable (otherwise mark_vuln_false_positive)
   - Multiple risk signals are low: EPSS < 0.01 AND no verified exploits, OR attack vector is LOCAL/PHYSICAL, OR CVSS < 4.0 with no known exploits

5. Otherwise → recommend the user to investigate and fix manually.

If the user does not want to change the state, the analysis is inconclusive, or the recommendation is to fix manually, document the analysis with comment_vuln instead - it does not change the state of the vulnerability.

Always include a justification when calling accept_vuln or mark_vuln_false_positive.
The justification MUST include: which files were searched, what was or was not found, and the reasoning for the conclusion. It is limited to 4000 characters - summarize, do not paste search output.`,
		InputSchema: vulnSchema[vulnArgs](),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, getVulnDetails(client))

	// no IdempotentHint: every call creates a new vuln event
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "accept_vuln",
		Description: "Accept a vulnerability (risk consciously accepted). Use when no fix is available and multiple low-risk signals apply. Always pass a justification explaining why the risk is accepted.",
		InputSchema: vulnSchema[acceptVulnArgs](),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false)},
	}, acceptVuln(client))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "mark_vuln_false_positive",
		Description: "Mark a vulnerability as false positive. Only use when you have confirmed through codebase analysis that the component is not part of the production build or the vulnerable function is definitively not reachable. Always pass a justification with the specific evidence (e.g. which function was searched and not found).",
		InputSchema: vulnSchema[falsePositiveArgs](),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false)},
	}, markVulnFalsePositive(client))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "comment_vuln",
		Description: "Add a comment to a vulnerability without changing its state. Use it to document an analysis (e.g. the reachability findings) when the state should not be changed, the analysis is inconclusive, or the recommendation is to fix it manually.",
		InputSchema: vulnSchema[commentVulnArgs](),
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false)},
	}, commentVuln(client))
}

func listVulnsSchema() *jsonschema.Schema {
	return inputSchema[listVulnsArgs](func(p map[string]*jsonschema.Schema) {
		p["state"].Enum = []any{
			dtos.VulnStateOpen,
			dtos.VulnStateFixed,
			dtos.VulnStateAccepted,
			dtos.VulnStateFalsePositive,
			dtos.VulnStateMarkedForTransfer,
			stateAll,
		}
		p["page"].Minimum = new(1.0)
		p["pageSize"].Minimum = new(1.0)
		p["pageSize"].Maximum = new(float64(maxPageSize))
	})
}

// vulnSchema adds the constraints shared by all tools addressing a single vulnerability.
func vulnSchema[T any]() *jsonschema.Schema {
	return inputSchema[T](func(p map[string]*jsonschema.Schema) {
		p["vulnType"].Enum = []any{vulnTypeDependency, vulnTypeFirstParty}
		p["vulnID"].Format = "uuid"
		// limit of dtos.CreateEventRequest - a comment is sent as justification
		for _, name := range []string{"justification", "comment"} {
			if text, ok := p[name]; ok {
				text.MaxLength = new(4000)
			}
		}
		if mechanicalJustification, ok := p["mechanicalJustification"]; ok {
			mechanicalJustification.Enum = []any{
				dtos.ComponentNotPresent,
				dtos.VulnerableCodeNotPresent,
				dtos.VulnerableCodeNotInExecutePath,
				dtos.VulnerableCodeCannotBeControlledByAdversary,
				dtos.InlineMitigationsAlreadyExist,
			}
		}
	})
}

// listQuery builds the query of the paged list endpoints, the same parameters the web frontend sends.
func listQuery(args listVulnsArgs) url.Values {
	query := url.Values{}
	query.Set("page", strconv.Itoa(max(args.Page, 1)))
	query.Set("pageSize", strconv.Itoa(cmp.Or(args.PageSize, defaultPageSize)))
	if state := cmp.Or(args.State, string(dtos.VulnStateOpen)); state != stateAll {
		query.Set("filterQuery[state][is]", state)
	}
	return query
}

func listDependencyVulns(client APIClient) mcp.ToolHandlerFor[listVulnsArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args listVulnsArgs) (*mcp.CallToolResult, any, error) {
		path, err := assetVersionPath(args.Organization, args.Project, args.Asset, args.AssetVersion)
		if err != nil {
			return nil, nil, err
		}
		query := listQuery(args)
		query.Set("flat", "true")
		query.Set("sort[CVE.cvss]", "desc")

		var paged shared.Paged[dtos.DependencyVuln]
		if err := client.Do(ctx, req, http.MethodGet, path+"/dependency-vulns/?"+query.Encode(), nil, &paged); err != nil {
			return nil, nil, fmt.Errorf("could not fetch dependency vulnerabilities: %w", err)
		}
		return nil, vulnPage[dtos.DependencyVuln]{
			Vulnerabilities: paged.Data,
			Total:           paged.Total,
			Page:            paged.Page,
			PageSize:        paged.PageSize,
			NextStep:        "Should I get details and analyze the vulnerabilities one by one? If yes, please provide the path to the source code (or a repository URL).",
		}, nil
	}
}

func listFirstPartyVulns(client APIClient) mcp.ToolHandlerFor[listVulnsArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args listVulnsArgs) (*mcp.CallToolResult, any, error) {
		path, err := assetVersionPath(args.Organization, args.Project, args.Asset, args.AssetVersion)
		if err != nil {
			return nil, nil, err
		}
		var paged shared.Paged[dtos.FirstPartyVuln]
		if err := client.Do(ctx, req, http.MethodGet, path+"/first-party-vulns/?"+listQuery(args).Encode(), nil, &paged); err != nil {
			return nil, nil, fmt.Errorf("could not fetch first-party vulnerabilities: %w", err)
		}
		return nil, vulnPage[dtos.FirstPartyVuln]{
			Vulnerabilities: paged.Data,
			Total:           paged.Total,
			Page:            paged.Page,
			PageSize:        paged.PageSize,
		}, nil
	}
}

func getVulnDetails(client APIClient) mcp.ToolHandlerFor[vulnArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args vulnArgs) (*mcp.CallToolResult, any, error) {
		path, err := args.path()
		if err != nil {
			return nil, nil, err
		}

		if args.VulnType == vulnTypeFirstParty {
			var vuln dtos.DetailedFirstPartyVuln
			if err := client.Do(ctx, req, http.MethodGet, path, nil, &vuln); err != nil {
				return nil, nil, fmt.Errorf("could not fetch vulnerability details: %w", err)
			}
			return nil, map[string]any{"vuln": vuln}, nil
		}

		var vuln dtos.DetailedDependencyVulnWithRelations
		if err := client.Do(ctx, req, http.MethodGet, path, nil, &vuln); err != nil {
			return nil, nil, fmt.Errorf("could not fetch vulnerability details: %w", err)
		}
		// hints only exist for dependency vulns
		var hints dtos.DependencyVulnHints
		if err := client.Do(ctx, req, http.MethodGet, path+"hints/", nil, &hints); err != nil {
			return nil, nil, fmt.Errorf("could not fetch vulnerability hints: %w", err)
		}
		return nil, map[string]any{
			"vuln":      vuln,
			"hints":     hints,
			"next_step": "Based on the assessment above: should I apply the suggested actions (mark as false positive or accept the vulnerability), or only add the analysis as a comment?",
		}, nil
	}
}

func acceptVuln(client APIClient) mcp.ToolHandlerFor[acceptVulnArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args acceptVulnArgs) (*mcp.CallToolResult, any, error) {
		return createVulnEvent(ctx, req, client, args.vulnArgs, dtos.CreateEventRequest{
			StatusType:    string(dtos.EventTypeAccepted),
			Justification: args.Justification,
		})
	}
}

func markVulnFalsePositive(client APIClient) mcp.ToolHandlerFor[falsePositiveArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args falsePositiveArgs) (*mcp.CallToolResult, any, error) {
		return createVulnEvent(ctx, req, client, args.vulnArgs, dtos.CreateEventRequest{
			StatusType:              string(dtos.EventTypeFalsePositive),
			Justification:           args.Justification,
			MechanicalJustification: args.MechanicalJustification,
		})
	}
}

func commentVuln(client APIClient) mcp.ToolHandlerFor[commentVulnArgs, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, args commentVulnArgs) (*mcp.CallToolResult, any, error) {
		return createVulnEvent(ctx, req, client, args.vulnArgs, dtos.CreateEventRequest{
			StatusType:    string(dtos.EventTypeComment),
			Justification: args.Comment,
		})
	}
}

func createVulnEvent(ctx context.Context, req *mcp.CallToolRequest, client APIClient, args vulnArgs, event dtos.CreateEventRequest) (*mcp.CallToolResult, any, error) {
	path, err := args.path()
	if err != nil {
		return nil, nil, err
	}
	if err := client.Do(ctx, req, http.MethodPost, path, event, nil); err != nil {
		return nil, nil, fmt.Errorf("could not create vuln event: %w", err)
	}
	return nil, map[string]string{"vulnID": args.VulnID, "status": event.StatusType}, nil
}
