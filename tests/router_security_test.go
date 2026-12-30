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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/cmd/devguard/api"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/mcpserver"
	"github.com/l3montree-dev/devguard/mocks"
	"github.com/l3montree-dev/devguard/router"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/ory/client-go"
	"github.com/stretchr/testify/mock"
	"go.uber.org/fx"
)

// One server for both variants: buildFullRouterServer configures the database through process-wide env
// variables, so a second server running in parallel would connect to the first one's database.
func TestRouteAccess(t *testing.T) {
	e, app := buildFullRouterServer(t, false)
	specs := routeSpecsInExecutionOrder(t, e)
	if t.Failed() {
		return
	}
	seedSharedRows(t, app)

	for _, variant := range []struct {
		name   string
		public bool
	}{{"private", false}, {"public", true}} {
		t.Run(variant.name, func(t *testing.T) {
			t.Parallel()
			runRouteAccessSweep(t, e, app, specs, variant.public)
		})
	}
}

func runRouteAccessSweep(t *testing.T, e *echo.Echo, app *TestApp, specs []routeSpec, public bool) {
	worlds := make([]world, len(actors))
	for i, a := range actors {
		worlds[i] = seedWorld(t, app, public, a)
	}

	for _, s := range specs {
		t.Run(s.testName(), func(t *testing.T) {
			for i, a := range actors {
				w := worlds[i]
				// actors run in parallel, each in its own world - routes stay sequential so deletions still run last
				t.Run(a.name, func(t *testing.T) {
					t.Parallel()
					target := w.resource(s.resource)
					allowed := expectAllowed(a, s, w, target)

					// denials first: an allowed request may mutate or delete the resource
					if allowed && a.kind != anonymous {
						if s.scope != NoScope {
							t.Run("scope", func(t *testing.T) {
								expectScopeDenial(t, e, w.request(a, s, target, scopesWithout(s.scope)), "all scopes but %q", s.scope)
							})
						}
						if other, ok := w.resourceWithoutRole(a, s.resource); ok {
							t.Run("other-resource", func(t *testing.T) {
								expectAccess(t, e, w.request(a, s, other, s.scopes()), expectAllowed(a, s, w, other),
									"%s of another %s (%s)", s.resource, w.relation(a, s.resource), s.level)
							})
						}
					}

					t.Run("access", func(t *testing.T) {
						expectAccess(t, e, w.request(a, s, target, s.scopes()), allowed, "%s", s.level)
					})
				})
			}
		})
	}
}

type actorKind int

const (
	anonymous actorKind = iota
	user
	orgToken
	projectToken
	assetToken
)

type actor struct {
	name                            string
	kind                            actorKind
	orgRole, projectRole, assetRole shared.Role
}

// project members are always org members and asset members project members, see InviteMembers
var actors = []actor{
	{name: "anonymous", kind: anonymous},
	{name: "outsider", kind: user},
	{name: "org-member", kind: user, orgRole: shared.RoleMember},
	{name: "org-admin", kind: user, orgRole: shared.RoleAdmin},
	{name: "org-owner", kind: user, orgRole: shared.RoleOwner},
	{name: "project-member", kind: user, orgRole: shared.RoleMember, projectRole: shared.RoleMember},
	{name: "project-admin", kind: user, orgRole: shared.RoleMember, projectRole: shared.RoleAdmin},
	{name: "asset-member", kind: user, orgRole: shared.RoleMember, projectRole: shared.RoleMember, assetRole: shared.RoleMember},
	{name: "asset-admin", kind: user, orgRole: shared.RoleMember, projectRole: shared.RoleMember, assetRole: shared.RoleAdmin},
	{name: "org-token", kind: orgToken},
	{name: "project-token", kind: projectToken},
	{name: "asset-token", kind: assetToken},
}

func (a actor) home() resourceLevel {
	switch {
	case a.kind == assetToken || a.assetRole != "":
		return assetResource
	case a.kind == projectToken || a.projectRole != "":
		return projectResource
	case a.kind == orgToken || a.orgRole != "":
		return orgResource
	}
	return noResource
}

func (a actor) tokenKind() TokenKind {
	switch a.kind {
	case orgToken:
		return OrgToken
	case projectToken:
		return ProjectToken
	case assetToken:
		return AssetToken
	}
	return 0
}

func roleRank(r shared.Role) int {
	switch r {
	case shared.RoleMember:
		return 1
	case shared.RoleAdmin:
		return 2
	case shared.RoleOwner:
		return 3
	}
	return 0
}

func expectAllowed(a actor, s routeSpec, w world, r resource) bool {
	switch s.level {
	case Public:
		return true
	case InstanceAdmin:
		return false
	case Authenticated:
		if s.tokens != nil && a.tokenKind() != 0 {
			return *s.tokens&a.tokenKind() != 0
		}
		return a.kind != anonymous
	}

	if a.kind == anonymous || a.kind == user {
		for _, parent := range r.parents() {
			if !w.public && roleRank(w.roleOf(a, parent)) == 0 {
				return false
			}
		}
		rank := roleRank(w.roleOf(a, r))
		switch s.level {
		case Read:
			// anonymous sessions carry no scopes
			return (w.public && (a.kind != anonymous || s.scope == NoScope)) || rank >= 1
		case Write:
			return rank >= 1
		case Admin:
			return rank >= 2
		case Owner:
			return rank >= 3
		}
		return false
	}

	if s.level == Read && w.public {
		return true
	}
	if !w.tokenReaches(a, r) {
		return false
	}
	kinds := defaultTokenAccess(s.level, r.level)
	if s.tokens != nil {
		kinds = *s.tokens
	}
	return kinds&a.tokenKind() != 0
}

type resource struct {
	level                     resourceLevel
	orgID, projectID, assetID uuid.UUID
	orgSlug, projectSlug      string
	assetSlug                 string
	eventID                   uuid.UUID
}

func (r resource) parents() []resource {
	org := resource{level: orgResource, orgID: r.orgID, orgSlug: r.orgSlug}
	switch r.level {
	case projectResource:
		return []resource{org}
	case assetResource:
		project := resource{level: projectResource, orgID: r.orgID, orgSlug: r.orgSlug, projectID: r.projectID, projectSlug: r.projectSlug}
		return []resource{org, project}
	}
	return nil
}

type world struct {
	public              bool
	userID              string
	dependencyProxyKey  string
	org, project, asset resource
	assetInProject      resource
	otherProject        resource
	assetInOtherProject resource
	foreignOrg          resource
	foreignOrgProject   resource
	foreignOrgAsset     resource
}

func (w world) resource(level resourceLevel) resource {
	switch level {
	case orgResource:
		return w.org
	case projectResource:
		return w.project
	case assetResource:
		return w.asset
	}
	return resource{}
}

func (w world) roleOf(a actor, r resource) shared.Role {
	if r.orgID != w.org.orgID {
		return ""
	}
	switch r.level {
	case orgResource:
		return a.orgRole
	case projectResource:
		if roleRank(a.orgRole) >= 2 {
			return shared.RoleAdmin
		}
		if r.projectID == w.project.projectID {
			return a.projectRole
		}
	case assetResource:
		if roleRank(a.orgRole) >= 2 {
			return shared.RoleAdmin
		}
		if r.projectID == w.project.projectID && a.projectRole == shared.RoleAdmin {
			return shared.RoleAdmin
		}
		if r.assetID == w.asset.assetID {
			return a.assetRole
		}
	}
	return ""
}

func (w world) tokenReaches(a actor, r resource) bool {
	if r.orgID != w.org.orgID {
		return false
	}
	switch a.kind {
	case orgToken:
		return true
	case projectToken:
		return r.level == orgResource || r.projectID == w.project.projectID
	case assetToken:
		return r.level == orgResource || (r.level == projectResource && r.projectID == w.project.projectID) || r.assetID == w.asset.assetID
	}
	return false
}

func (w world) resourceWithoutRole(a actor, level resourceLevel) (resource, bool) {
	home := a.home()
	if home == noResource {
		return resource{}, false
	}
	switch level {
	case orgResource:
		return w.foreignOrg, true
	case projectResource:
		if home == orgResource {
			return w.foreignOrgProject, true
		}
		return w.otherProject, true
	case assetResource:
		switch home {
		case orgResource:
			return w.foreignOrgAsset, true
		case projectResource:
			return w.assetInOtherProject, true
		default:
			return w.assetInProject, true
		}
	}
	return resource{}, false
}

func (w world) relation(a actor, level resourceLevel) string {
	other, _ := w.resourceWithoutRole(a, level)
	if other.orgID != w.org.orgID {
		return "organization"
	}
	if level == assetResource && other.projectID == w.project.projectID {
		return "asset in the same project"
	}
	return "project"
}

const (
	headerActorType = "X-Test-Actor-Type"
	headerActorID   = "X-Test-Actor-ID"
	headerScopes    = "X-Test-Scopes"
	headerDenial    = "X-Test-Denial"
)

// go test -run splits patterns on "/", which would make a single route unselectable
func (s routeSpec) testName() string {
	return s.method + " " + strings.ReplaceAll(strings.TrimPrefix(s.path, "/"), "/", ".")
}

func (s routeSpec) scopes() []string {
	if s.scope == NoScope {
		return nil
	}
	return []string{string(s.scope)}
}

func scopesWithout(scope Scope) []string {
	return slices.DeleteFunc([]string{string(ScanScope), string(ManageScope)}, func(s string) bool { return s == string(scope) })
}

func (w world) request(a actor, s routeSpec, r resource, scopes []string) *http.Request {
	req := httptest.NewRequest(s.method, fillParams(s.path, r, w.dependencyProxyKey), nil)
	if s.headerAddressed {
		req.Header.Set("X-Asset-Name", r.orgSlug+"/"+r.projectSlug+"/"+r.assetSlug)
		req.Header.Set("X-Asset-Ref", "main")
	}

	var actorType shared.SessionActor
	var actorID string
	switch a.kind {
	case anonymous:
		return req
	case user:
		actorType, actorID = shared.SessionActorUser, w.userID
	case orgToken:
		actorType, actorID = shared.SessionActorOrg, w.org.orgID.String()
	case projectToken:
		actorType, actorID = shared.SessionActorProject, w.project.projectID.String()
	case assetToken:
		actorType, actorID = shared.SessionActorAsset, w.asset.assetID.String()
	}
	req.Header.Set(headerActorType, string(actorType))
	req.Header.Set(headerActorID, actorID)
	req.Header.Set(headerScopes, strings.Join(scopes, " "))
	return req
}

func expectAccess(t *testing.T, e *echo.Echo, req *http.Request, allowed bool, format string, args ...any) {
	t.Helper()
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	denial := rec.Header().Get(headerDenial)
	desc := fmt.Sprintf(format, args...)
	switch {
	case allowed && denial != "":
		t.Errorf("%s: expected access, got denied (%s, %d)", desc, denial, rec.Code)
	case allowed && rec.Code >= 500:
		t.Errorf("%s: expected access, got %d", desc, rec.Code)
	case !allowed && denial == "":
		t.Errorf("%s: expected an access denial, got %d", desc, rec.Code)
	}
}

func expectScopeDenial(t *testing.T, e *echo.Echo, req *http.Request, format string, args ...any) {
	t.Helper()
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if denial := rec.Header().Get(headerDenial); denial != "scope" {
		t.Errorf("%s: expected a scope denial, got %d (denial: %q)", fmt.Sprintf(format, args...), rec.Code, denial)
	}
}

var destructiveRoutes = []string{
	"DELETE " + assetVersionPath + "/events/:eventID/",
	"DELETE " + assetVersionPath + "/artifacts/:artifactName/",
	"DELETE " + assetVersionPath + "/",
	"DELETE " + assetPath + "/",
	"DELETE " + projectPath + "/",
	"DELETE " + orgPath + "/",
}

func routeSpecsInExecutionOrder(t *testing.T, e *echo.Echo) []routeSpec {
	t.Helper()
	registered := map[string]bool{}
	for _, r := range e.Routes() {
		if r.Method != "echo_route_not_found" {
			registered[r.Method+" "+r.Path] = true
		}
	}

	listed := map[string]bool{}
	var specs, destructive []routeSpec
	for _, s := range routeAccess {
		key := s.method + " " + s.path
		switch {
		case listed[key]:
			t.Errorf("%s is listed twice in routeAccess", key)
		case !registered[key]:
			t.Errorf("%s is listed in routeAccess but not registered - remove it", key)
		case s.resource == noResource && s.level >= Read && s.level <= Owner:
			t.Errorf("%s: level %s needs an org, project or asset in the path", key, s.level)
		case s.level == Public && s.scope != NoScope:
			t.Errorf("%s: public routes can't require a scope", key)
		}
		listed[key] = true
		if slices.Contains(destructiveRoutes, key) {
			destructive = append(destructive, s)
		} else {
			specs = append(specs, s)
		}
	}
	for key := range registered {
		if !listed[key] {
			t.Errorf("%s is not listed in routeAccess (route_access_spec_test.go) - add it with its access level and scope", key)
		}
	}

	slices.SortFunc(destructive, func(a, b routeSpec) int {
		return slices.Index(destructiveRoutes, a.method+" "+a.path) - slices.Index(destructiveRoutes, b.method+" "+b.path)
	})
	return append(specs, destructive...)
}

var echoParamNameRe = regexp.MustCompile(`:([A-Za-z0-9_]+)`)

func fillParams(path string, r resource, dependencyProxyKey string) string {
	named := map[string]string{
		"organization":     r.orgSlug,
		"projectSlug":      r.projectSlug,
		"assetSlug":        r.assetSlug,
		"assetVersionSlug": "main",
		"artifactName":     "artifact",
		"eventID":          r.eventID.String(),
		"secret":           dependencyProxyKey,
		"package":          "six",
	}
	filled := echoParamNameRe.ReplaceAllStringFunc(path, func(m string) string {
		if v, ok := named[strings.TrimPrefix(m, ":")]; ok {
			return v
		}
		// several handlers query the DB with the raw param before any RBAC check - a non-UUID trips a cast error (500)
		return uuid.NewString()
	})
	if strings.Contains(filled, "/risk-history/") {
		filled += "?start=2020-01-01&end=2030-01-01"
	}
	return filled
}

// one world per actor, since allowed requests mutate and delete it
func seedWorld(t *testing.T, app *TestApp, public bool, a actor) world {
	t.Helper()
	w := world{public: public, userID: uuid.NewString()}

	ownerID := uuid.NewString()
	if a.orgRole == shared.RoleOwner {
		ownerID = w.userID
	}
	suffix := a.name + "-" + strconv.FormatBool(public)

	ctx, org := seedOrg(t, app, ownerID, "org-"+suffix, public)
	w.org = org
	w.project = seedProject(t, app, ctx, org, "project", public)
	w.asset = seedAsset(t, app, ctx, ownerID, w.project, "asset", public)
	w.assetInProject = seedAsset(t, app, ctx, ownerID, w.project, "asset-2", public)
	w.otherProject = seedProject(t, app, ctx, org, "project-2", public)
	w.assetInOtherProject = seedAsset(t, app, ctx, ownerID, w.otherProject, "asset", public)

	foreignOwnerID := uuid.NewString()
	foreignCtx, foreignOrg := seedOrg(t, app, foreignOwnerID, "foreign-org-"+suffix, public)
	w.foreignOrg = foreignOrg
	w.foreignOrgProject = seedProject(t, app, foreignCtx, foreignOrg, "project", public)
	w.foreignOrgAsset = seedAsset(t, app, foreignCtx, foreignOwnerID, w.foreignOrgProject, "asset", public)

	rbac := shared.GetRBAC(ctx)
	session := shared.NewSession(w.userID, shared.SessionActorUser, nil, false)
	reqCtx := ctx.Request().Context()
	if a.orgRole != "" && a.orgRole != shared.RoleOwner {
		if err := rbac.GrantRole(reqCtx, session, a.orgRole); err != nil {
			t.Fatalf("failed to grant org role: %v", err)
		}
	}
	if a.projectRole != "" {
		if err := rbac.GrantRoleInProject(reqCtx, session, a.projectRole, w.project.projectID.String()); err != nil {
			t.Fatalf("failed to grant project role: %v", err)
		}
	}
	if a.assetRole != "" {
		if err := rbac.GrantRoleInAsset(reqCtx, session, a.assetRole, w.asset.assetID.String()); err != nil {
			t.Fatalf("failed to grant asset role: %v", err)
		}
	}

	// via the repository so the secret gets a signing key, like in production
	proxySecret, err := repositories.NewDependencyProxyRepository(app.DB, services.NewDBEncryptionService()).
		GetOrCreateByOrgID(reqCtx, nil, org.orgID)
	if err != nil {
		t.Fatalf("failed to seed dependency proxy secret: %v", err)
	}
	w.dependencyProxyKey = proxySecret.Secret.String()
	return w
}

func seedOrg(t *testing.T, app *TestApp, ownerID, slug string, public bool) (shared.Context, resource) {
	t.Helper()
	ctx := echo.New().NewContext(httptest.NewRequest(http.MethodPost, "/", nil), httptest.NewRecorder())
	shared.SetSession(ctx, shared.NewSession(ownerID, shared.SessionActorUser, []string{"manage", "scan"}, false))
	org := &models.Org{Name: slug, Slug: slug, IsPublic: public}
	if err := app.OrgService.CreateOrganization(ctx, org); err != nil {
		t.Fatalf("failed to seed org: %v", err)
	}
	return ctx, resource{level: orgResource, orgID: org.ID, orgSlug: org.Slug}
}

func seedProject(t *testing.T, app *TestApp, ctx shared.Context, org resource, slug string, public bool) resource {
	t.Helper()
	project := &models.Project{Name: slug, Slug: slug, OrganizationID: org.orgID, IsPublic: public}
	if err := app.ProjectService.CreateProject(ctx, project); err != nil {
		t.Fatalf("failed to seed project: %v", err)
	}
	return resource{level: projectResource, orgID: org.orgID, orgSlug: org.orgSlug, projectID: project.ID, projectSlug: project.Slug}
}

func seedAsset(t *testing.T, app *TestApp, ctx shared.Context, ownerID string, project resource, slug string, public bool) resource {
	t.Helper()
	owner := shared.NewSession(ownerID, shared.SessionActorUser, []string{"manage", "scan"}, false)
	asset, err := app.AssetService.CreateAsset(ctx.Request().Context(), shared.GetRBAC(ctx), owner, models.Asset{Name: slug, Slug: slug, ProjectID: project.projectID, IsPublic: public})
	if err != nil {
		t.Fatalf("failed to seed asset: %v", err)
	}
	assetVersion := models.AssetVersion{Name: "main", Slug: "main", AssetID: asset.ID, DefaultBranch: true, Type: "branch"}
	if err := app.DB.Create(&assetVersion).Error; err != nil {
		t.Fatalf("failed to seed asset version: %v", err)
	}
	// artifact and event middlewares look the row up before the RBAC check, a random param would 404/403 first
	artifact := models.Artifact{ArtifactName: "artifact", AssetVersionID: assetVersion.ID, AssetID: asset.ID}
	if err := app.DB.Create(&artifact).Error; err != nil {
		t.Fatalf("failed to seed artifact: %v", err)
	}
	vuln := models.DependencyVuln{
		Vulnerability:    models.Vulnerability{AssetVersionID: assetVersion.ID, AssetID: asset.ID, State: dtos.VulnStateOpen},
		AssetVersionName: assetVersion.Name,
		CVEID:            sharedCVE,
		ComponentPurl:    sharedComponent,
		// vulns without an artifact are cleaned up as orphans, taking the event with them
		Artifacts: []models.Artifact{artifact},
	}
	if err := app.DB.Create(&vuln).Error; err != nil {
		t.Fatalf("failed to seed dependency vuln: %v", err)
	}
	event := models.VulnEvent{Type: dtos.EventTypeDetected, DependencyVulnID: &vuln.ID, UserID: ownerID}
	if err := app.DB.Create(&event).Error; err != nil {
		t.Fatalf("failed to seed vuln event: %v", err)
	}

	r := project
	r.level, r.assetID, r.assetSlug, r.eventID = assetResource, asset.ID, asset.Slug, event.ID
	return r
}

const (
	sharedCVE       = "CVE-2099-0001"
	sharedComponent = "pkg:npm/route-access@1.0.0"
)

func seedSharedRows(t *testing.T, app *TestApp) {
	t.Helper()
	if err := app.DB.Create(&models.CVE{CVE: sharedCVE}).Error; err != nil {
		t.Fatalf("failed to seed cve: %v", err)
	}
	if err := app.DB.Create(&models.Component{ID: sharedComponent}).Error; err != nil {
		t.Fatalf("failed to seed component: %v", err)
	}
}

// fixedIntotoTestKey is a throwaway ECDSA key with no security value - it
// only exists so InToToController has a signing key to load in tests, in
// place of the /intoto-private-key.pem deployment secret production mounts.
const fixedIntotoTestKey = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg1AoltK51PFjgDcxQ
/KYmjcVbjNVLACGHMLr2eneQwk6hRANCAARrS78QS2zqpDH+Lk3Z770lFjjGBJa2
RLL6+9Pwzv++nBR7RcrK6WkMIMgpVISkZFaKBgjygJnKe2xIPoR0ndOo
-----END PRIVATE KEY-----
`

func setupIntotoTestKey(t *testing.T) {
	t.Helper()
	keyPath := t.TempDir() + "/intoto-test-key.pem"
	if err := os.WriteFile(keyPath, []byte(fixedIntotoTestKey), 0600); err != nil {
		t.Fatalf("failed to write intoto test key: %v", err)
	}
	t.Setenv("INTOTO_PRIVATE_KEY_PATH", keyPath)
}

// The dependency-proxy URL endpoints decrypt the per-secret signing key and 500 without one.
func setupAppSideEncryptionKey(t *testing.T) {
	t.Helper()
	keyPath := t.TempDir() + "/app-side-encryption.key"
	if err := os.WriteFile(keyPath, []byte(strings.Repeat("ab", 32)), 0600); err != nil {
		t.Fatalf("failed to write encryption test key: %v", err)
	}
	t.Setenv(services.KeyFilePathENVName, keyPath)
}

func buildFullRouterServer(t *testing.T, public bool) (*echo.Echo, *TestApp) {
	t.Helper()

	db, pool, terminate := InitDatabaseContainer("../initdb.sql")
	t.Cleanup(terminate)

	setupIntotoTestKey(t)
	setupAppSideEncryptionKey(t)

	connCfg := pool.Config().ConnConfig
	t.Setenv("POSTGRES_HOST", connCfg.Host)
	t.Setenv("POSTGRES_PORT", strconv.Itoa(int(connCfg.Port)))
	t.Setenv("POSTGRES_USER", connCfg.User)
	t.Setenv("POSTGRES_PASSWORD", connCfg.Password)
	t.Setenv("POSTGRES_DB", connCfg.Database)
	// CSAFController.GetAggregatorJSON reads API_URL directly and 500s if unset.
	t.Setenv("API_URL", "http://localhost")
	t.Setenv("FRONTEND_URL", "http://localhost")
	pdfAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("%PDF-1.4"))
	}))
	t.Cleanup(pdfAPI.Close)
	t.Setenv("PDF_GENERATION_API", pdfAPI.URL)

	patService := mocks.NewPersonalAccessTokenService(t)
	patService.On("VerifyRequestSignature", mock.Anything, mock.Anything).Maybe().
		Return(func(_ context.Context, req *http.Request) (shared.AuthSession, error) {
			actorType := req.Header.Get(headerActorType)
			if actorType == "" {
				return nil, fmt.Errorf("anonymous request")
			}
			return shared.NewSession(req.Header.Get(headerActorID), shared.SessionActor(actorType), strings.Fields(req.Header.Get(headerScopes)), false), nil
		})
	// bearer token "<actor>:<scope,scope>" - used by the mcp tools
	patService.On("VerifyAPIToken", mock.Anything, mock.Anything).Maybe().
		Return(func(_ context.Context, token string) (shared.AuthSession, error) {
			actor, scopes, ok := strings.Cut(token, ":")
			if !ok {
				return nil, fmt.Errorf("invalid token")
			}
			return shared.NewSession(actor, shared.SessionActorUser, strings.Split(scopes, ","), false), nil
		})
	patService.On("VerifyAdminRequest", mock.Anything).Maybe().Return(false, nil)

	adminClient := mocks.NewAdminClient(t)
	adminClient.On("GetIdentity", mock.Anything, mock.Anything).Maybe().
		Return(func(_ context.Context, userID string) (client.Identity, error) {
			return client.Identity{Id: userID, Traits: map[string]any{"email": userID + "@test.local"}}, nil
		})
	adminClient.On("GetIdentityWithCredentials", mock.Anything, mock.Anything).Maybe().
		Return(func(_ context.Context, userID string) (client.Identity, error) {
			return client.Identity{Id: userID, Traits: map[string]any{"email": userID + "@test.local"}}, nil
		})
	adminClient.On("ListUsers", mock.Anything).Maybe().Return([]client.Identity{}, nil)
	adminClient.On("DeleteIdentity", mock.Anything, mock.Anything).Maybe().Return(nil)

	var apiServer api.Server
	app, fxApp := NewTestAppWithT(t, db, pool, &TestAppOptions{
		SuppressLogs: true,
		ExtraOptions: []fx.Option{
			fx.Provide(api.NewServer),
			router.RouterModule,
			mcpserver.Module,
			fx.Decorate(func(shared.PersonalAccessTokenService) shared.PersonalAccessTokenService {
				return patService
			}),
			fx.Decorate(func(shared.AdminClient) shared.AdminClient {
				return adminClient
			}),
			fx.Invoke(func(router.Routers) {}),
			fx.Populate(&apiServer),
		},
	})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = fxApp.Stop(ctx)
	})

	e := apiServer.Echo
	e.HTTPErrorHandler = func(err error, c echo.Context) {
		code := http.StatusInternalServerError
		var he *echo.HTTPError
		if errors.As(err, &he) {
			code = he.Code
		}
		switch {
		case errors.Is(err, shared.ErrInsufficientScope):
			c.Response().Header().Set(headerDenial, "scope")
		case errors.Is(err, shared.ErrAccessDenied):
			c.Response().Header().Set(headerDenial, "access")
		}
		_ = c.NoContent(code)
	}

	return e, app
}
