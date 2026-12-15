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

package dependencyfirewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	pathpkg "path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/labstack/echo/v4"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/singleflight"
	"gopkg.in/yaml.v3"
)

var depProxyTracer = otel.Tracer("devguard/dependency-proxy")

// trimWithRegex is a shared helper for ecosystem.trimPrefix implementations.
func trimWithRegex(path string, re *regexp.Regexp) string {
	encoded := re.ReplaceAllString(path, "")
	decoded, err := url.PathUnescape(encoded)
	if err != nil {
		decoded = encoded
	}
	// collapse dot segments like url.JoinPath does before the upstream fetch - otherwise routing and the
	// package checks see a different path than the one fetched (e.g. "evil.apk/x/.." fetches "evil.apk")
	cleaned := strings.TrimPrefix(pathpkg.Clean("/"+decoded), "/")
	if cleaned != "" && strings.HasSuffix(decoded, "/") {
		cleaned += "/"
	}
	return cleaned
}

type DependencyProxyCache struct {
	CacheDir string
	// MaxSizeMB bounds the size of each organization's in-memory-tracked,
	// disk-backed package cache. Defaults to 1024 (1GB) per organization if unset.
	MaxSizeMB int
}

type DependencyProxyConfigs struct {
	Rules      []celrules.CompiledPackageRule `yaml:"-"`
	Registries dtos.RegistryConfigs           `yaml:"registries"`
	Secret     uuid.UUID                      `yaml:"-"`
	Hash       string                         `yaml:"-"`
	// the org, project or asset owning the config file
	modelID uuid.UUID
	// org, project ancestors, project and asset - every model whose secrets are replaced in the config file
	secretScopeIDs []uuid.UUID
}

func (c DependencyProxyConfigs) isAffectedBy(change events.DependencyProxyConfigChangedPayload) bool {
	if change.IncludeDescendants {
		return slices.Contains(c.secretScopeIDs, change.ModelID)
	}
	return c.modelID == change.ModelID
}

func (c DependencyProxyConfigs) getRegistry(eco ecosystem, defaultRegistry string) string {
	individualRegistry := c.Registries[eco.name()]
	if individualRegistry == nil {
		return defaultRegistry
	}
	return individualRegistry.GetURL()
}

type DependencyProxyController struct {
	assetRepository        shared.AssetRepository
	projectRepository      shared.ProjectRepository
	orgRepository          shared.OrganizationRepository
	dependencyProxyService shared.DependencyProxySecretService
	secretService          shared.SecretService
	maliciousChecker       shared.MaliciousPackageChecker
	caches                 *secretCaches
	client                 *http.Client
	configCache            *expirable.LRU[string, DependencyProxyConfigs]
	configInFlight         *singleflight.Group
}

func NewDependencyProxyController(
	dependencyProxyService shared.DependencyProxySecretService,
	config DependencyProxyCache,
	maliciousChecker shared.MaliciousPackageChecker,
	assetRepository shared.AssetRepository,
	projectRepository shared.ProjectRepository,
	orgRepository shared.OrganizationRepository,
	secretService shared.SecretService,
	broker events.Broker,
) *DependencyProxyController {
	if maliciousChecker == nil {
		panic("maliciousChecker must not be nil: dependency proxy firewall would be silently disabled")
	}

	controller := &DependencyProxyController{
		dependencyProxyService: dependencyProxyService,
		maliciousChecker:       maliciousChecker,
		caches:                 newSecretCaches(config.CacheDir, config.MaxSizeMB),
		assetRepository:        assetRepository,
		projectRepository:      projectRepository,
		orgRepository:          orgRepository,
		secretService:          secretService,
		configInFlight:         &singleflight.Group{},
		configCache:            expirable.NewLRU[string, DependencyProxyConfigs](0, nil, 5*time.Minute),
		client: &http.Client{
			Timeout:   60 * time.Second,
			Transport: utils.EgressTransport,
		},
	}

	if err := broker.Subscribe(events.DependencyProxyConfigChanged, events.NewSubscriptionHandler(controller.invalidateConfigCache, nil)); err != nil {
		panic("could not subscribe to dependency proxy config changed events (pub/sub)")
	}

	return controller
}

func (d *DependencyProxyController) invalidateConfigCache(ctx context.Context, payload json.RawMessage) {
	var change events.DependencyProxyConfigChangedPayload
	if err := json.Unmarshal(payload, &change); err != nil {
		slog.Error("could not parse dependency proxy config change, purging the whole config cache", "err", err)
		d.configCache.Purge()
		return
	}
	for _, secret := range d.configCache.Keys() {
		if config, ok := d.configCache.Peek(secret); ok && config.isAffectedBy(change) {
			d.configCache.Remove(secret)
		}
	}
}

func (d *DependencyProxyController) fetchFromUpstream(ctx context.Context, eco ecosystem, upstreamURL, requestPath string, headers http.Header, body io.Reader) ([]byte, http.Header, int, error) {
	return d.fetchFromUpstreamWithAuth(ctx, eco, upstreamURL, requestPath, nil, headers, body)
}

func (d *DependencyProxyController) fetchFromUpstreamWithAuth(ctx context.Context, eco ecosystem, upstreamURL, requestPath string, auth *dtos.RegistryAuth, headers http.Header, body io.Reader) ([]byte, http.Header, int, error) {
	requestPath = strings.TrimRight(requestPath, "/")
	url, err := url.JoinPath(upstreamURL, requestPath)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to join URL: %w", err)
	}
	slog.Debug("Fetching from upstream", "proxy", eco.name(), "url", url, "bodyPresent", body != nil)

	method := "GET"
	if body != nil {
		method = "POST"
	}

	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to create request: %w", err)
	}

	switch {
	case auth == nil:
	case auth.Type == "token":
		req.Header.Set("Authorization", "Bearer "+auth.Token)
	case auth.Type == "basic-auth":
		req.SetBasicAuth(auth.Username, auth.Password)
	}

	if method == "POST" {
		if contentType := headers.Get("Content-Type"); contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to fetch: %w", err)
	}
	defer resp.Body.Close()

	data, err := utils.ReadLimited(resp.Body, maxUpstreamResponseBytes)
	if err != nil {
		return nil, nil, resp.StatusCode, fmt.Errorf("failed to read response: %w", err)
	}

	return data, resp.Header, resp.StatusCode, nil
}

// responses are held in memory
const maxUpstreamResponseBytes = 2 << 30 // 2GB

func ensureReadMethod(c shared.Context) error {
	if c.Request().Method != http.MethodGet && c.Request().Method != http.MethodHead {
		return echo.NewHTTPError(http.StatusMethodNotAllowed, "Method not allowed")
	}
	return nil
}

func SecurityHeadersMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		c.Response().Header().Set("X-Content-Type-Options", "nosniff")
		c.Response().Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		return next(c)
	}
}

func isOriginStateHeader(key string) bool {
	switch http.CanonicalHeaderKey(key) {
	case "Set-Cookie", "Set-Cookie2", "Clear-Site-Data", "Refresh", "Strict-Transport-Security",
		"Content-Security-Policy", "Content-Security-Policy-Report-Only", "X-Content-Type-Options":
		return true
	}
	return strings.HasPrefix(http.CanonicalHeaderKey(key), "Access-Control-")
}

func (d *DependencyProxyController) passthroughUpstreamResponse(c shared.Context, headers http.Header, statusCode int, data []byte) error {
	for key, values := range headers {
		if isOriginStateHeader(key) {
			continue
		}
		for _, value := range values {
			c.Response().Header().Add(key, value)
		}
	}

	return c.Blob(statusCode, headers.Get("Content-Type"), data)
}

// @Summary Get organization dependency proxy URLs
// @Tags Dependency Firewall
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "organization slug"
// @Success 200 {object} map[string]string
// @Router /organizations/{organization}/dependency-proxy-urls/ [get]
func (d *DependencyProxyController) GetOrgDependencyProxyURLs(ctx shared.Context) error {
	return d.GetDependencyProxyURLs(ctx)
}

// @Summary Get dependency proxy cache statistics for an organization, project or asset
// @Tags Dependency Firewall
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "organization slug"
// @Success 200 {object} dependencyfirewall.CacheStats
// @Router /organizations/{organization}/dependency-proxy/cache-stats/ [get]
// @Router /organizations/{organization}/projects/{projectSlug}/dependency-proxy/cache-stats/ [get]
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/dependency-proxy/cache-stats/ [get]
func (d *DependencyProxyController) GetSecretCacheStats(ctx shared.Context) error {
	secret, err := d.secretFromContext(ctx)
	if err != nil {
		return err
	}
	e, err := d.caches.forSecret(secret)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "failed to get cache stats for the secret").WithInternal(err)
	}
	return ctx.JSON(http.StatusOK, e.Stats())
}

// @Summary Get instance-wide dependency proxy cache statistics
// @Tags Admin
// @Security AdminSignedAuth
// @Success 200 {object} dependencyfirewall.CacheStats
// @Router /admin/statistics/dependency-proxy-cache/ [get]
func (d *DependencyProxyController) GetInstanceCacheStats(ctx shared.Context) error {
	return ctx.JSON(http.StatusOK, d.caches.Stats())
}

// @Summary Get project dependency proxy URLs
// @Tags Dependency Firewall
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "organization slug"
// @Param projectSlug path string true "project slug"
// @Success 200 {object} map[string]string
// @Router /organizations/{organization}/projects/{projectSlug}/dependency-proxy-urls/ [get]
func (d *DependencyProxyController) GetProjectDependencyProxyURLs(ctx shared.Context) error {
	return d.GetDependencyProxyURLs(ctx)
}

// @Summary Get asset dependency proxy URLs
// @Tags Dependency Firewall
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "organization slug"
// @Param projectSlug path string true "project slug"
// @Param assetSlug path string true "asset slug"
// @Success 200 {object} map[string]string
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/dependency-proxy-urls/ [get]
func (d *DependencyProxyController) GetAssetDependencyProxyURLs(ctx shared.Context) error {
	return d.GetDependencyProxyURLs(ctx)
}

func (d *DependencyProxyController) secretFromContext(ctx shared.Context) (uuid.UUID, error) {
	reqCtx := ctx.Request().Context()
	if asset, err := shared.MaybeGetAsset(ctx); err == nil {
		proxy, err := d.dependencyProxyService.GetOrCreateByAssetID(reqCtx, asset.GetID())
		if err != nil {
			return uuid.Nil, echo.NewHTTPError(http.StatusInternalServerError, fmt.Sprintf("failed to get or create dependency proxy for asset: %v", err))
		}
		return proxy.Secret, nil
	}
	if project, err := shared.MaybeGetProject(ctx); err == nil {
		proxy, err := d.dependencyProxyService.GetOrCreateByProjectID(reqCtx, project.GetID())
		if err != nil {
			return uuid.Nil, echo.NewHTTPError(http.StatusInternalServerError, fmt.Sprintf("failed to get or create dependency proxy for project: %v", err))
		}
		return proxy.Secret, nil
	}
	if org, err := shared.MaybeGetOrganization(ctx); err == nil {
		proxy, err := d.dependencyProxyService.GetOrCreateByOrgID(reqCtx, org.GetID())
		if err != nil {
			return uuid.Nil, echo.NewHTTPError(http.StatusInternalServerError, fmt.Sprintf("failed to get or create dependency proxy for organization: %v", err))
		}
		return proxy.Secret, nil
	}
	return uuid.Nil, echo.NewHTTPError(http.StatusInternalServerError, "failed to determine scope for dependency proxy")
}

func (d *DependencyProxyController) GetDependencyProxyURLs(ctx shared.Context) error {
	registryURL := os.Getenv("DEPENDENCY_PROXY_BASE_URL")
	if registryURL == "" {
		registryURL = "https://api.main.devguard.org/api/v1/dependency-proxy"
	}

	secret, err := d.secretFromContext(ctx)
	if err != nil {
		return err
	}

	proxies := map[string]string{}
	proxies["npm"] = registryURL + "/" + secret.String() + "/npm/"
	proxies["go"] = registryURL + "/" + secret.String() + "/go/"
	proxies["pypi"] = registryURL + "/" + secret.String() + "/pypi/simple/"
	proxies["debian"] = registryURL + "/" + secret.String() + "/deb/debian"
	proxies["maven"] = registryURL + "/" + secret.String() + "/maven/"
	proxies["composer"] = registryURL + "/" + secret.String() + "/composer/"
	proxies["alpine"] = registryURL + "/" + secret.String() + "/apk/alpine"

	// OCI: images are pulled via the root /v2/ endpoint so standard Docker clients work.
	// Usage: docker pull <ociPrefix>/docker.io/library/nginx:latest
	ociBaseURL := os.Getenv("OCI_REGISTRY_BASE_URL")
	if ociBaseURL == "" {
		// Derive from DEPENDENCY_PROXY_BASE_URL by stripping the /api/v1/dependency-proxy suffix.
		ociBaseURL = strings.TrimSuffix(registryURL, "/api/v1/dependency-proxy")
	}
	proxies["oci"] = ociBaseURL + "/" + secret.String()

	return ctx.JSON(http.StatusOK, proxies)
}

// loadConfigsBySecret resolves DependencyProxyConfigs for a secret string.
func (d *DependencyProxyController) loadConfigsBySecret(c shared.Context, secret string) (DependencyProxyConfigs, error) {
	var configs DependencyProxyConfigs
	if secret == "" {
		return configs, errors.New("invalid dependency proxy secret: empty")
	}
	uuidSecret, err := uuid.Parse(secret)
	if err != nil {
		return configs, fmt.Errorf("invalid dependency proxy secret: %w", err)
	}
	configs.Secret = uuidSecret

	scope, modelID, err := d.dependencyProxyService.GetModelBySecret(c.Request().Context(), uuidSecret)
	if err != nil {
		return configs, fmt.Errorf("failed to get dependency proxy model by secret: %w", err)
	}

	var configFilesJSON any
	var orgID uuid.UUID
	var asset models.Asset
	var assetID *uuid.UUID
	var projectID *uuid.UUID

	switch scope {
	case "asset":
		asset, err = d.assetRepository.Read(c.Request().Context(), nil, modelID) // nosemgrep: bola-controller-read-without-tenant-check -- uuid comes from a secret-authenticated proxy token lookup (not a user-controlled path param); the secret already scopes the request to this tenant
		if err != nil {
			return configs, fmt.Errorf("failed to read asset: %w", err)
		}
		project, err := d.projectRepository.Read(c.Request().Context(), nil, asset.ProjectID)
		if err != nil {
			return configs, fmt.Errorf("failed to load org for asset: %w", err)
		}
		projectID = &project.ID
		assetID = &asset.ID
		orgID = project.OrganizationID
		configFilesJSON = asset.ConfigFiles["dependency-proxy-configs"]
	case "project":
		project, err := d.projectRepository.Read(c.Request().Context(), nil, modelID) // nosemgrep: bola-controller-read-without-tenant-check -- uuid comes from a secret-authenticated proxy token lookup (not a user-controlled path param); the secret already scopes the request to this tenant
		if err != nil {
			return configs, fmt.Errorf("failed to read project: %w", err)
		}

		orgID = project.OrganizationID
		projectID = &project.ID
		configFilesJSON = project.ConfigFiles["dependency-proxy-configs"]
	case "organization":
		org, err := d.orgRepository.Read(c.Request().Context(), nil, modelID) // nosemgrep: bola-controller-read-without-tenant-check -- uuid comes from a secret-authenticated proxy token lookup (not a user-controlled path param); the secret already scopes the request to this tenant
		if err != nil {
			return configs, fmt.Errorf("failed to read organization: %w", err)
		}
		orgID = org.ID
		configFilesJSON = org.ConfigFiles["dependency-proxy-configs"]
	default:
		return configs, fmt.Errorf("invalid proxy scope: %s", scope)
	}
	configs.modelID = modelID

	if configFilesJSON != nil {
		s, ok := configFilesJSON.(string)
		if !ok {
			return configs, fmt.Errorf("unexpected config file json type: %T", configFilesJSON)
		}

		// fetch the org
		org, err := d.orgRepository.Read(c.Request().Context(), nil, orgID)
		if err != nil {
			return DependencyProxyConfigs{}, err
		}

		parsed, err := d.parseDependencyProxyConfigs(c.Request().Context(), orgID, projectID, assetID, org.Name, utils.EmptyThenNil(asset.Name), s)
		if err != nil {
			return configs, fmt.Errorf("failed to parse config: %w", err)
		}

		secretScopeIDs := []uuid.UUID{orgID}
		if projectID != nil {
			ancestors, err := d.projectRepository.GetAncestors(c.Request().Context(), nil, *projectID)
			if err != nil {
				return configs, fmt.Errorf("failed to load project ancestors: %w", err)
			}
			for _, project := range ancestors {
				secretScopeIDs = append(secretScopeIDs, project.ID)
			}
		}
		if assetID != nil {
			secretScopeIDs = append(secretScopeIDs, *assetID)
		}

		parsed.Secret = configs.Secret
		parsed.modelID = modelID
		parsed.secretScopeIDs = secretScopeIDs
		return parsed, nil
	}

	return configs, nil
}

func (d *DependencyProxyController) parseDependencyProxyConfigs(ctx context.Context, orgID uuid.UUID, projectID, assetID *uuid.UUID, orgName string, assetName *string, s string) (DependencyProxyConfigs, error) {
	s, err := d.secretService.ReplaceSecretsInString(ctx, orgID, projectID, assetID, orgName, assetName, s)
	if err != nil {
		return DependencyProxyConfigs{}, err
	}

	var configs DependencyProxyConfigs
	if err := yaml.Unmarshal([]byte(s), &configs); err != nil {
		return configs, err
	}

	rules, err := celrules.ParsePackageRules(s)
	if err != nil {
		return configs, err
	}
	configs.Rules = rules
	configs.Hash = utils.HashString(s)

	return configs, nil
}

// GetDependencyProxyConfigs reads the proxy secret from the `:secret` route
// parameter and delegates to LoadConfigsBySecret.
// will cache the resolved dependency config to avoid database hits.
func (d *DependencyProxyController) GetDependencyProxyConfigs(c shared.Context) (DependencyProxyConfigs, error) {
	// running this in singleflight to avoid an initial burst of an npm install
	secret := c.Param("secret")
	// check if already in cache
	if v, ok := d.configCache.Get(secret); ok {
		return v, nil
	}

	v, err, _ := d.configInFlight.Do(secret, func() (any, error) {
		return d.loadConfigsBySecret(c, secret)
	})
	if err != nil {
		return DependencyProxyConfigs{}, err
	}
	config := v.(DependencyProxyConfigs)
	d.configCache.Add(secret, config)
	return config, nil
}

func proxyBaseURL(c shared.Context, prefixRe *regexp.Regexp) string {
	registryURL := os.Getenv("DEPENDENCY_PROXY_BASE_URL")
	if registryURL == "" {
		registryURL = "https://api.main.devguard.org/api/v1/dependency-proxy"
	}
	origin := strings.TrimSuffix(strings.TrimSuffix(registryURL, "/"), "/api/v1/dependency-proxy")

	prefix := prefixRe.FindString(c.Request().URL.Path)
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	return origin + prefix
}

func checkDistHost(distURL string, allowedHosts ...string) error {
	parsed, err := url.Parse(distURL)
	if err != nil {
		return fmt.Errorf("invalid dist url")
	}
	if parsed.Scheme != "https" {
		return fmt.Errorf("dist url is not https")
	}
	if !slices.Contains(allowedHosts, parsed.Hostname()) {
		return fmt.Errorf("dist host %s is not allowed", parsed.Hostname())
	}
	return nil
}

func lastModifiedTime(headers http.Header) time.Time {
	lastModified := headers.Get("Last-Modified")
	if lastModified == "" {
		return time.Time{}
	}
	t, err := http.ParseTime(lastModified)
	if err != nil {
		slog.Debug("Could not parse Last-Modified header", "value", lastModified, "error", err)
		return time.Time{}
	}
	return t
}

func newPackage(eco ecosystem, registry, name, version string, releasedAt time.Time) celrules.Package {
	return celrules.Package{
		Name:       name,
		Version:    version,
		Ecosystem:  eco.name(),
		Purl:       eco.packageIdentifier(name, version),
		Registry:   registry,
		ReleasedAt: releasedAt,
	}
}

func (d *DependencyProxyController) CheckNotAllowedPackage(pkg celrules.Package, configs DependencyProxyConfigs) (bool, string) {
	blocked, ruleName, err := celrules.EvaluatePackage(configs.Rules, pkg)
	if err != nil {
		return true, fmt.Sprintf("failed to evaluate rule %s: %v", ruleName, err)
	}

	if blocked {
		return blocked, fmt.Sprintf("%s is not allowed by rule %s", pkg.Name, ruleName)
	}

	return false, ""
}

func (d *DependencyProxyController) checkMalicious(ctx context.Context, eco ecosystem, packageName, version string) (int, string, error) {
	if packageName == "" {
		return 0, "", nil
	}

	slog.Debug("Checking package against malicious database", "ecosystem", eco.name(), "package", packageName, "version", version)
	components, err := d.maliciousChecker.GetMaliciousComponents(ctx, eco.name(), packageName)
	if err != nil {
		return 0, "", fmt.Errorf("could not query malicious package database: %w", err)
	}

	for _, comp := range components {
		if comp.AffectsAllVersions() {
			return http.StatusForbidden, d.maliciousReason(ctx, packageName, "", comp), nil
		}
	}

	if version == "" {
		return 0, "", nil
	}

	for _, comp := range components {
		if eco.MatchesVersion(comp, version) {
			return http.StatusForbidden, d.maliciousReason(ctx, packageName, version, comp), nil
		}
	}

	return 0, "", nil
}

func isMaliciousVersion(eco ecosystem, components []models.MaliciousAffectedComponent, version string) bool {
	return slices.ContainsFunc(components, func(comp models.MaliciousAffectedComponent) bool {
		return eco.MatchesVersion(comp, version)
	})
}

func (d *DependencyProxyController) maliciousReason(ctx context.Context, packageName, version string, comp models.MaliciousAffectedComponent) string {
	identifier := packageName
	if version != "" {
		identifier = packageName + "@" + version
	}
	reason := fmt.Sprintf("Package %s is flagged as malicious (ID: %s)", identifier, comp.MaliciousPackageID)

	pkg, err := d.maliciousChecker.GetMaliciousPackage(ctx, comp.MaliciousPackageID)
	if err != nil {
		slog.Warn("Could not load malicious package metadata", "id", comp.MaliciousPackageID, "error", err)
		return reason
	}
	if pkg.Summary != "" {
		reason += ": " + pkg.Summary
	}
	return reason
}

// checkMaliciousPackage checks the package and version parsed from path against the
// malicious package database. Database errors are returned, so callers fail closed.
func (d *DependencyProxyController) checkMaliciousPackage(ctx context.Context, eco ecosystem, path string) (bool, string, error) {
	packageName, version := eco.parsePackage(path)
	status, reason, err := d.checkMalicious(ctx, eco, packageName, version)
	if err != nil {
		return false, "", err
	}
	return status != 0, reason, nil
}

// maliciousCheckFailed answers a request whose malicious package check could not be completed.
func maliciousCheckFailed(eco ecosystem, err error) error {
	slog.Error("Error checking malicious package", "proxy", eco.name(), "error", err)
	return echo.NewHTTPError(http.StatusInternalServerError, "failed to check if package is malicious").WithInternal(err)
}

func (d *DependencyProxyController) blockNotAllowedPackage(c shared.Context, eco ecosystem, path, reason string) error {
	span := trace.SpanFromContext(c.Request().Context())
	span.SetAttributes(
		attribute.Bool("proxy.not_allowed_blocked", true),
		attribute.String("proxy.block_reason", reason),
	)
	span.SetStatus(codes.Error, "package blocked by rule")

	c.Response().Header().Set("X-Not-Allowed-Package", "blocked")

	slog.Warn("BLOCKED NOT ALLOWED PACKAGE", "path", path, "reason", reason)

	packageName, _ := eco.parsePackage(path)
	if packageName == "" {
		packageName = "unknown"
	}
	span.SetAttributes(attribute.String("proxy.package", packageName))

	return c.JSON(http.StatusForbidden, map[string]any{
		"error":   "Forbidden",
		"message": "This package has been blocked by the dependency proxy rules",
		"reason":  reason,
		"path":    path,
		"blocked": true,
	})
}

func (d *DependencyProxyController) blockMaliciousPackage(c shared.Context, eco ecosystem, path, reason string, status int) error {
	span := trace.SpanFromContext(c.Request().Context())
	span.SetAttributes(
		attribute.Bool("proxy.malicious_blocked", true),
		attribute.String("proxy.block_reason", reason),
	)
	span.SetStatus(codes.Error, "malicious package blocked")

	c.Response().Header().Set("X-Malicious-Package", "blocked")

	slog.Warn("BLOCKED MALICIOUS PACKAGE", "path", path, "reason", reason)

	packageName, _ := eco.parsePackage(path)
	if packageName == "" {
		packageName = "unknown"
	}
	span.SetAttributes(attribute.String("proxy.package", packageName))

	if status == http.StatusNotFound {
		return c.JSON(status, map[string]any{
			"error": "Not found",
		})
	}

	return c.JSON(status, map[string]any{
		"error":   "Forbidden",
		"message": "This package has been blocked by the malicious package firewall",
		"reason":  reason,
		"path":    path,
		"blocked": true,
	})
}
