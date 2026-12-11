// Copyright (C) 2024 Tim Bastin, l3montree GmbH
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
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package controllers

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	"github.com/l3montree-dev/devguard/controllers/dependencyfirewall"
	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/vulndb"
	"go.opentelemetry.io/otel"
	"go.uber.org/fx"
)

var controllersTracer = otel.Tracer("devguard/controllers")

// ProvideDependencyProxyCache creates the configuration for the dependency proxy
func ProvideDependencyProxyCache() dependencyfirewall.DependencyProxyCache {
	var cacheDir string
	dependencyProxyCacheDir := os.Getenv("DEPENDENCY_PROXY_CACHE_DIR")
	if dependencyProxyCacheDir != "" {
		slog.Info("Using custom dependency proxy cache directory", "path", dependencyProxyCacheDir)
		cacheDir = dependencyProxyCacheDir
	} else {
		cacheDir = filepath.Join(os.TempDir(), "devguard-dependency-proxy-cache")
		slog.Info("Using default dependency proxy cache directory", "path", cacheDir)

	}

	maxSizeMB := os.Getenv("DEPENDENCY_PROXY_CACHE_MAX_SIZE_MB")
	if maxSizeMB != "" {
		slog.Info("Using custom total dependency proxy cache max size for all organizations", "size", maxSizeMB)
	} else {
		slog.Info("Using default total dependency proxy cache max size for all organizations", "size", "1024MB")
		maxSizeMB = "1024"
	}

	maxSizeMBInt, err := strconv.Atoi(maxSizeMB)
	if err != nil {
		panic(fmt.Sprintf("Invalid DEPENDENCY_PROXY_CACHE_MAX_SIZE_MB value: %v", err))
	}

	// Ensure directory exists
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		slog.Error("Failed to create cache directory", "error", err)
	}

	return dependencyfirewall.DependencyProxyCache{
		CacheDir:  cacheDir,
		MaxSizeMB: maxSizeMBInt,
	}
}

// ProvideMaliciousPackageChecker creates the malicious package checker
func ProvideMaliciousPackageChecker(
	db shared.DB,
) *vulndb.MaliciousPackageChecker {
	repository := repositories.NewMaliciousPackageRepository(db)
	checker, err := vulndb.NewMaliciousPackageChecker(repository)
	if err != nil {
		panic(fmt.Sprintf("could not initialize malicious package checker: %v", err))
	}

	return checker
}

// ControllerModule provides all HTTP controller constructors
var ControllerModule = fx.Options(
	// Admin
	fx.Provide(NewAdminController),

	// Asset Management
	fx.Provide(NewAssetController),
	fx.Provide(NewAssetVersionController),
	fx.Provide(NewArtifactController),
	fx.Provide(NewComponentController),

	// Vulnerability Management
	fx.Provide(NewDependencyVulnController),
	fx.Provide(NewFirstPartyVulnController),
	fx.Provide(NewVulnEventController),
	fx.Provide(NewLicenseRiskController),
	fx.Provide(NewVEXRuleController),
	fx.Provide(NewExternalReferenceController),

	// Organization & Project Management
	fx.Provide(NewOrganizationController),
	fx.Provide(NewExternalEntityProviderController),
	fx.Provide(NewSystemController),
	fx.Provide(NewProjectController),

	// Security & Compliance
	fx.Provide(NewCSAFController),
	fx.Provide(NewComplianceController),
	fx.Provide(NewCompliancePostureController),
	fx.Provide(NewComplianceCatalogController),
	fx.Provide(NewComplianceComponentController),
	fx.Provide(NewAttestationController),
	fx.Provide(NewInToToController),
	fx.Provide(NewPolicyController),

	// Integrations
	fx.Provide(NewIntegrationController),
	fx.Provide(NewVulnDBController),
	fx.Provide(NewWebhookController),
	fx.Provide(NewSecretController),

	// Release & Statistics
	fx.Provide(NewReleaseController),
	fx.Provide(NewStatisticsController),

	// Authentication & Access
	fx.Provide(NewPatController),
	fx.Provide(NewScanController),

	// MCP
	fx.Provide(NewMCPController),

	// Dependency Proxy
	fx.Provide(ProvideDependencyProxyCache),
	fx.Provide(fx.Annotate(ProvideMaliciousPackageChecker, fx.As(new(shared.MaliciousPackageChecker)))),
	fx.Provide(dependencyfirewall.NewDependencyProxyController),
	fx.Provide(dependencyfirewall.NewNPMDependencyProxyController),
	fx.Provide(dependencyfirewall.NewGoDependencyProxyController),
	fx.Provide(dependencyfirewall.NewPythonDependencyProxyController),
	fx.Provide(dependencyfirewall.NewOCIDependencyProxyController),
	fx.Provide(dependencyfirewall.NewMavenDependencyProxyController),
	fx.Provide(dependencyfirewall.NewComposerDependencyProxyController),
	fx.Provide(dependencyfirewall.NewDebDependencyProxyController),
	fx.Provide(dependencyfirewall.NewAlpineDependencyProxyController),

	//Crowdsourced Vexing
	fx.Provide(NewVexRuleRecommendationController),

	//Logs
	fx.Provide(NewLogController),

	fx.Provide(NewAdvisoryController),
	fx.Provide(NewSLSAController),

	fx.Provide(NewLabelController),
)
