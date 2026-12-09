package services

import (
	"net/http"

	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/monitoring"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/l3montree-dev/devguard/vulndb/scan"
	"go.opentelemetry.io/otel"
	"go.uber.org/fx"
)

var servicesTracer = otel.Tracer("devguard/services")

// ServiceModule provides all service-layer constructors as their interfaces
var ServiceModule = fx.Options(
	fx.Provide(fx.Annotate(utils.NewFireAndForgetSynchronizer, fx.As(new(utils.FireAndForgetSynchronizer)))),
	fx.Provide(fx.Annotate(NewConfigService, fx.As(new(shared.ConfigService)))),
	fx.Provide(fx.Annotate(NewFirstPartyVulnService, fx.As(new(shared.FirstPartyVulnService)))),
	fx.Provide(fx.Annotate(NewLicenseRiskService, fx.As(new(shared.LicenseRiskService)))),
	fx.Provide(fx.Annotate(NewProjectService, fx.As(new(shared.ProjectService)))),
	fx.Provide(fx.Annotate(NewAssetService, fx.As(new(shared.AssetService)))),
	fx.Provide(fx.Annotate(NewComponentService, fx.As(new(shared.ComponentService)))),
	fx.Provide(fx.Annotate(NewAssetVersionService, fx.As(new(shared.AssetVersionService)))),
	fx.Provide(func() http.Client { return utils.EgressClient }),
	fx.Provide(fx.Annotate(NewCSAFService, fx.As(new(shared.CSAFService)))),
	fx.Provide(fx.Annotate(NewArtifactService, fx.As(new(shared.ArtifactService)))),
	fx.Provide(fx.Annotate(NewStatisticsService, fx.As(new(shared.StatisticsService)))),
	fx.Provide(fx.Annotate(NewInTotoService, fx.As(new(shared.InTotoVerifierService)))),
	fx.Provide(fx.Annotate(NewOrgService, fx.As(new(shared.OrgService)))),
	fx.Provide(fx.Annotate(NewScanService, fx.As(new(shared.ScanService)))),
	fx.Provide(fx.Annotate(NewExternalEntityProviderService, fx.As(new(shared.ExternalEntityProviderService)))),
	fx.Provide(fx.Annotate(NewReleaseService, fx.As(new(shared.ReleaseService)))),
	fx.Provide(fx.Annotate(NewPatService, fx.As(new(shared.PersonalAccessTokenService)))),
	fx.Provide(fx.Annotate(NewDependencyVulnService, fx.As(new(shared.DependencyVulnService)))),
	fx.Provide(fx.Annotate(NewOpenSourceInsightService, fx.As(new(shared.OpenSourceInsightService)))),
	fx.Provide(fx.Annotate(NewDependencyProxyService, fx.As(new(shared.DependencyProxySecretService)))),
	fx.Provide(fx.Annotate(NewSecretService, fx.As(new(shared.SecretService)))),
	fx.Provide(fx.Annotate(NewAdminService, fx.As(new(shared.AdminService)))),
	fx.Provide(fx.Annotate(NewDBEncryptionService, fx.As(new(shared.DBEncryptionService)))),
	fx.Provide(fx.Annotate(NewCVERelationshipService, fx.As(new(shared.CVERelationshipService)))),
	fx.Provide(fx.Annotate(NewAdvisoryService, fx.As(new(shared.AdvisoryService)))),
	fx.Provide(fx.Annotate(NewCompliancePostureService, fx.As(new(shared.CompliancePostureService)))),
	fx.Provide(fx.Annotate(NewComplianceCatalogService, fx.As(new(shared.ComplianceCatalogService)))),
	fx.Provide(fx.Annotate(NewComplianceComponentDefinitionService, fx.As(new(shared.ComplianceComponentDefinitionService)))),
	fx.Provide(fx.Annotate(NewExploitabilityExchangeClient, fx.As(new(shared.ExploitabilityExchangeClient)))),
	fx.Provide(fx.Annotate(NewLogsService, fx.As(new(shared.LogService)))),
	fx.Provide(fx.Annotate(NewLogsService, fx.As(new(monitoring.AlertLogService)))),
	fx.Provide(fx.Annotate(NewDataTransferService, fx.As(new(shared.DataTransferService)))),
	fx.Provide(func(db shared.DB, broker events.Broker) *scan.PurlComparer {
		return scan.NewPurlComparer(db, broker, nil) // nil to use default cache size
	}),
	fx.Provide(fx.Annotate(NewDebReleaseTimeService, fx.As(new(shared.DebReleaseTimeService)))),
)
