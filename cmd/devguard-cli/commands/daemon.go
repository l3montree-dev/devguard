package commands

import (
	"context"
	"log/slog"
	"net/url"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/accesscontrol"
	"github.com/l3montree-dev/devguard/controllers"
	"github.com/l3montree-dev/devguard/events/listeners"

	"github.com/l3montree-dev/devguard/database"
	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/fixedversion"
	"github.com/l3montree-dev/devguard/integrations"
	"github.com/l3montree-dev/devguard/services"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/vulndb"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.uber.org/fx"
)

func initCLITracing() func() {
	endpoint := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
	if endpoint == "" {
		endpoint = "grpc://localhost:4317"
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		slog.Warn("failed to parse OTEL_EXPORTER_OTLP_ENDPOINT, tracing disabled", "err", err, "endpoint", endpoint)
		return func() {}
	}

	exp, err := otlptracegrpc.New(context.Background(),
		otlptracegrpc.WithEndpoint(u.Host),
		otlptracegrpc.WithInsecure(),
	)
	if err != nil {
		slog.Warn("failed to create OTLP trace exporter, tracing disabled", "err", err, "endpoint", endpoint)
		return func() {}
	}

	res, resErr := resource.New(context.Background(),
		resource.WithAttributes(semconv.ServiceNameKey.String("devguard-cli")),
	)
	if resErr != nil {
		slog.Warn("failed to create OTel resource", "err", resErr)
		res = resource.Default()
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
		sdktrace.WithResource(res),
		sdktrace.WithSpanProcessor(sdktrace.NewSimpleSpanProcessor(exp)),
	)
	otel.SetTracerProvider(tp)

	return func() {
		if err := tp.Shutdown(context.Background()); err != nil {
			slog.Warn("failed to shut down tracer provider", "err", err)
		}
	}
}

func NewDaemonCommand() *cobra.Command {
	daemon := cobra.Command{
		Use:   "daemon",
		Short: "Manage and trigger background daemon jobs",
	}

	daemon.AddCommand(newTriggerCommand())
	daemon.AddCommand(newRunPipelineForAssetCommand())
	return &daemon
}

func newTriggerCommand() *cobra.Command {
	trigger := &cobra.Command{
		Use:   "trigger",
		Short: "Will trigger the background jobs",
		RunE: func(cmd *cobra.Command, args []string) error {
			shared.LoadConfig() // nolint
			daemons, _ := cmd.Flags().GetStringArray("daemons")

			return triggerDaemon(daemons)
		},
	}

	trigger.Flags().StringArrayP("daemons", "d", []string{listeners.DaemonVulnDB, listeners.DaemonCrowdsourcedVexing, listeners.DaemonVEXRuleRecommendations, listeners.DaemonFixedVersions}, "List of daemons to trigger")

	return trigger
}

func newRunPipelineForAssetCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "runPipeline [asset-id]",
		Short: "Run the asset pipeline for a single asset - or every asset if no asset id is provided",
		Long: `Runs the full asset pipeline (scan, risk recalculation, ticket sync, etc.) for a single asset.
Useful for debugging. You can further scope with --assetVersionSlug flag.

Use --dryRun to run in safe read-only mode: the database connection is opened
with default_transaction_read_only=on and all ticket mutations (open, close,
update) are replaced by log lines showing what would have happened.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			shared.LoadConfig() // nolint
			assetID := ""
			if len(args) > 0 {
				assetID = args[0]
			}
			assetVersion, _ := cmd.Flags().GetString("assetVersionSlug")
			dryRun, _ := cmd.Flags().GetBool("dryRun")
			stages, _ := cmd.Flags().GetStringArray("stage")
			return runPipelineForAsset(assetID, assetVersion, dryRun, stages)
		},
	}
	cmd.Flags().StringP("assetVersionSlug", "v", "", "Scope to a specific asset version name")
	cmd.Flags().Bool("dryRun", true, "Read-only mode: log ticket operations instead of executing them, never write to the database (default: true, use --dryRun=false to apply changes)")
	cmd.Flags().StringArray("stage", []string{}, "Run only the specified pipeline stage(s), can be repeated (e.g. --stage SyncTickets --stage CollectStats). Valid values: SyncTickets, ResolveDifferencesInTicketState, ScanAsset, SyncAssetDatasets, CollectStats, RecalculateRiskForVulnerabilities, DeleteOldAssetVersions, ResolveFixedVersions, ApplyArtifactLabelRules")

	return cmd
}

func runPipelineForAsset(assetIDStr, assetVersionSlug string, dryRun bool, stages []string) error {
	// without an asset id the pipeline runs for every asset
	allAssets := assetIDStr == ""
	var assetID uuid.UUID
	if !allAssets {
		var err error
		assetID, err = uuid.Parse(assetIDStr)
		if err != nil {
			slog.Error("invalid asset ID", "assetID", assetIDStr, "err", err)
			return err
		}
	}

	var daemonRunner shared.DaemonRunner
	var dependencyVulnRepository shared.DependencyVulnRepository
	var dependencyVulnService shared.DependencyVulnService
	var assetRepository shared.AssetRepository
	var assetVersionRepository shared.AssetVersionRepository

	poolCfg := database.GetPoolConfigFromEnv()
	if dryRun {
		slog.Warn("[DRY-RUN] running in dry-run mode — all database writes will be rolled back, no external system mutations will occur")
	}

	fxOpts := []fx.Option{
		fx.Supply(poolCfg),
		fx.NopLogger,
		database.Module,
		fx.Provide(events.NewBroker),
		events.Module,
		repositories.Module,
		services.ServiceModule,
		accesscontrol.AccessControlModule,
		controllers.ControllerModule,
		integrations.Module,
		vulndb.Module,
		listeners.Module,
		fixedversion.Module,
		fx.Populate(&daemonRunner, &dependencyVulnRepository, &dependencyVulnService, &assetRepository, &assetVersionRepository),
	}

	if dryRun {
		fxOpts = append(fxOpts, fx.Decorate(func(real shared.IntegrationAggregate, assetVersionRepository shared.AssetVersionRepository) shared.IntegrationAggregate {
			return integrations.NewDryRunIntegration(real, assetVersionRepository)
		}))
	}

	app := fx.New(fxOpts...)

	if err := app.Err(); err != nil {
		return err
	}
	runner := daemonRunner.(*listeners.DaemonRunner)

	shutdownTracing := initCLITracing()
	defer shutdownTracing()

	slog.Info("running asset pipeline", "assetID", assetID, "dryRun", dryRun, "stages", stages, "assetVersionSlug", assetVersionSlug)
	runner.SetDebugOptions(listeners.DebugOptions{
		LimitToAssetVersionSlug: assetVersionSlug,
		LimitToStages:           stages,
		DryRun:                  dryRun,
	})

	if allAssets {
		runner.RunAssetPipeline(context.Background(), true)
		slog.Info("successfully ran asset pipeline for all assets")
		return nil
	}

	if err := runner.RunDaemonPipelineForAsset(context.Background(), assetID); err != nil {
		slog.Error("pipeline failed", "assetID", assetID, "err", err)
		return err
	}

	slog.Info("successfully ran asset pipeline", "assetID", assetID)
	return nil
}

func triggerDaemon(selectedDaemons []string) error {
	shutdownTracing := initCLITracing()
	defer shutdownTracing()

	// Create a minimal FX app to resolve all dependencies
	app := fx.New(
		fx.Supply(database.GetPoolConfigFromEnv()),
		fx.NopLogger,
		database.Module,
		events.Module,
		fx.Provide(events.NewBroker),
		// Include all the standard modules
		repositories.Module,
		services.ServiceModule,
		accesscontrol.AccessControlModule,
		controllers.ControllerModule,
		integrations.Module,
		vulndb.Module,
		listeners.Module,
		fixedversion.Module,

		// Invoke the daemon trigger function with all dependencies
		fx.Invoke(func(
			runner shared.DaemonRunner,
			configService shared.ConfigService,
		) {
			slog.Info("starting background jobs", "time", time.Now())
			var start time.Time

			if emptyOrContains(selectedDaemons, listeners.DaemonOpenSourceInsights) {
				start = time.Now()
				err := runner.UpdateOpenSourceInsightInformation(context.Background())
				if err != nil {
					slog.Error("could not update deps dev information", "err", err)
					return
				}
				slog.Info("deps dev information updated", "duration", time.Since(start))
			}

			if emptyOrContains(selectedDaemons, listeners.DaemonSBOMGarbageCollection) {
				start = time.Now()
				err := runner.CollectSBOMGarbage(context.Background())
				if err != nil {
					slog.Error("could not run SBOM garbage collection", "err", err)
					return
				}
				slog.Info("SBOM garbage collection completed", "duration", time.Since(start))
			}

			if emptyOrContains(selectedDaemons, listeners.DaemonExternalEntityGarbage) {
				start = time.Now()
				err := runner.CollectExternalEntityGarbage(context.Background())
				if err != nil {
					slog.Error("could not run external entity garbage collection", "err", err)
					return
				}
				slog.Info("external entity garbage collection completed", "duration", time.Since(start))
			}

			if emptyOrContains(selectedDaemons, listeners.DaemonVulnDB) {
				start = time.Now()
				if err := runner.UpdateVulnDB(context.Background()); err != nil {
					slog.Error("could not update vulndb", "err", err)
					return
				}
				slog.Info("vulndb updated", "duration", time.Since(start))
			}

			if emptyOrContains(selectedDaemons, listeners.DaemonFixedVersions) {
				start = time.Now()
				if err := runner.UpdateFixedVersions(context.Background()); err != nil {
					slog.Error("could not update component properties", "err", err)
					return
				}
				slog.Info("component properties updated", "duration", time.Since(start))
			}
			if emptyOrContains(selectedDaemons, "scan") {
				start = time.Now()
				if err := runner.ScanAllAssets(context.Background()); err != nil {
					slog.Error("could not run scan daemon", "err", err)
					return
				}
				slog.Info("scan daemon completed", "duration", time.Since(start))
			}

			if emptyOrContains(selectedDaemons, listeners.DaemonAssetPipeline) {
				start = time.Now()
				runner.RunAssetPipeline(context.Background(), true)
				slog.Info("asset pipeline run completed", "duration", time.Since(start))
			}

			if emptyOrContains(selectedDaemons, listeners.DaemonExploitabilityExchangeSubmit) {
				start = time.Now()
				if err := runner.RunExploitabilityExchangeSubmitDaemon(context.Background()); err != nil {
					slog.Error("could not submit VEX rules to the exploitability exchange server", "err", err)
				} else {
					slog.Info("VEX rules submitted to the exploitability exchange server", "duration", time.Since(start))
				}
			}

			if emptyOrContains(selectedDaemons, listeners.DaemonExploitabilityExchangeFetch) {
				start = time.Now()
				if err := runner.RunExploitabilityExchangeFetchDaemon(context.Background()); err != nil {
					slog.Error("could not fetch recommendations from the exploitability exchange server", "err", err)
				} else {
					slog.Info("recommendations fetched from the exploitability exchange server", "duration", time.Since(start))
				}
			}

			if emptyOrContains(selectedDaemons, listeners.DaemonCrowdsourcedVexing) {
				start = time.Now()
				if err := runner.RunCrowdsourcedVexingDaemon(context.Background()); err != nil {
					slog.Error("could not run crowdsourced vexing", "err", err)
				} else {
					slog.Info("crowdsourced vexing dataset computed", "duration", time.Since(start))
				}
			}

			if emptyOrContains(selectedDaemons, listeners.DaemonVEXRuleRecommendations) {
				start = time.Now()
				if err := runner.RunVEXRuleRecommendationDaemon(context.Background()); err != nil {
					slog.Error("could not build and save recommendations for all", "err", err)
					return
				}
				slog.Info("recommendations built and saved for all", "duration", time.Since(start))

				start = time.Now()
				if err := runner.RunVEXRuleRecommendationApplyDaemon(context.Background()); err != nil {
					slog.Error("could not apply recommendations", "err", err)
					return
				}
				slog.Info("recommendations applied", "duration", time.Since(start))
			}
		}),
	)

	// Start and stop the app to run the daemons
	startCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	if err := app.Start(startCtx); err != nil {
		return err
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	return app.Stop(stopCtx)
}
