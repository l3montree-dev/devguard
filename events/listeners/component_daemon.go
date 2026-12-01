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

package listeners

import (
	"context"
	"fmt"
	"log/slog"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// how many components are enriched and saved at once - a timeout only loses the current page
const enrichComponentsPageSize = 1000

func (runner *DaemonRunner) SyncComponents(ctx context.Context) error {
	ctx, span := daemonTracer.Start(ctx, "daemon.sync-components")
	defer span.End()

	inserted, deleted, err := runner.componentRepository.SyncWithSBOMs(ctx, nil)
	if err != nil {
		return fmt.Errorf("could not sync components with sboms: %w", err)
	}
	span.SetAttributes(attribute.Int64("components.inserted", inserted), attribute.Int64("components.deleted", deleted))
	slog.Info("synced components with sboms", "inserted", inserted, "deleted", deleted)
	return nil
}

func (runner *DaemonRunner) EnrichComponents(ctx context.Context) error {
	ctx, span := daemonTracer.Start(ctx, "daemon.enrich-components")
	defer span.End()

	enriched := 0
	afterID := ""
	for {
		components, err := runner.componentRepository.FindDueForEnrichment(ctx, nil, afterID, enrichComponentsPageSize)
		if err != nil {
			return fmt.Errorf("could not fetch components due for enrichment: %w", err)
		}
		if len(components) == 0 {
			break
		}
		if _, err := runner.componentService.EnrichComponents(ctx, nil, components); err != nil {
			return fmt.Errorf("could not enrich components: %w", err)
		}
		enriched += len(components)
		afterID = components[len(components)-1].ID
	}
	trace.SpanFromContext(ctx).SetAttributes(attribute.Int("components.enriched", enriched))
	return nil
}
