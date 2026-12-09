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

package vulndb

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/l3montree-dev/devguard-central-vex-exchange/artifact"
)

//go:embed cosign.pub
var cosignPubKey []byte

func CalculateTotalIntegrityInformation(ctx context.Context, tx pgx.Tx) ([]artifact.TableIntegrity, error) {
	const query = `
		WITH
		cves_integrity AS (
			SELECT 'cves' AS table_name, count(*) AS row_count,
			       md5(string_agg(row_hash, '' ORDER BY id)) AS checksum
			FROM (
				SELECT id, md5(
					coalesce(id::text, '\0') || '|' ||
					coalesce(description, '\0') || '|' ||
					coalesce(cvss::text, '\0') || '|' ||
					coalesce(vector, '\0') || '|' ||
					coalesce(cisa_required_action, '\0') || '|' ||
					coalesce(cisa_vulnerability_name, '\0') || '|' ||
					coalesce(epss::text, '\0') || '|' ||
					coalesce(percentile::text, '\0')
				) AS row_hash FROM cves
			) sub
		),
		cve_relationships_integrity AS (
			SELECT 'cve_relationships' AS table_name, count(*) AS row_count,
			       md5(string_agg(row_hash, '' ORDER BY source_cve COLLATE "C", target_cve COLLATE "C", relationship_type COLLATE "C")) AS checksum
			FROM (
				SELECT source_cve, target_cve, relationship_type,
				       md5(source_cve || '|' || target_cve || '|' || relationship_type) AS row_hash
				FROM cve_relationships
			) sub
		),
		cve_affected_component_integrity AS (
			SELECT 'cve_affected_component' AS table_name, count(*) AS row_count,
			       md5(
			           count(*)::text || '|' ||
			           coalesce(bit_xor(hashtextextended(cve_id::text || '|' || affected_component_id::text, 0))::text, '0') || '|' ||
			           coalesce(bit_xor(hashtextextended(cve_id::text || '|' || affected_component_id::text, 1))::text, '0')
			       ) AS checksum
			FROM cve_affected_component
		),
		affected_components_integrity AS (
			SELECT 'affected_components' AS table_name, count(*) AS row_count,
			       md5(string_agg(id::text, '' ORDER BY id)) AS checksum
			FROM affected_components
		),
		exploits_integrity AS (
			SELECT 'exploits' AS table_name, count(*) AS row_count,
			       md5(string_agg(row_hash, '' ORDER BY id COLLATE "C", cve_id COLLATE "C", source_url COLLATE "C", row_hash COLLATE "C")) AS checksum
			FROM (
				SELECT id, cve_id, source_url, md5(
					coalesce(id, '\0') || '|' ||
					coalesce(cve_id, '\0') || '|' ||
					coalesce(source_url, '\0')
				) AS row_hash FROM exploits
			) sub
		),
		malicious_packages_integrity AS (
			SELECT 'malicious_packages' AS table_name, count(*) AS row_count,
			       md5(string_agg(row_hash, '' ORDER BY id COLLATE "C")) AS checksum
			FROM (
				SELECT id, md5(coalesce(id, '\0') || '|' || coalesce(modified::text, '\0')) AS row_hash
				FROM malicious_packages WHERE id NOT LIKE 'MAL-FAKE-TEST-%'
			) sub
		),
		malicious_affected_components_integrity AS (
			SELECT 'malicious_affected_components' AS table_name, count(*) AS row_count,
			       md5(string_agg(id::text, '' ORDER BY id COLLATE "C")) AS checksum
			FROM malicious_affected_components WHERE malicious_package_id NOT LIKE 'MAL-FAKE-TEST-%'
		)
		SELECT table_name, row_count, checksum FROM cves_integrity
		UNION ALL SELECT table_name, row_count, checksum FROM cve_relationships_integrity
		UNION ALL SELECT table_name, row_count, checksum FROM cve_affected_component_integrity
		UNION ALL SELECT table_name, row_count, checksum FROM affected_components_integrity
		UNION ALL SELECT table_name, row_count, checksum FROM exploits_integrity
		UNION ALL SELECT table_name, row_count, checksum FROM malicious_packages_integrity
		UNION ALL SELECT table_name, row_count, checksum FROM malicious_affected_components_integrity
	`

	slog.Info("start calculating integrity information")
	start := time.Now()
	rows, err := tx.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("could not calculate integrity information: %w", err)
	}
	defer rows.Close()

	results := make([]artifact.TableIntegrity, 0, 7)
	for rows.Next() {
		var r artifact.TableIntegrity
		if err := rows.Scan(&r.TableName, &r.TotalCount, &r.Checksum); err != nil {
			return nil, fmt.Errorf("could not scan integrity row: %w", err)
		}
		results = append(results, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("could not read integrity rows: %w", err)
	}
	slog.Info("finished calculating integrity information", "took", time.Since(start).Round(time.Millisecond))
	for _, r := range results {
		slog.Info("integrity", "table", r.TableName, "rows", r.TotalCount, "checksum", fmt.Sprintf("%x", r.Checksum))
	}

	return results, nil
}
