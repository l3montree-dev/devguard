-- Copyright (C) 2026 l3montree GmbH
--
-- This program is free software: you can redistribute it and/or modify
-- it under the terms of the GNU Affero General Public License as
-- published by the Free Software Foundation, either version 3 of the
-- License, or (at your option) any later version.
--
-- This program is distributed in the hope that it will be useful,
-- but WITHOUT ANY WARRANTY; without even the implied warranty of
-- MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
-- GNU Affero General Public License for more details.
--
-- You should have received a copy of the GNU Affero General Public License
-- along with this program.  If not, see <https://www.gnu.org/licenses/>.

-- the periods are stored per artifact now, already cut to the time the vuln was found in it.
-- Joining the link events on every read was too slow for many artifacts.
CREATE TABLE public.vuln_state_intervals_per_artifact (
    artifact_id        uuid NOT NULL,
    dependency_vuln_id uuid NOT NULL,
    asset_version_id   uuid NOT NULL,
    state              text NOT NULL,
    valid_from         timestamptz NOT NULL,
    valid_to           timestamptz,
    -- hashtextextended(cve_id || '|' || component_purl, 0) to count unique cve + purl pairs
    cve_purl_hash      bigint NOT NULL,
    risk               double precision NOT NULL,
    cvss               real NOT NULL,
    fixable            boolean NOT NULL
);

INSERT INTO public.vuln_state_intervals_per_artifact
WITH links AS (
    SELECT artifact_id, dependency_vuln_id, valid_from, valid_to
    FROM (
        SELECT artifact_id, dependency_vuln_id, type, created_at AS valid_from,
               coalesce(lead(created_at) OVER (PARTITION BY artifact_id, dependency_vuln_id ORDER BY created_at, id), 'infinity') AS valid_to
        FROM public.vuln_events
        WHERE artifact_id IS NOT NULL AND type IN ('detectedInArtifact', 'fixedInArtifact')
    ) link_events
    WHERE type = 'detectedInArtifact' AND valid_from < valid_to
)
SELECT l.artifact_id, i.dependency_vuln_id, i.asset_version_id, i.state,
       greatest(i.valid_from, l.valid_from), nullif(least(coalesce(i.valid_to, 'infinity'), l.valid_to), 'infinity'),
       i.cve_purl_hash, i.risk, i.cvss, i.fixable
FROM links l
JOIN public.vuln_state_intervals i ON i.dependency_vuln_id = l.dependency_vuln_id
WHERE i.valid_from < l.valid_to AND coalesce(i.valid_to, 'infinity') > l.valid_from
-- the rows of an artifact are read together
ORDER BY l.artifact_id;

DROP TABLE public.vuln_state_intervals;
ALTER TABLE public.vuln_state_intervals_per_artifact RENAME TO vuln_state_intervals;

-- created after the backfill, checking them per inserted row is much slower
ALTER TABLE public.vuln_state_intervals
    ADD CONSTRAINT vuln_state_intervals_pkey PRIMARY KEY (dependency_vuln_id, artifact_id, valid_from),
    ADD CONSTRAINT vuln_state_intervals_dependency_vuln_id_fkey FOREIGN KEY (dependency_vuln_id) REFERENCES public.dependency_vulns(id) ON DELETE CASCADE,
    ADD CONSTRAINT vuln_state_intervals_artifact_id_fkey FOREIGN KEY (artifact_id) REFERENCES public.artifacts(id) ON DELETE CASCADE;

CREATE INDEX idx_vuln_state_intervals_asset_version ON public.vuln_state_intervals (asset_version_id, state, valid_from, valid_to);
CREATE INDEX idx_vuln_state_intervals_artifact ON public.vuln_state_intervals (artifact_id, state);

ANALYZE public.vuln_state_intervals;
