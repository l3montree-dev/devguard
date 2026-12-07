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

-- the rules of an asset are either a CEL expression or a path pattern, never both. A path pattern rule is looked up by
-- its vulnerability and the purl of a vuln, a CEL rule cannot be filtered.
ALTER TABLE IF EXISTS public.vex_rules RENAME TO asset_vex_rules;
ALTER TABLE public.asset_vex_rules RENAME COLUMN cve_scope TO vulnerability;
ALTER TABLE public.asset_vex_rules ADD COLUMN IF NOT EXISTS path_pattern TEXT;
ALTER TABLE public.asset_vex_rules ADD COLUMN IF NOT EXISTS ecosystem TEXT;
ALTER TABLE public.asset_vex_rules ADD COLUMN IF NOT EXISTS purl_without_version TEXT;
ALTER TABLE public.asset_vex_rules ADD COLUMN IF NOT EXISTS version TEXT;
ALTER TABLE public.asset_vex_rules ALTER COLUMN cel_expression DROP NOT NULL;
ALTER TABLE public.asset_vex_rules DROP CONSTRAINT IF EXISTS asset_vex_rules_matcher;
-- a path pattern without purl, which is [*], has no purl index
ALTER TABLE public.asset_vex_rules ADD CONSTRAINT asset_vex_rules_matcher CHECK (
    num_nonnulls(path_pattern, cel_expression) = 1
    AND cel_expression <> ''
    AND (path_pattern IS NULL OR vulnerability IS NOT NULL)
    AND (path_pattern IS NOT NULL OR num_nonnulls(ecosystem, purl_without_version, version) = 0)
);
CREATE INDEX IF NOT EXISTS idx_asset_vex_rules_lookup ON public.asset_vex_rules (vulnerability, purl_without_version);

-- the datasets of the exploitability exchange and the crowdsourced vexing dataset of the instance, they are only
-- recommended. The confidence comes from the producer of a dataset, e.g. a reachability analysis, or from a vote. A
-- statement without confidence is authoritative. Like the asset rules either a path pattern or a CEL expression.
CREATE TABLE IF NOT EXISTS public.dataset_vex_rules (
    id TEXT PRIMARY KEY,
    dataset TEXT NOT NULL,
    vulnerability TEXT,
    path_pattern TEXT,
    cel_expression TEXT,
    ecosystem TEXT NOT NULL DEFAULT '',
    purl_without_version TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    justification TEXT,
    impact_statement TEXT,
    action_statement TEXT,
    timestamp TIMESTAMPTZ,
    confidence REAL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT dataset_vex_rules_matcher CHECK (
        num_nonnulls(path_pattern, cel_expression) = 1
        AND (path_pattern IS NULL OR (vulnerability IS NOT NULL AND purl_without_version <> ''))
    )
);

CREATE INDEX IF NOT EXISTS idx_dataset_vex_rules_dataset ON public.dataset_vex_rules (dataset);
CREATE INDEX IF NOT EXISTS idx_dataset_vex_rules_lookup ON public.dataset_vex_rules (vulnerability, purl_without_version);

-- recommendations come from the dataset rules only, they are recalculated, so the old rows are dropped
DROP TABLE IF EXISTS public.vex_rule_recommendations;
CREATE TABLE public.vex_rule_recommendations (
    id TEXT PRIMARY KEY,
    asset_id UUID NOT NULL REFERENCES public.assets(id) ON DELETE CASCADE,
    dependency_vuln_id UUID NOT NULL REFERENCES public.dependency_vulns(id) ON DELETE CASCADE,
    dependency_vuln_signature BIGINT NOT NULL,
    dataset_vex_rule_id TEXT NOT NULL REFERENCES public.dataset_vex_rules(id) ON DELETE CASCADE,
    confidence REAL
);

CREATE INDEX IF NOT EXISTS idx_vex_rule_recommendations_asset_id ON public.vex_rule_recommendations (asset_id);
CREATE INDEX IF NOT EXISTS idx_vex_rule_recommendations_dependency_vuln_id ON public.vex_rule_recommendations (dependency_vuln_id);

-- replaced by the dataset tables
DROP TABLE IF EXISTS public.upstream_vex_rules;

-- dataset rules reaching the threshold are applied automatically by copying them into the asset rules
ALTER TABLE public.assets ADD COLUMN IF NOT EXISTS recommendation_confidence_threshold REAL NOT NULL DEFAULT 1.0;
