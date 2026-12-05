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

-- the rules of an asset are either a path pattern or a CEL expression
ALTER TABLE IF EXISTS public.vex_rules RENAME TO asset_cel_vex_rules;

CREATE TABLE IF NOT EXISTS public.asset_path_pattern_vex_rules (
    id TEXT PRIMARY KEY,
    asset_id UUID NOT NULL REFERENCES public.assets(id) ON DELETE CASCADE,
    created_by_id TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    source TEXT NOT NULL,
    ecosystem TEXT NOT NULL DEFAULT '',
    purl_without_version TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    vulnerability TEXT NOT NULL,
    path_pattern TEXT NOT NULL,
    status TEXT NOT NULL,
    justification TEXT,
    impact_statement TEXT,
    action_statement TEXT,
    dataset TEXT,
    timestamp TIMESTAMPTZ,
    confidence REAL,
    import_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_asset_path_pattern_vex_rules_asset_id ON public.asset_path_pattern_vex_rules (asset_id);
CREATE INDEX IF NOT EXISTS idx_asset_path_pattern_vex_rules_lookup ON public.asset_path_pattern_vex_rules (vulnerability, purl_without_version);

-- the datasets fetched from the exploitability exchange. The confidence comes from the producer of a dataset, e.g. a
-- reachability analysis, or from the vote in the dataset crowdsourced. A statement without confidence is authoritative.
CREATE TABLE IF NOT EXISTS public.exchange_path_pattern_vex_rules (
    id TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL DEFAULT '',
    purl_without_version TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    vulnerability TEXT NOT NULL,
    path_pattern TEXT NOT NULL,
    status TEXT NOT NULL,
    justification TEXT,
    impact_statement TEXT,
    action_statement TEXT,
    dataset TEXT NOT NULL,
    timestamp TIMESTAMPTZ,
    confidence REAL,
    import_time TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_exchange_path_pattern_vex_rules_dataset ON public.exchange_path_pattern_vex_rules (dataset);
CREATE INDEX IF NOT EXISTS idx_exchange_path_pattern_vex_rules_lookup ON public.exchange_path_pattern_vex_rules (vulnerability, purl_without_version);

CREATE TABLE IF NOT EXISTS public.exchange_cel_vex_rules (
    id TEXT PRIMARY KEY,
    dataset TEXT NOT NULL,
    vulnerability TEXT,
    confidence REAL,
    cel_expression TEXT NOT NULL,
    status TEXT NOT NULL,
    justification TEXT,
    impact_statement TEXT,
    action_statement TEXT,
    import_time TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_exchange_cel_vex_rules_dataset ON public.exchange_cel_vex_rules (dataset);
CREATE INDEX IF NOT EXISTS idx_exchange_cel_vex_rules_vulnerability ON public.exchange_cel_vex_rules (vulnerability);

-- exchange data with a confidence below the threshold is only suggested
ALTER TABLE public.assets ADD COLUMN IF NOT EXISTS exchange_confidence_threshold REAL NOT NULL DEFAULT 1.0;
