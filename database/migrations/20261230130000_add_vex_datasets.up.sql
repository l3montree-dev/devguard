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

-- the level of a dataset: no id for the instance, the organization alone, organization and project, or all three for an asset
CREATE TABLE IF NOT EXISTS public.vex_datasets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    organization_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
    project_id UUID REFERENCES public.projects(id) ON DELETE CASCADE,
    asset_id UUID REFERENCES public.assets(id) ON DELETE CASCADE,
    -- an asset can move to another project, its datasets would keep the old project and be deleted with it
    CONSTRAINT fk_vex_datasets_asset_project FOREIGN KEY (asset_id, project_id)
        REFERENCES public.assets(id, project_id) ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT vex_datasets_name_level UNIQUE NULLS NOT DISTINCT (name, organization_id, project_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_vex_datasets_organization_id ON public.vex_datasets (organization_id);
CREATE INDEX IF NOT EXISTS idx_vex_datasets_project_id ON public.vex_datasets (project_id);
CREATE INDEX IF NOT EXISTS idx_vex_datasets_asset_id ON public.vex_datasets (asset_id);

INSERT INTO public.vex_datasets (name, organization_id, project_id, asset_id)
SELECT DISTINCT dataset, organization_id, project_id, asset_id FROM public.dataset_vex_rules;

ALTER TABLE public.dataset_vex_rules ADD COLUMN IF NOT EXISTS dataset_id UUID;

UPDATE public.dataset_vex_rules r
SET dataset_id = d.id
FROM public.vex_datasets d
WHERE d.name = r.dataset
    AND d.organization_id IS NOT DISTINCT FROM r.organization_id
    AND d.project_id IS NOT DISTINCT FROM r.project_id
    AND d.asset_id IS NOT DISTINCT FROM r.asset_id;

-- dropping the columns also drops their indexes and foreign keys
ALTER TABLE public.dataset_vex_rules
    ALTER COLUMN dataset_id SET NOT NULL,
    ADD CONSTRAINT fk_dataset_vex_rules_dataset FOREIGN KEY (dataset_id) REFERENCES public.vex_datasets(id) ON DELETE CASCADE,
    DROP COLUMN dataset,
    DROP COLUMN organization_id,
    DROP COLUMN project_id,
    DROP COLUMN asset_id;

-- The rule ids are derived from the dataset id now. A diff of the exchange would not find the stored rules by their old
-- ids and keep them, without the etag the next sync replaces the datasets completely.
DELETE FROM public.config WHERE key LIKE 'exploitabilityExchange.artifact.dataset.%';

CREATE INDEX IF NOT EXISTS idx_dataset_vex_rules_dataset_id_stated_package ON public.dataset_vex_rules (dataset_id, stated_package);
