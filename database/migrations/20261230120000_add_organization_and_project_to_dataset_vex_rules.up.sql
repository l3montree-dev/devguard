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

-- the level of a rule: no id for the instance, the organization alone, organization and project, or all three for an asset
ALTER TABLE public.dataset_vex_rules
    ADD COLUMN IF NOT EXISTS organization_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS project_id UUID REFERENCES public.projects(id) ON DELETE CASCADE;

UPDATE public.dataset_vex_rules d
SET organization_id = p.organization_id, project_id = p.id
FROM public.assets a
JOIN public.projects p ON p.id = a.project_id
WHERE a.id = d.asset_id;

-- an asset can move to another project, its rules would keep the old project and be deleted with it
CREATE UNIQUE INDEX IF NOT EXISTS idx_assets_id_project_id ON public.assets (id, project_id);
ALTER TABLE public.dataset_vex_rules
    ADD CONSTRAINT fk_dataset_vex_rules_asset_project FOREIGN KEY (asset_id, project_id)
    REFERENCES public.assets(id, project_id) ON UPDATE CASCADE ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_dataset_vex_rules_organization_id ON public.dataset_vex_rules (organization_id);
CREATE INDEX IF NOT EXISTS idx_dataset_vex_rules_project_id ON public.dataset_vex_rules (project_id);
