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

INSERT INTO public.vex_datasets (name, organization_id, project_id, asset_id)
SELECT e.url, p.organization_id, a.project_id, a.id
FROM public.external_references e
JOIN public.assets a ON a.id = e.asset_id
JOIN public.projects p ON p.id = a.project_id
ON CONFLICT ON CONSTRAINT vex_datasets_name_level DO NOTHING;

ALTER TABLE public.external_references ADD COLUMN IF NOT EXISTS dataset_id UUID;

UPDATE public.external_references e
SET dataset_id = d.id
FROM public.vex_datasets d
WHERE d.asset_id = e.asset_id AND d.name = e.url;

ALTER TABLE public.external_references
    ALTER COLUMN dataset_id SET NOT NULL,
    ADD CONSTRAINT external_references_dataset_id UNIQUE (dataset_id),
    ADD CONSTRAINT fk_external_references_dataset FOREIGN KEY (dataset_id) REFERENCES public.vex_datasets(id) ON DELETE CASCADE;
