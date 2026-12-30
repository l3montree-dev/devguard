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

-- a copied rule is user data, it outlives its dataset
ALTER TABLE public.asset_vex_rules ADD COLUMN IF NOT EXISTS dataset_id UUID
    CONSTRAINT fk_asset_vex_rules_dataset REFERENCES public.vex_datasets(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_asset_vex_rules_dataset_id ON public.asset_vex_rules (dataset_id);

-- a document of the asset may have the name of an instance dataset
UPDATE public.asset_vex_rules r
SET dataset_id = (
    SELECT d.id FROM public.vex_datasets d
    WHERE d.name = r.vex_source AND (d.asset_id = r.asset_id OR d.organization_id IS NULL)
    ORDER BY d.asset_id NULLS LAST
    LIMIT 1
)
WHERE r.vex_source <> 'manual';

ALTER TABLE public.vex_datasets ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ;
UPDATE public.vex_datasets d
SET updated_at = r.updated_at
FROM (SELECT dataset_id, MAX(updated_at) AS updated_at FROM public.dataset_vex_rules GROUP BY dataset_id) r
WHERE r.dataset_id = d.id;
