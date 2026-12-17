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

-- the VEX documents of an asset, uploaded or upstream, are datasets of that asset. Without asset the dataset belongs to
-- the instance, like the ones of the exploitability exchange.
ALTER TABLE public.dataset_vex_rules ADD COLUMN IF NOT EXISTS asset_id UUID REFERENCES public.assets(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_dataset_vex_rules_asset_id_dataset ON public.dataset_vex_rules (asset_id, dataset);

-- a disabled rule was reverted already, without the column it would be applied again
DELETE FROM public.asset_vex_rules WHERE enabled = false;
ALTER TABLE public.asset_vex_rules DROP COLUMN IF EXISTS enabled;

-- paranoid mode is an asset without threshold: its recommendations, including the ones of its VEX documents, are
-- never applied automatically
UPDATE public.assets SET recommendation_confidence_threshold = NULL WHERE paranoid_mode = true;
ALTER TABLE public.assets DROP COLUMN IF EXISTS paranoid_mode;
