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

ALTER TABLE public.dataset_vex_rules ADD COLUMN IF NOT EXISTS stated_package text NOT NULL DEFAULT '';
ALTER TABLE public.asset_vex_rules ADD COLUMN IF NOT EXISTS stated_package text NOT NULL DEFAULT '';

DROP INDEX IF EXISTS public.idx_dataset_vex_rules_dataset_stated_package;
CREATE INDEX IF NOT EXISTS idx_dataset_vex_rules_stated_package ON public.dataset_vex_rules (dataset, stated_package);
