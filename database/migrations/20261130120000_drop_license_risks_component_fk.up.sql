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

-- components are derived from the sbom merkle nodes and deleted once no node references them anymore.
-- the cascade would delete the license risks with them - those are user data and have to survive.
ALTER TABLE public.license_risks DROP CONSTRAINT IF EXISTS fk_license_risks_component;

-- a failed deps.dev lookup keeps the license NULL and is retried with an exponential backoff
ALTER TABLE public.components ADD COLUMN IF NOT EXISTS enrichment_error TEXT;
ALTER TABLE public.components ADD COLUMN IF NOT EXISTS enrichment_attempts INTEGER NOT NULL DEFAULT 0;
-- NULL once the component is enriched, new components are due right away
ALTER TABLE public.components ADD COLUMN IF NOT EXISTS enrichment_next_try TIMESTAMPTZ DEFAULT now();
UPDATE public.components SET enrichment_next_try = NULL WHERE license IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_components_enrichment_next_try ON public.components (enrichment_next_try) WHERE enrichment_next_try IS NOT NULL;
