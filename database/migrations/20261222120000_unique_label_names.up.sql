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

-- the newest duplicate keeps its name, since the newest contact= label is the one in effect
UPDATE public.labels l
SET label = left(l.label, 247) || '-' || left(l.id::text, 8)
FROM (
    SELECT id, row_number() OVER (
        PARTITION BY label, organization_id, project_id, asset_id
        ORDER BY created_at DESC, id
    ) AS rank
    FROM public.labels
) ranked
WHERE ranked.id = l.id AND ranked.rank > 1;

ALTER TABLE public.labels
    DROP CONSTRAINT IF EXISTS label_unique,
    ADD CONSTRAINT label_unique UNIQUE NULLS NOT DISTINCT (label, organization_id, project_id, asset_id);
