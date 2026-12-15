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

DELETE FROM public.projects_assets_artifacts_labels WHERE artifact_id IS NULL;

DROP INDEX IF EXISTS public.projects_labels_unique;
DROP INDEX IF EXISTS public.assets_labels_unique;
DROP INDEX IF EXISTS public.artifacts_labels_unique;

ALTER TABLE public.projects_assets_artifacts_labels
    DROP CONSTRAINT IF EXISTS projects_assets_artifacts_labels_check,
    DROP COLUMN IF EXISTS project_id,
    DROP COLUMN IF EXISTS asset_id,
    ALTER COLUMN artifact_id SET NOT NULL,
    DROP CONSTRAINT IF EXISTS projects_assets_artifacts_labels_pkey,
    ADD PRIMARY KEY (artifact_id, label_id);
