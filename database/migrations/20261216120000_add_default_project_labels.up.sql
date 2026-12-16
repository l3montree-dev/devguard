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

-- gives every existing root project the default labels new root projects get on creation.
-- a project which already has a label with the same name keeps it.
-- keep in sync with defaultProjectLabels in services/project_service.go
INSERT INTO public.labels (organization_id, project_id, label, description, background_color, cel_expression)
SELECT p.organization_id, p.id, d.label, d.description, d.background_color, d.cel_expression
FROM public.projects p
CROSS JOIN (VALUES
    ('latest', 'The artifacts of the most recently created tag', '#2563eb', 'ref.isLatestByCreatedAt'),
    ('default-branch', 'The artifacts of the default branch', '#16a34a', 'ref.defaultBranch')
) AS d(label, description, background_color, cel_expression)
WHERE p.parent_id IS NULL
    AND NOT EXISTS (
        SELECT 1 FROM public.labels l
        WHERE l.project_id = p.id AND l.asset_id IS NULL AND l.label = d.label
    );
