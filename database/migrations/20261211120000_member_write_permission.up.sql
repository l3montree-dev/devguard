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

-- Backfill the "write" action for organization, project and asset members of all existing entities.
-- New entities get it through BootstrapOrg/BootstrapProject/BootstrapAsset. Admins inherit it from the member role.

INSERT INTO public.casbin_rule (ptype, v0, v1, v2, v3)
SELECT DISTINCT
    'p',
    'role::member',
    'domain::' || o.id::text,
    'obj::organization',
    'act::write'
FROM public.organizations o
WHERE NOT EXISTS (
    SELECT 1 FROM public.casbin_rule cr
    WHERE cr.ptype = 'p'
    AND cr.v0 = 'role::member'
    AND cr.v1 = 'domain::' || o.id::text
    AND cr.v2 = 'obj::organization'
    AND cr.v3 = 'act::write'
);

INSERT INTO public.casbin_rule (ptype, v0, v1, v2, v3)
SELECT DISTINCT
    'p',
    'project::' || p.id::text || '|role::member',
    'domain::' || p.organization_id::text,
    'project::' || p.id::text || '|obj::project',
    'act::write'
FROM public.projects p
WHERE NOT EXISTS (
    SELECT 1 FROM public.casbin_rule cr
    WHERE cr.ptype = 'p'
    AND cr.v0 = 'project::' || p.id::text || '|role::member'
    AND cr.v1 = 'domain::' || p.organization_id::text
    AND cr.v2 = 'project::' || p.id::text || '|obj::project'
    AND cr.v3 = 'act::write'
);

INSERT INTO public.casbin_rule (ptype, v0, v1, v2, v3)
SELECT DISTINCT
    'p',
    'asset::' || a.id::text || '|role::member',
    'domain::' || p.organization_id::text,
    'asset::' || a.id::text || '|obj::asset',
    'act::write'
FROM public.assets a
JOIN public.projects p ON a.project_id = p.id
WHERE NOT EXISTS (
    SELECT 1 FROM public.casbin_rule cr
    WHERE cr.ptype = 'p'
    AND cr.v0 = 'asset::' || a.id::text || '|role::member'
    AND cr.v1 = 'domain::' || p.organization_id::text
    AND cr.v2 = 'asset::' || a.id::text || '|obj::asset'
    AND cr.v3 = 'act::write'
);
