-- Deleting an organization failed as soon as it had a webhook or a pending invitation:
-- these two foreign keys were the only ones pointing to organizations without ON DELETE CASCADE.
ALTER TABLE public.webhook_integrations
    DROP CONSTRAINT IF EXISTS fk_organizations_webhooks;

ALTER TABLE public.webhook_integrations
    ADD CONSTRAINT fk_organizations_webhooks
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

ALTER TABLE public.invitations
    DROP CONSTRAINT IF EXISTS fk_invitations_organization;

ALTER TABLE public.invitations
    ADD CONSTRAINT fk_invitations_organization
        FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

-- The scope columns are nullable and NOT EXISTS is true for NULL,
-- so without the IS NOT NULL checks valid rows of the other scopes would be deleted.
DELETE FROM public.dependency_proxy_secrets s
WHERE (s.org_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public.organizations o WHERE o.id = s.org_id))
   OR (s.project_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public.projects p WHERE p.id = s.project_id))
   OR (s.asset_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public.assets a WHERE a.id = s.asset_id));

-- CASCADE instead of SET NULL: nulling the scope violates dependency_proxy_secrets_exactly_one_scope.
ALTER TABLE public.dependency_proxy_secrets
    ADD CONSTRAINT fk_dependency_proxy_secrets_org
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    ADD CONSTRAINT fk_dependency_proxy_secrets_project
        FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE,
    ADD CONSTRAINT fk_dependency_proxy_secrets_asset
        FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;

DELETE FROM public.logs l
WHERE (l.org_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public.organizations o WHERE o.id = l.org_id))
   OR (l.project_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public.projects p WHERE p.id = l.project_id))
   OR (l.asset_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public.assets a WHERE a.id = l.asset_id));

ALTER TABLE public.logs
    ADD CONSTRAINT fk_logs_org
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    ADD CONSTRAINT fk_logs_project
        FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE,
    ADD CONSTRAINT fk_logs_asset
        FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;

-- Without these, the cascade scans the whole logs table once per deleted org, project and asset.
CREATE INDEX IF NOT EXISTS idx_logs_org_id ON public.logs USING hash (org_id);
CREATE INDEX IF NOT EXISTS idx_logs_project_id ON public.logs USING hash (project_id);
CREATE INDEX IF NOT EXISTS idx_logs_asset_id ON public.logs USING hash (asset_id);

DROP TABLE IF EXISTS public.project_risk_history;
DROP TABLE IF EXISTS public.project_enabled_policies;
DROP TABLE IF EXISTS public.policies;
DROP TABLE IF EXISTS public.mapped_controls;
