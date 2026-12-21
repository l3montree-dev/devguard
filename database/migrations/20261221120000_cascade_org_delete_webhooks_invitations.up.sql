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
