ALTER TABLE public.webhook_integrations ADD COLUMN IF NOT EXISTS asset_id uuid;

ALTER TABLE public.webhook_integrations
    ADD CONSTRAINT fk_assets_webhooks
        FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_webhook_integrations_asset_id ON public.webhook_integrations USING hash (asset_id);
