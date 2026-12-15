ALTER TABLE public.compliance_components ADD COLUMN IF NOT EXISTS id uuid;
-- existing components keep their uuid as id so existing references stay valid
UPDATE public.compliance_components SET id = uuid WHERE id IS NULL;
ALTER TABLE public.compliance_components ALTER COLUMN id SET DEFAULT gen_random_uuid();
ALTER TABLE public.compliance_components ALTER COLUMN id SET NOT NULL;

ALTER TABLE public.compliance_components DROP CONSTRAINT IF EXISTS compliance_components_pkey CASCADE;
ALTER TABLE public.compliance_components
    ADD CONSTRAINT compliance_components_pkey PRIMARY KEY (id);


ALTER TABLE public.compliance_components ADD COLUMN IF NOT EXISTS org_id uuid;
ALTER TABLE public.compliance_components ADD COLUMN IF NOT EXISTS project_id uuid;
ALTER TABLE public.compliance_components ADD COLUMN IF NOT EXISTS asset_id uuid;

ALTER TABLE public.compliance_components DROP CONSTRAINT IF EXISTS fk_compliance_components_org;

ALTER TABLE ONLY public.compliance_components
    ADD CONSTRAINT fk_compliance_components_org FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE;

ALTER TABLE public.compliance_components DROP CONSTRAINT IF EXISTS fk_compliance_components_project;

ALTER TABLE ONLY public.compliance_components
    ADD CONSTRAINT fk_compliance_components_project FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE public.compliance_components DROP CONSTRAINT IF EXISTS fk_compliance_components_asset;

ALTER TABLE ONLY public.compliance_components
    ADD CONSTRAINT fk_compliance_components_asset FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;

ALTER TABLE public.compliance_components DROP CONSTRAINT IF EXISTS uq_compliance_components_scope_uuid;
ALTER TABLE public.compliance_components
    ADD CONSTRAINT uq_compliance_components_scope_uuid UNIQUE NULLS NOT DISTINCT (org_id, project_id, asset_id, uuid);

ALTER TABLE public.compliance_component_implements_controls DROP CONSTRAINT IF EXISTS fk_compliance_component_implements_controls_component;

ALTER TABLE ONLY public.compliance_component_implements_controls
    ADD CONSTRAINT fk_compliance_component_implements_controls_component FOREIGN KEY (compliance_component_id) REFERENCES public.compliance_components(id) ON DELETE CASCADE;

ALTER TABLE public.frameworks ADD COLUMN IF NOT EXISTS document_id text;
-- frameworks saved without a document-id keep their name, the existing links of the components are migrated to it as well
UPDATE public.frameworks SET document_id = framework WHERE document_id IS NULL;
ALTER TABLE public.frameworks ALTER COLUMN document_id SET NOT NULL;

-- components reference a control by the document-id of its catalog and its control id instead of "<framework>:<control_id>"
ALTER TABLE public.compliance_component_implements_controls ADD COLUMN IF NOT EXISTS document_id text;
ALTER TABLE public.compliance_component_implements_controls ADD COLUMN IF NOT EXISTS control_id text;
ALTER TABLE public.compliance_component_implements_control_statements ADD COLUMN IF NOT EXISTS document_id text;
ALTER TABLE public.compliance_component_implements_control_statements ADD COLUMN IF NOT EXISTS control_id text;

UPDATE public.compliance_component_implements_controls cic
SET control_id = substring(cic.framework_control_id FROM '[^:]*$'),
    document_id = COALESCE(
        (SELECT f.document_id FROM public.frameworks f
            WHERE f.org_id = cc.org_id AND f.framework = substring(cic.framework_control_id FROM '^(.*):')
            ORDER BY f.project_id NULLS FIRST, f.asset_id NULLS FIRST
            LIMIT 1),
        substring(cic.framework_control_id FROM '^(.*):'))
FROM public.compliance_components cc
WHERE cc.id = cic.compliance_component_id;

UPDATE public.compliance_component_implements_control_statements s
SET document_id = cic.document_id, control_id = cic.control_id
FROM public.compliance_component_implements_controls cic
WHERE cic.compliance_component_id = s.compliance_component_id AND cic.framework_control_id = s.framework_control_id;

-- frameworks with different names might share a document-id
DELETE FROM public.compliance_component_implements_controls a
USING public.compliance_component_implements_controls b
WHERE a.compliance_component_id = b.compliance_component_id
    AND a.document_id = b.document_id
    AND a.control_id = b.control_id
    AND a.framework_control_id > b.framework_control_id;

ALTER TABLE public.compliance_component_implements_control_statements DROP CONSTRAINT IF EXISTS fk_statements_implements_control;
ALTER TABLE public.compliance_component_implements_controls DROP CONSTRAINT IF EXISTS compliance_component_implements_controls_pkey;

ALTER TABLE public.compliance_component_implements_controls DROP COLUMN IF EXISTS framework_control_id;
ALTER TABLE public.compliance_component_implements_controls DROP COLUMN IF EXISTS source_document_ids;
ALTER TABLE public.compliance_component_implements_controls DROP COLUMN IF EXISTS unresolved;
ALTER TABLE public.compliance_component_implements_control_statements DROP COLUMN IF EXISTS framework_control_id;

ALTER TABLE public.compliance_component_implements_controls ALTER COLUMN document_id SET NOT NULL;
ALTER TABLE public.compliance_component_implements_controls ALTER COLUMN control_id SET NOT NULL;
ALTER TABLE public.compliance_component_implements_control_statements ALTER COLUMN document_id SET NOT NULL;
ALTER TABLE public.compliance_component_implements_control_statements ALTER COLUMN control_id SET NOT NULL;

ALTER TABLE public.compliance_component_implements_controls
    ADD CONSTRAINT compliance_component_implements_controls_pkey PRIMARY KEY (compliance_component_id, document_id, control_id);

ALTER TABLE ONLY public.compliance_component_implements_control_statements
    ADD CONSTRAINT fk_statements_implements_control FOREIGN KEY (compliance_component_id, document_id, control_id) REFERENCES public.compliance_component_implements_controls(compliance_component_id, document_id, control_id) ON DELETE CASCADE;
