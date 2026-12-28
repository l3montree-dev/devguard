CREATE INDEX IF NOT EXISTS idx_dependency_vulns_ticket_id ON public.dependency_vulns (ticket_id) WHERE ticket_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_first_party_vulnerabilities_ticket_id ON public.first_party_vulnerabilities (ticket_id) WHERE ticket_id IS NOT NULL;
