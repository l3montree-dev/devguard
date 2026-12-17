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

-- without it, the ON DELETE CASCADE scans all recommendations for every deleted dataset rule, replacing a dataset
-- of a few hundred thousand rules took minutes
CREATE INDEX IF NOT EXISTS idx_vex_rule_recommendations_dataset_vex_rule_id ON public.vex_rule_recommendations (dataset_vex_rule_id);

-- the open vulns are paged by cve, a page then only loads the dataset rules of its own cves. Paged by id, every page
-- loaded the rules of thousands of cves again.
CREATE INDEX IF NOT EXISTS idx_dependency_vulns_open_cve_id_id ON public.dependency_vulns (cve_id, id) WHERE state = 'open';
