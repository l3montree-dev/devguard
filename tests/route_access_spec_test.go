// Copyright (C) 2026 l3montree GmbH
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package tests

import "strings"

type Level int

const (
	Public Level = iota
	Authenticated
	Read  // or anyone, if the resource is public
	Write // never granted through public access
	Admin
	Owner
	InstanceAdmin // requests signed with the instance admin key, none in this test
)

func (l Level) String() string {
	return [...]string{"Public", "Authenticated", "Read", "Write", "Admin", "Owner", "InstanceAdmin"}[l]
}

type Scope string

const (
	NoScope     Scope = ""
	ScanScope   Scope = "scan"
	ManageScope Scope = "manage"
)

type TokenKind int

const (
	OrgToken TokenKind = 1 << iota
	ProjectToken
	AssetToken
)

type resourceLevel int

const (
	noResource resourceLevel = iota
	orgResource
	projectResource
	assetResource
)

func (r resourceLevel) String() string {
	return [...]string{"none", "org", "project", "asset"}[r]
}

type routeSpec struct {
	method          string
	path            string
	level           Level
	scope           Scope
	resource        resourceLevel
	headerAddressed bool
	tokens          *TokenKind
}

func route(method, path string, level Level, scope Scope) routeSpec {
	s := routeSpec{method: method, path: path, level: level, scope: scope}
	switch {
	case strings.Contains(path, ":assetSlug"):
		s.resource = assetResource
	case strings.Contains(path, ":projectSlug"):
		s.resource = projectResource
	case strings.Contains(path, ":organization"):
		s.resource = orgResource
	}
	return s
}

// for routes addressing their asset through the X-Asset-Name header
func (s routeSpec) onAsset() routeSpec {
	s.resource = assetResource
	s.headerAddressed = true
	return s
}

func (s routeSpec) onlyTokens(kinds ...TokenKind) routeSpec {
	var set TokenKind
	for _, k := range kinds {
		set |= k
	}
	s.tokens = &set
	return s
}

func defaultTokenAccess(level Level, resource resourceLevel) TokenKind {
	all := OrgToken | ProjectToken | AssetToken
	switch resource {
	case orgResource:
		switch level {
		case Read:
			return all
		case Write:
			return OrgToken
		}
	case projectResource:
		switch level {
		case Read, Write:
			return OrgToken | ProjectToken
		case Admin:
			return OrgToken
		}
	case assetResource:
		switch level {
		case Read, Write, Admin:
			return all
		}
	}
	return 0
}

const (
	orgPath          = "/api/v1/organizations/:organization"
	projectPath      = orgPath + "/projects/:projectSlug"
	assetPath        = projectPath + "/assets/:assetSlug"
	assetVersionPath = assetPath + "/refs/:assetVersionSlug"
)

var routeAccess = []routeSpec{
	route("GET", "/api/v1/.well-known/csaf-aggregator/aggregator.json/", Public, NoScope),
	route("POST", "/api/v1/accept-invitation/", Authenticated, ManageScope),
	route("DELETE", "/api/v1/account/", Authenticated, ManageScope),
	route("GET", "/api/v1/admin/", InstanceAdmin, NoScope),
	route("PATCH", "/api/v1/admin/assets/:assetID/", InstanceAdmin, NoScope),
	route("POST", "/api/v1/admin/daemons/asset-pipeline-all/trigger/", InstanceAdmin, NoScope),
	route("POST", "/api/v1/admin/daemons/asset-pipeline-single/trigger/", InstanceAdmin, NoScope),
	route("POST", "/api/v1/admin/daemons/fixed-versions/trigger/", InstanceAdmin, NoScope),
	route("POST", "/api/v1/admin/daemons/open-source-insights/trigger/", InstanceAdmin, NoScope),
	route("POST", "/api/v1/admin/daemons/vulndb/trigger/", InstanceAdmin, NoScope),
	route("GET", "/api/v1/admin/external-orgs/", InstanceAdmin, NoScope),
	route("DELETE", "/api/v1/admin/external-orgs/:orgID/admins/:userID/", InstanceAdmin, NoScope),
	route("PUT", "/api/v1/admin/external-orgs/:orgID/admins/:userMail/", InstanceAdmin, NoScope),
	route("GET", "/api/v1/admin/info/", InstanceAdmin, NoScope),
	route("GET", "/api/v1/admin/logs/", InstanceAdmin, NoScope),
	route("GET", "/api/v1/admin/organizations/:orgID/", InstanceAdmin, NoScope),
	route("GET", "/api/v1/admin/settings/", InstanceAdmin, NoScope),
	route("PATCH", "/api/v1/admin/settings/", InstanceAdmin, NoScope),
	route("GET", "/api/v1/admin/statistics/dependency-proxy-cache/", InstanceAdmin, NoScope),
	route("GET", "/api/v1/admin/statistics/malicious-packages/", InstanceAdmin, NoScope),
	route("GET", "/api/v1/admin/statistics/usage/", InstanceAdmin, NoScope),
	route("GET", "/api/v1/admin/statistics/vulnerabilities/", InstanceAdmin, NoScope),
	route("GET", "/api/v1/admin/users/:userID/", InstanceAdmin, NoScope),
	route("POST", "/api/v1/attestations/", Write, ScanScope).onAsset(),
	route("GET", "/api/v1/dependency-proxy/:secret/apk/*", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/composer/*", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/deb/*", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/go", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/go/*", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/maven/*", Public, NoScope),
	route("HEAD", "/api/v1/dependency-proxy/:secret/maven/*", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/npm/-/*", Public, NoScope),
	route("POST", "/api/v1/dependency-proxy/:secret/npm/-/*", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/npm/:package", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/npm/:package/", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/npm/:package/-/*", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/npm/:scope/:name", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/npm/:scope/:name/", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/npm/:scope/:name/-/*", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/pypi/packages/*", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/pypi/simple/:package", Public, NoScope),
	route("GET", "/api/v1/dependency-proxy/:secret/pypi/simple/:package/", Public, NoScope),
	route("GET", "/api/v1/health/", Public, NoScope),
	route("GET", "/api/v1/info/", Public, NoScope),
	route("GET", "/api/v1/instance-settings/", Public, NoScope),
	route("GET", "/api/v1/integrations/repositories/", Public, NoScope),
	route("GET", "/api/v1/lookup/", Public, NoScope),
	// the endpoint itself is not authenticated - the tools call the regular routes in-process
	// with the forwarded bearer token, so their access levels apply (see mcp_integration_test.go)
	route("POST", "/api/v1/mcp/", Public, NoScope),
	route("GET", "/api/v1/oauth2/gitlab/:integrationName/", Public, NoScope),
	route("GET", "/api/v1/oauth2/gitlab/callback/:integrationName/", Public, NoScope),
	route("GET", "/api/v1/organizations/", Public, NoScope),
	route("POST", "/api/v1/organizations/", Authenticated, ManageScope),
	route("GET", "/api/v1/pats/", Authenticated, ManageScope),
	route("POST", "/api/v1/pats/", Authenticated, ManageScope),
	route("DELETE", "/api/v1/pats/:tokenID/", Authenticated, ManageScope),
	route("POST", "/api/v1/pats/revoke-by-private-key/", Authenticated, ManageScope),
	route("GET", "/api/v1/public/:assetID/csaf.json/", Public, NoScope),
	route("GET", "/api/v1/public/:assetID/refs/:assetVersionSlug/artifacts/:artifactName/badges/:badge/", Public, NoScope),
	route("GET", "/api/v1/public/:assetID/refs/:assetVersionSlug/artifacts/:artifactName/csaf.json/", Public, NoScope),
	route("GET", "/api/v1/public/:assetID/refs/:assetVersionSlug/artifacts/:artifactName/openvex.json/", Public, NoScope),
	route("GET", "/api/v1/public/:assetID/refs/:assetVersionSlug/artifacts/:artifactName/sbom.json/", Public, NoScope),
	route("GET", "/api/v1/public/:assetID/refs/:assetVersionSlug/artifacts/:artifactName/vex.json/", Public, NoScope),
	route("GET", "/api/v1/resolve/", Public, NoScope),
	route("POST", "/api/v1/sarif-scan-unauthenticated/", Public, NoScope),
	route("POST", "/api/v1/sarif-scan/", Write, ScanScope).onAsset(),
	route("POST", "/api/v1/scan-unauthenticated/", Public, NoScope),
	route("POST", "/api/v1/scan/", Write, ScanScope).onAsset(),
	route("POST", "/api/v1/slsa/build-provenance/", Public, NoScope),
	route("GET", "/api/v1/slsa/public-key/", Public, NoScope),
	route("GET", "/api/v1/trigger-sync/", Authenticated, ManageScope).onlyTokens(),
	route("GET", "/api/v1/verify-supply-chain/", Public, NoScope),
	route("POST", "/api/v1/vex/", Write, ScanScope).onAsset(),
	route("GET", "/api/v1/vulndb/", Public, NoScope),
	route("GET", "/api/v1/vulndb/:cveID/", Public, NoScope),
	route("GET", "/api/v1/vulndb/cve-ecosystem-distribution/", Public, NoScope),
	route("GET", "/api/v1/vulndb/list-ids-by-creation-date/", Public, NoScope),
	route("GET", "/api/v1/vulndb/purl-inspect/:purl", Public, NoScope),
	route("POST", "/api/v1/webhook/", Public, NoScope),
	route("GET", "/api/v1/whoami/", Public, NoScope),
	route("POST", "/api/v2/sarif-scan-unauthenticated/", Public, NoScope),
	route("POST", "/api/v2/sarif-scan/", Write, ScanScope).onAsset(),
	route("POST", "/api/v2/scan-unauthenticated/", Public, NoScope),
	route("POST", "/api/v2/scan/", Write, ScanScope).onAsset(),
	route("GET", "/v2/", Public, NoScope),
	route("HEAD", "/v2/", Public, NoScope),
	route("GET", "/v2/:secret/:registry/:namespace/:image/blobs/:digest/", Public, NoScope),
	route("HEAD", "/v2/:secret/:registry/:namespace/:image/blobs/:digest/", Public, NoScope),
	route("GET", "/v2/:secret/:registry/:namespace/:image/manifests/:reference/", Public, NoScope),
	route("HEAD", "/v2/:secret/:registry/:namespace/:image/manifests/:reference/", Public, NoScope),
	route("GET", "/v2/:secret/:registry/:namespace/:image/referrers/:digest/", Public, NoScope),
	route("GET", "/v2/:secret/:registry/:namespace/:image/tags/list/", Public, NoScope),
	route("GET", "/v2/:secret/:registry/:ns1/:ns2/:image/blobs/:digest/", Public, NoScope),
	route("HEAD", "/v2/:secret/:registry/:ns1/:ns2/:image/blobs/:digest/", Public, NoScope),
	route("GET", "/v2/:secret/:registry/:ns1/:ns2/:image/manifests/:reference/", Public, NoScope),
	route("HEAD", "/v2/:secret/:registry/:ns1/:ns2/:image/manifests/:reference/", Public, NoScope),
	route("GET", "/v2/:secret/:registry/:ns1/:ns2/:image/referrers/:digest/", Public, NoScope),
	route("GET", "/v2/:secret/:registry/:ns1/:ns2/:image/tags/list/", Public, NoScope),

	route("DELETE", orgPath+"/", Owner, ManageScope),
	route("GET", orgPath+"/", Read, NoScope),
	route("PATCH", orgPath+"/", Admin, ManageScope),
	route("GET", orgPath+"/compliance-components/", Read, NoScope),
	route("POST", orgPath+"/compliance-components/", Admin, ManageScope),
	route("DELETE", orgPath+"/compliance-components/:complianceComponentID/", Admin, ManageScope),
	route("GET", orgPath+"/compliance-components/:complianceComponentID/", Read, NoScope),
	route("GET", orgPath+"/compliance-postures/", Read, NoScope),
	route("GET", orgPath+"/compliance-postures/:controlHash/", Read, NoScope),
	route("POST", orgPath+"/compliance-postures/:controlHash/", Write, ManageScope),
	route("POST", orgPath+"/compliance-postures/:controlHash/components/:complianceComponentID/", Write, ManageScope),
	route("GET", orgPath+"/compliance-postures/catalogs/", Read, NoScope),
	route("POST", orgPath+"/compliance-postures/catalogs/", Admin, ManageScope),
	route("DELETE", orgPath+"/compliance-postures/catalogs/:name/", Admin, ManageScope),
	route("DELETE", orgPath+"/compliance-postures/components/:statementID/", Write, ManageScope),
	route("PUT", orgPath+"/compliance-postures/components/:statementID/", Write, ManageScope),
	route("GET", orgPath+"/compliance-postures/oscal/", Read, NoScope),
	route("GET", orgPath+"/compliance-postures/stats/", Read, NoScope),
	route("GET", orgPath+"/config-files/:config-file/", Read, NoScope),
	route("PUT", orgPath+"/config-files/:config-file/", Admin, ManageScope),
	route("GET", orgPath+"/content-tree/", Read, NoScope),
	route("GET", orgPath+"/csaf/openpgp/", Public, NoScope),
	route("GET", orgPath+"/csaf/openpgp/:file/", Public, NoScope),
	route("GET", orgPath+"/csaf/provider-metadata.json/", Public, NoScope),
	route("GET", orgPath+"/dependency-proxy-urls/", Write, NoScope),
	route("GET", orgPath+"/dependency-proxy/cache-stats/", Admin, ManageScope),
	route("GET", orgPath+"/devguard-secrets/", Admin, ManageScope),
	route("POST", orgPath+"/devguard-secrets/", Admin, ManageScope),
	route("DELETE", orgPath+"/devguard-secrets/:id/", Admin, ManageScope),
	route("GET", orgPath+"/export/", Owner, ManageScope),
	route("GET", orgPath+"/first-party-vulns/", Admin, ManageScope),
	route("GET", orgPath+"/impact/", Admin, ManageScope),
	route("GET", orgPath+"/impact/tree/", Admin, ManageScope),
	route("GET", orgPath+"/impact/asset-versions/", Admin, ManageScope),
	route("POST", orgPath+"/integrations/finish-installation/", Admin, ManageScope),
	route("DELETE", orgPath+"/integrations/github/:github_installation_id/", Admin, ManageScope),
	route("DELETE", orgPath+"/integrations/gitlab/:gitlab_integration_id/", Admin, ManageScope),
	route("POST", orgPath+"/integrations/gitlab/test-and-save/", Admin, ManageScope),
	route("DELETE", orgPath+"/integrations/jira/:jira_integration_id/", Admin, ManageScope),
	route("POST", orgPath+"/integrations/jira/test-and-save/", Admin, ManageScope),
	route("DELETE", orgPath+"/integrations/redmine/:redmine_integration_id/", Admin, ManageScope),
	route("GET", orgPath+"/integrations/redmine/:redmine_integration_id/properties/", Admin, ManageScope),
	route("PUT", orgPath+"/integrations/redmine/:redmine_integration_id/settings/", Admin, ManageScope),
	route("POST", orgPath+"/integrations/redmine/test-and-save/", Admin, ManageScope),
	route("GET", orgPath+"/integrations/repositories/", Read, NoScope),
	route("DELETE", orgPath+"/integrations/webhook/:id/", Admin, ManageScope),
	route("PUT", orgPath+"/integrations/webhook/:id/", Admin, ManageScope),
	route("POST", orgPath+"/integrations/webhook/test-and-save/", Admin, ManageScope),
	route("POST", orgPath+"/integrations/webhook/test/", Admin, ManageScope),
	route("DELETE", orgPath+"/invitation/:ID/", Admin, ManageScope),
	route("GET", orgPath+"/labels/", Read, NoScope),
	route("POST", orgPath+"/labels/", Admin, ManageScope),
	route("DELETE", orgPath+"/labels/:labelID/", Admin, ManageScope),
	route("PUT", orgPath+"/labels/:labelID/", Admin, ManageScope),
	route("GET", orgPath+"/logs/", Admin, ScanScope),
	route("GET", orgPath+"/members/", Read, NoScope),
	route("POST", orgPath+"/members/", Admin, ManageScope),
	route("DELETE", orgPath+"/members/:userID/", Admin, ManageScope),
	route("PUT", orgPath+"/members/:userID/", Admin, ManageScope),
	route("GET", orgPath+"/metrics/", Read, NoScope),
	route("GET", orgPath+"/pats/", Admin, ManageScope),
	route("POST", orgPath+"/pats/", Admin, ManageScope),
	route("DELETE", orgPath+"/pats/:tokenID/", Admin, ManageScope),
	route("GET", orgPath+"/projects/", Read, NoScope),
	route("POST", orgPath+"/projects/", Admin, ManageScope).onlyTokens(OrgToken),
	route("GET", orgPath+"/projects/search/", Read, NoScope),
	route("GET", orgPath+"/settings/", Admin, ManageScope),
	route("GET", orgPath+"/stats/label-statistics/", Admin, ManageScope),
	route("GET", orgPath+"/stats/label-statistics/tree/", Admin, ManageScope),
	route("GET", orgPath+"/stats/label-statistics/asset-versions/", Admin, ManageScope),
	route("GET", orgPath+"/stats/label-statistics/known-exploited-vulns/cves/", Admin, ManageScope),
	route("GET", orgPath+"/stats/label-statistics/known-exploited-vulns/cves/tree/", Admin, ManageScope),
	route("GET", orgPath+"/stats/label-statistics/known-exploited-vulns/cves/asset-versions/", Admin, ManageScope),
	route("GET", orgPath+"/stats/label-statistics/malicious-packages/", Admin, ManageScope),
	route("GET", orgPath+"/stats/label-statistics/malicious-packages/tree/", Admin, ManageScope),
	route("GET", orgPath+"/stats/label-statistics/malicious-packages/asset-versions/", Admin, ManageScope),
	route("GET", orgPath+"/stats/label-statistics/outdated-artifacts/", Admin, ManageScope),
	route("GET", orgPath+"/stats/labels/", Admin, ManageScope),
	route("GET", orgPath+"/teams/", Read, NoScope),
	route("POST", orgPath+"/teams/", Admin, ManageScope),
	route("DELETE", orgPath+"/teams/:teamID/", Admin, ManageScope),
	route("GET", orgPath+"/teams/:teamID/", Read, NoScope),
	route("PUT", orgPath+"/teams/:teamID/", Admin, ManageScope),
	route("GET", orgPath+"/teams/:teamID/members/", Read, NoScope),
	route("POST", orgPath+"/teams/:teamID/members/", Admin, ManageScope),
	route("DELETE", orgPath+"/teams/:teamID/members/:userID/", Admin, ManageScope),
	route("DELETE", orgPath+"/teams/:teamID/members/invitations/:invitationID/", Admin, ManageScope),
	route("GET", orgPath+"/trigger-sync/", Read, NoScope),
	route("POST", orgPath+"/vex/", Admin, ManageScope),
	route("GET", orgPath+"/vex-rules/datasets/", Admin, ManageScope),
	route("GET", orgPath+"/vex-rules/datasets/:datasetID/packages/", Admin, ManageScope),
	route("GET", orgPath+"/vex-rules/datasets/:datasetID/packages/vulns/", Admin, ManageScope),
	route("DELETE", orgPath+"/vex-rules/datasets/:datasetID/", Admin, ManageScope),
	route("GET", orgPath+"/external-references/", Admin, ManageScope),
	route("POST", orgPath+"/external-references/", Admin, ManageScope),
	route("POST", orgPath+"/external-references/sync/", Admin, ManageScope),
	route("DELETE", orgPath+"/external-references/:url/", Admin, ManageScope),

	route("DELETE", projectPath+"/", Admin, ManageScope),
	route("GET", projectPath+"/", Read, NoScope),
	route("PATCH", projectPath+"/", Admin, ManageScope),
	route("GET", projectPath+"/assets/", Read, NoScope),
	route("POST", projectPath+"/assets/", Admin, ManageScope).onlyTokens(OrgToken, ProjectToken),
	route("GET", projectPath+"/compliance-components/", Read, NoScope),
	route("POST", projectPath+"/compliance-components/", Admin, ManageScope),
	route("DELETE", projectPath+"/compliance-components/:complianceComponentID/", Admin, ManageScope),
	route("GET", projectPath+"/compliance-components/:complianceComponentID/", Read, NoScope),
	route("GET", projectPath+"/compliance-postures/", Read, NoScope),
	route("GET", projectPath+"/compliance-postures/:controlHash/", Read, NoScope),
	route("POST", projectPath+"/compliance-postures/:controlHash/", Write, ManageScope),
	route("POST", projectPath+"/compliance-postures/:controlHash/components/:complianceComponentID/", Write, ManageScope),
	route("GET", projectPath+"/compliance-postures/catalogs/", Read, NoScope),
	route("POST", projectPath+"/compliance-postures/catalogs/", Admin, ManageScope),
	route("DELETE", projectPath+"/compliance-postures/catalogs/:name/", Admin, ManageScope),
	route("DELETE", projectPath+"/compliance-postures/components/:statementID/", Write, ManageScope),
	route("PUT", projectPath+"/compliance-postures/components/:statementID/", Write, ManageScope),
	route("GET", projectPath+"/compliance-postures/oscal/", Read, NoScope),
	route("GET", projectPath+"/compliance-postures/stats/", Read, NoScope),
	route("GET", projectPath+"/config-files/:config-file/", Read, NoScope),
	route("PUT", projectPath+"/config-files/:config-file/", Admin, ManageScope),
	route("GET", projectPath+"/dependency-proxy-urls/", Write, NoScope),
	route("GET", projectPath+"/dependency-proxy/cache-stats/", Admin, ManageScope),
	route("GET", projectPath+"/devguard-secrets/", Admin, ManageScope),
	route("POST", projectPath+"/devguard-secrets/", Admin, ManageScope),
	route("DELETE", projectPath+"/devguard-secrets/:id/", Admin, ManageScope),
	route("GET", projectPath+"/export/", Admin, ManageScope),
	route("GET", projectPath+"/external/:providerID/", Read, ManageScope),
	route("POST", projectPath+"/external/:providerID/", Write, ManageScope),
	route("GET", projectPath+"/impact/", Admin, ManageScope),
	route("GET", projectPath+"/impact/tree/", Admin, ManageScope),
	route("GET", projectPath+"/impact/asset-versions/", Admin, ManageScope),
	route("DELETE", projectPath+"/integrations/webhook/:id/", Admin, ManageScope),
	route("PUT", projectPath+"/integrations/webhook/:id/", Admin, ManageScope),
	route("POST", projectPath+"/integrations/webhook/test-and-save/", Admin, ManageScope),
	route("POST", projectPath+"/integrations/webhook/test/", Admin, ManageScope),
	route("GET", projectPath+"/labels/", Read, NoScope),
	route("POST", projectPath+"/labels/", Admin, ManageScope),
	route("DELETE", projectPath+"/labels/:labelID/", Admin, ManageScope),
	route("PUT", projectPath+"/labels/:labelID/", Admin, ManageScope),
	route("GET", projectPath+"/logs/", Admin, ScanScope),
	route("GET", projectPath+"/members/", Read, NoScope),
	route("POST", projectPath+"/members/", Admin, ManageScope),
	route("DELETE", projectPath+"/members/:userID/", Admin, ManageScope),
	route("PUT", projectPath+"/members/:userID/", Admin, ManageScope),
	route("DELETE", projectPath+"/members/invitations/:invitationID/", Admin, ManageScope),
	route("PUT", projectPath+"/members/invitations/:invitationID/", Admin, ManageScope),
	route("GET", projectPath+"/pats/", Admin, ManageScope),
	route("POST", projectPath+"/pats/", Admin, ManageScope),
	route("DELETE", projectPath+"/pats/:tokenID/", Admin, ManageScope),
	route("GET", projectPath+"/resources/", Read, NoScope),
	route("GET", projectPath+"/stats/label-statistics/", Admin, ManageScope),
	route("GET", projectPath+"/stats/label-statistics/tree/", Admin, ManageScope),
	route("GET", projectPath+"/stats/label-statistics/asset-versions/", Admin, ManageScope),
	route("GET", projectPath+"/stats/label-statistics/known-exploited-vulns/cves/", Admin, ManageScope),
	route("GET", projectPath+"/stats/label-statistics/known-exploited-vulns/cves/tree/", Admin, ManageScope),
	route("GET", projectPath+"/stats/label-statistics/known-exploited-vulns/cves/asset-versions/", Admin, ManageScope),
	route("GET", projectPath+"/stats/label-statistics/malicious-packages/", Admin, ManageScope),
	route("GET", projectPath+"/stats/label-statistics/malicious-packages/tree/", Admin, ManageScope),
	route("GET", projectPath+"/stats/label-statistics/malicious-packages/asset-versions/", Admin, ManageScope),
	route("GET", projectPath+"/stats/label-statistics/outdated-artifacts/", Admin, ManageScope),
	route("GET", projectPath+"/stats/labels/", Admin, ManageScope),
	route("GET", projectPath+"/teams/", Read, NoScope),
	route("DELETE", projectPath+"/teams/:teamID/", Admin, ManageScope),
	route("PUT", projectPath+"/teams/:teamID/", Admin, ManageScope),
	route("POST", projectPath+"/vex/", Admin, ManageScope),
	route("GET", projectPath+"/vex-rules/datasets/", Admin, ManageScope),
	route("GET", projectPath+"/vex-rules/datasets/:datasetID/packages/", Admin, ManageScope),
	route("GET", projectPath+"/vex-rules/datasets/:datasetID/packages/vulns/", Admin, ManageScope),
	route("DELETE", projectPath+"/vex-rules/datasets/:datasetID/", Admin, ManageScope),
	route("GET", projectPath+"/external-references/", Admin, ManageScope),
	route("POST", projectPath+"/external-references/", Admin, ManageScope),
	route("POST", projectPath+"/external-references/sync/", Admin, ManageScope),
	route("DELETE", projectPath+"/external-references/:url/", Admin, ManageScope),

	route("DELETE", assetPath+"/", Admin, ManageScope).onlyTokens(OrgToken, ProjectToken),
	route("GET", assetPath+"/", Read, NoScope),
	route("PATCH", assetPath+"/", Admin, ManageScope),
	route("GET", assetPath+"/badges/:badge/", Read, NoScope),
	route("GET", assetPath+"/compliance-components/", Read, NoScope),
	route("POST", assetPath+"/compliance-components/", Admin, ManageScope),
	route("DELETE", assetPath+"/compliance-components/:complianceComponentID/", Admin, ManageScope),
	route("GET", assetPath+"/compliance-components/:complianceComponentID/", Read, NoScope),
	route("GET", assetPath+"/compliance-postures/catalogs/", Read, NoScope),
	route("POST", assetPath+"/compliance-postures/catalogs/", Admin, ManageScope),
	route("DELETE", assetPath+"/compliance-postures/catalogs/:name/", Admin, ManageScope),
	route("GET", assetPath+"/components/licenses/", Read, NoScope),
	route("GET", assetPath+"/config-files/:config-file/", Read, NoScope),
	route("PUT", assetPath+"/config-files/:config-file/", Admin, ManageScope),
	route("GET", assetPath+"/csaf.json/", Read, NoScope),
	route("GET", assetPath+"/csaf/", Public, NoScope),
	route("GET", assetPath+"/csaf/white/", Public, NoScope),
	route("GET", assetPath+"/csaf/white/:year/", Public, NoScope),
	route("GET", assetPath+"/csaf/white/:year/:version/", Public, NoScope),
	route("GET", assetPath+"/csaf/white/changes.csv/", Public, NoScope),
	route("GET", assetPath+"/csaf/white/index.txt/", Public, NoScope),
	route("GET", assetPath+"/dependency-proxy-urls/", Write, NoScope),
	route("GET", assetPath+"/dependency-proxy/cache-stats/", Admin, ManageScope),
	route("GET", assetPath+"/devguard-secrets/", Admin, ManageScope),
	route("POST", assetPath+"/devguard-secrets/", Admin, ManageScope),
	route("DELETE", assetPath+"/devguard-secrets/:id/", Admin, ManageScope),
	route("GET", assetPath+"/export/", Admin, ManageScope).onlyTokens(OrgToken, ProjectToken),
	route("GET", assetPath+"/external-references/", Read, NoScope),
	route("POST", assetPath+"/external-references/", Admin, ManageScope),
	route("DELETE", assetPath+"/external-references/:url/", Admin, ManageScope),
	route("POST", assetPath+"/external-references/sync/", Admin, ManageScope),
	route("POST", assetPath+"/in-toto/", Write, ScanScope),
	route("GET", assetPath+"/in-toto/root.layout.json/", Read, NoScope),
	route("POST", assetPath+"/integrations/gitlab/autosetup/", Admin, ManageScope),
	route("DELETE", assetPath+"/integrations/webhook/:id/", Admin, ManageScope),
	route("PUT", assetPath+"/integrations/webhook/:id/", Admin, ManageScope),
	route("POST", assetPath+"/integrations/webhook/test-and-save/", Admin, ManageScope),
	route("POST", assetPath+"/integrations/webhook/test/", Admin, ManageScope),
	route("GET", assetPath+"/impact/", Read, NoScope),
	route("GET", assetPath+"/impact/tree/", Read, NoScope),
	route("GET", assetPath+"/impact/asset-versions/", Read, NoScope),
	route("GET", assetPath+"/labels/", Read, NoScope),
	route("POST", assetPath+"/labels/", Admin, ManageScope),
	route("DELETE", assetPath+"/labels/:labelID/", Admin, ManageScope),
	route("PUT", assetPath+"/labels/:labelID/", Admin, ManageScope),
	route("GET", assetPath+"/logs/", Admin, ScanScope),
	route("GET", assetPath+"/members/", Read, NoScope),
	route("POST", assetPath+"/members/", Admin, ManageScope),
	route("DELETE", assetPath+"/members/:userID/", Admin, ManageScope),
	route("PUT", assetPath+"/members/:userID/", Admin, ManageScope),
	route("DELETE", assetPath+"/members/invitations/:invitationID/", Admin, ManageScope),
	route("PUT", assetPath+"/members/invitations/:invitationID/", Admin, ManageScope),
	route("GET", assetPath+"/number-of-exploits/", Read, NoScope),
	route("GET", assetPath+"/pats/", Admin, ManageScope),
	route("POST", assetPath+"/pats/", Admin, ManageScope),
	route("DELETE", assetPath+"/pats/:tokenID/", Admin, ManageScope),
	route("GET", assetPath+"/pipeline/", Read, NoScope),
	route("POST", assetPath+"/pipeline-trigger/", Admin, ManageScope),
	route("GET", assetPath+"/refs/", Read, NoScope),
	route("POST", assetPath+"/refs/", Admin, ManageScope),
	route("POST", assetPath+"/retention-policy/test/", Admin, ManageScope),
	route("POST", assetPath+"/sbom-file/", Admin, ManageScope),
	route("GET", assetPath+"/secrets/", Admin, ManageScope),
	route("POST", assetPath+"/signing-key/", Write, ScanScope),
	route("GET", assetPath+"/stats/label-statistics/", Read, NoScope),
	route("GET", assetPath+"/stats/label-statistics/tree/", Read, NoScope),
	route("GET", assetPath+"/stats/label-statistics/asset-versions/", Read, NoScope),
	route("GET", assetPath+"/stats/label-statistics/known-exploited-vulns/cves/", Read, NoScope),
	route("GET", assetPath+"/stats/label-statistics/known-exploited-vulns/cves/tree/", Read, NoScope),
	route("GET", assetPath+"/stats/label-statistics/known-exploited-vulns/cves/asset-versions/", Read, NoScope),
	route("GET", assetPath+"/stats/label-statistics/malicious-packages/", Read, NoScope),
	route("GET", assetPath+"/stats/label-statistics/malicious-packages/tree/", Read, NoScope),
	route("GET", assetPath+"/stats/label-statistics/malicious-packages/asset-versions/", Read, NoScope),
	route("GET", assetPath+"/stats/label-statistics/outdated-artifacts/", Read, NoScope),
	route("GET", assetPath+"/stats/labels/", Read, NoScope),
	route("GET", assetPath+"/stats/risk-history/", Read, NoScope),
	route("GET", assetPath+"/teams/", Read, NoScope),
	route("DELETE", assetPath+"/teams/:teamID/", Admin, ManageScope),
	route("PUT", assetPath+"/teams/:teamID/", Admin, ManageScope),
	route("GET", assetPath+"/vex-rules/", Read, NoScope),
	route("GET", assetPath+"/vex-rules/packages/", Read, NoScope),
	route("GET", assetPath+"/vex-rules/packages/vulns/", Read, NoScope),
	route("POST", assetPath+"/vex-rules/", Write, ManageScope),
	route("DELETE", assetPath+"/vex-rules/:ruleId/", Write, ManageScope),
	route("GET", assetPath+"/vex-rules/:ruleId/", Read, NoScope),
	route("GET", assetPath+"/vex-rules/datasets/", Write, NoScope),
	route("GET", assetPath+"/vex-rules/datasets/:datasetID/packages/", Write, NoScope),
	route("GET", assetPath+"/vex-rules/datasets/:datasetID/packages/vulns/", Write, NoScope),
	route("DELETE", assetPath+"/vex-rules/datasets/:datasetID/", Write, ManageScope),
	route("GET", assetPath+"/vex-rules/recommendations/", Read, NoScope),
	route("GET", assetPath+"/vex-rules/recommendations/packages/", Read, NoScope),
	route("GET", assetPath+"/vex-rules/recommendations/packages/vulns/", Read, NoScope),
	route("GET", assetPath+"/vex-rules/recommendations/:dependencyVulnID/", Read, NoScope),
	route("POST", assetPath+"/vex-rules/recommendations/accept/", Write, ManageScope),
	route("POST", assetPath+"/vex-rules/recommendations/:recommendationId/accept/", Write, ManageScope),
	route("POST", assetPath+"/vex-rules/test/", Write, NoScope),

	route("DELETE", assetVersionPath+"/", Admin, ManageScope),
	route("GET", assetVersionPath+"/", Read, NoScope),
	route("GET", assetVersionPath+"/advisory/", Read, NoScope),
	route("POST", assetVersionPath+"/advisory/", Admin, ManageScope),
	route("DELETE", assetVersionPath+"/advisory/:id/", Admin, ManageScope),
	route("GET", assetVersionPath+"/advisory/:id/", Read, NoScope),
	route("PATCH", assetVersionPath+"/advisory/:id/", Admin, ManageScope),
	route("POST", assetVersionPath+"/advisory/:id/events/", Admin, ManageScope),
	route("GET", assetVersionPath+"/affected-components/", Read, NoScope),
	route("GET", assetVersionPath+"/artifact-root-nodes/", Read, NoScope),
	route("GET", assetVersionPath+"/artifacts/", Read, NoScope),
	route("POST", assetVersionPath+"/artifacts/", Admin, ManageScope),
	route("DELETE", assetVersionPath+"/artifacts/:artifactName/", Admin, ManageScope),
	route("PUT", assetVersionPath+"/artifacts/:artifactName/", Admin, ManageScope),
	route("GET", assetVersionPath+"/artifacts/:artifactName/badges/:badge/", Read, NoScope),
	route("GET", assetVersionPath+"/artifacts/:artifactName/csaf.json/", Read, NoScope),
	route("POST", assetVersionPath+"/artifacts/:artifactName/labels/attach/", Admin, ManageScope),
	route("POST", assetVersionPath+"/artifacts/:artifactName/labels/detach/", Admin, ManageScope),
	route("GET", assetVersionPath+"/artifacts/:artifactName/openvex.json/", Read, NoScope),
	route("GET", assetVersionPath+"/artifacts/:artifactName/sbom.json/", Read, NoScope),
	route("GET", assetVersionPath+"/artifacts/:artifactName/sbom.pdf/", Read, NoScope),
	route("GET", assetVersionPath+"/artifacts/:artifactName/sbom.xml/", Read, NoScope),
	route("POST", assetVersionPath+"/artifacts/:artifactName/sync-external-sources/", Admin, ManageScope),
	route("GET", assetVersionPath+"/artifacts/:artifactName/vex.json/", Read, NoScope),
	route("GET", assetVersionPath+"/artifacts/:artifactName/vex.xml/", Read, NoScope),
	route("GET", assetVersionPath+"/artifacts/:artifactName/vulnerability-report.pdf/", Read, NoScope),
	route("GET", assetVersionPath+"/attestations/", Read, NoScope),
	route("GET", assetVersionPath+"/compliance-postures/", Read, NoScope),
	route("GET", assetVersionPath+"/compliance-postures/:controlHash/", Read, NoScope),
	route("POST", assetVersionPath+"/compliance-postures/:controlHash/", Write, ManageScope),
	route("POST", assetVersionPath+"/compliance-postures/:controlHash/components/:complianceComponentID/", Write, ManageScope),
	route("DELETE", assetVersionPath+"/compliance-postures/components/:statementID/", Write, ManageScope),
	route("PUT", assetVersionPath+"/compliance-postures/components/:statementID/", Write, ManageScope),
	route("GET", assetVersionPath+"/compliance-postures/oscal/", Read, NoScope),
	route("GET", assetVersionPath+"/compliance-postures/stats/", Read, NoScope),
	route("GET", assetVersionPath+"/components/", Read, NoScope),
	route("GET", assetVersionPath+"/components/licenses/", Read, NoScope),
	route("GET", assetVersionPath+"/dependency-graph/", Read, NoScope),
	route("GET", assetVersionPath+"/dependency-vulns/", Read, NoScope),
	route("GET", assetVersionPath+"/dependency-vulns/packages/", Read, NoScope),
	route("GET", assetVersionPath+"/dependency-vulns/packages/vulns/", Read, NoScope),
	route("GET", assetVersionPath+"/dependency-vulns/:dependencyVulnID/", Read, NoScope),
	route("POST", assetVersionPath+"/dependency-vulns/:dependencyVulnID/", Write, ManageScope),
	route("GET", assetVersionPath+"/dependency-vulns/:dependencyVulnID/events/", Read, NoScope),
	route("GET", assetVersionPath+"/dependency-vulns/:dependencyVulnID/hints/", Read, NoScope),
	route("POST", assetVersionPath+"/dependency-vulns/:dependencyVulnID/mitigate/", Write, ManageScope),
	route("POST", assetVersionPath+"/dependency-vulns/batch/", Write, ManageScope),
	route("GET", assetVersionPath+"/events/", Read, NoScope),
	route("DELETE", assetVersionPath+"/events/:eventID/", Admin, ManageScope),
	route("GET", assetVersionPath+"/first-party-vulns/", Read, NoScope),
	route("GET", assetVersionPath+"/first-party-vulns/:firstPartyVulnID/", Read, NoScope),
	route("POST", assetVersionPath+"/first-party-vulns/:firstPartyVulnID/", Write, ManageScope),
	route("GET", assetVersionPath+"/first-party-vulns/:firstPartyVulnID/events/", Read, NoScope),
	route("POST", assetVersionPath+"/first-party-vulns/:firstPartyVulnID/mitigate/", Write, ManageScope),
	route("POST", assetVersionPath+"/first-party-vulns/batch/", Write, ManageScope),
	route("GET", assetVersionPath+"/in-toto/:supplyChainID/", Read, NoScope),
	route("GET", assetVersionPath+"/license-risks/", Read, NoScope),
	route("POST", assetVersionPath+"/license-risks/", Write, ManageScope),
	route("GET", assetVersionPath+"/license-risks/:licenseRiskID/", Read, NoScope),
	route("POST", assetVersionPath+"/license-risks/:licenseRiskID/", Write, ManageScope),
	route("POST", assetVersionPath+"/license-risks/:licenseRiskID/final-license-decision/", Write, ManageScope),
	route("POST", assetVersionPath+"/license-risks/:licenseRiskID/mitigate/", Write, ManageScope),
	route("POST", assetVersionPath+"/make-default/", Admin, ManageScope),
	route("GET", assetVersionPath+"/metrics/", Read, NoScope),
	route("GET", assetVersionPath+"/path-to-component/", Read, NoScope),
	route("GET", assetVersionPath+"/sarif.json/", Read, NoScope),
	route("GET", assetVersionPath+"/sbom.json/", Read, NoScope),
	route("GET", assetVersionPath+"/stats/average-fixing-time/", Read, NoScope),
	route("GET", assetVersionPath+"/stats/component-risk/", Read, NoScope),
	route("GET", assetVersionPath+"/stats/risk-history/", Read, NoScope),
	route("GET", assetVersionPath+"/vex-rules/recommendations/", Read, NoScope),
	route("GET", assetVersionPath+"/vex.json/", Read, NoScope),
}
