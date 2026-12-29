# Changelog

All notable changes to this project will be documented in this file.

## [v1.22.0] - 2026-12-29

We recommend upgrading soon. Upgrade the API and DevGuard Web together: the label dashboard and impact search of DevGuard Web v1.21 do not work with this release.

### Added

- **Project tree in the label dashboard and impact search** — artifacts, known exploited CVEs, malicious packages and the impact search can be browsed along the project hierarchy. The new `tree/` endpoints return the direct sub projects and assets of a project (`parentId`, by default the requested scope) with the totals of everything below. The impact tree shows the contact of a node if all affected assets below share it
- **Sorting** — the artifact tree can be sorted by `critical`, `criticalCvss`, `knownExploitedVulns`, `fixable` and `quickFixable`, the trees of known exploited CVEs and the impact search by `maxRisk`. The same applies to their asset version lists
- Artifacts, known exploited vulnerabilities, malicious packages and impact occurrences contain the `assetVersionType` (branch or tag)

### Changed

- **Breaking: label dashboard and impact endpoints** — the following endpoints on organizations, projects and assets are replaced. The `asset-versions/` endpoints list the artifacts of one asset, grouped by asset version, and require the `asset` query parameter (`projectSlug/assetSlug`)

  | Removed | Replaced by |
  |---|---|
  | `.../stats/label-statistics/artifacts/` | `.../stats/label-statistics/tree/` |
  | `.../stats/label-statistics/artifacts/asset-versions/` | `.../stats/label-statistics/asset-versions/` |
  | `.../stats/label-statistics/known-exploited-vulns/cves/artifacts/` | `.../known-exploited-vulns/cves/tree/` and `.../cves/asset-versions/` |
  | `.../stats/label-statistics/malicious-packages/artifacts/` | `.../malicious-packages/tree/` and `.../malicious-packages/asset-versions/` |
  | `.../impact/occurrences/` | `.../impact/tree/` and `.../impact/asset-versions/` |

- The search in the artifact list of the label dashboard only matches the artifact name, no longer the asset and asset version name
- **Faster label dashboard** — the periods in which a vulnerability was open are stored per artifact, so the risk history no longer has to read the vulnerability events. A migration rebuilds the table from the existing events, which can take a while on large instances. Dependency averages and ecosystems are loaded with a single query
- **Faster lists** — the VEX dataset list and several paged lists need less database time, and vulnerabilities are looked up by their ticket id with an index

### Fixed

- **Malicious Python packages with dots in their name** — PyPI treats `evil.package`, `evil_package` and `evil-package` as the same package, but malicious packages with a dot in their name were not reliably found by the dependency proxy and the malicious package check. Names are now normalized the same way on import and lookup (there is not a single malicious package with a "." in their name in the malicious package database currently)
- Stricter validation of external projects and assets, the `repositoryId` of assets and Checkov configs

---

## [v1.21.2] - 2026-12-28

Replaces v1.21.1, for which no release binaries were published. It contains all changes of v1.21.1.

### Fixed

- **Scanner image not reproducible** — since v1.21.0, the scanner images on `ghcr.io` and `registry.opencode.de` had different digests, because git was compiled separately for each of them. The binaries only differed in their build ID. Both images now ship the same prebuilt git, so their digests match again and can be checked with `devguard-cli verify-digests --tag v1.21.2`

---

## [v1.21.1] - 2026-12-28

Thanks to external contributor [@dakshhhhh16](https://github.com/dakshhhhh16) for fixing deadlocks and hangs of parallel scans, and making dead GitHub App installations removable! 🎉

### Added

- **MCP server (preview)** — AI assistants can connect to DevGuard via the Model Context Protocol at `/api/v1/mcp/` (streamable HTTP) with a bearer token. The tools list organizations, projects, assets, asset versions and vulnerabilities, create projects and assets, and accept, comment or mark vulnerabilities as false positive. They run with the permissions and scopes of the token. The endpoint is enabled by default, set `MCP_ENABLED=false` to disable it
- **Remove dead GitHub App installations** — `DELETE /organizations/{org}/integrations/github/{installationID}/` removes an installation, including its repository connections, which was uninstalled on GitHub without DevGuard receiving the webhook. Installations which still exist on GitHub are rejected with `409`. Requires the admin role
- **`EGRESS_ALLOW_LOOPBACK`** — set to `true` if DevGuard has to reach a service on the same server, e.g. a self-hosted GitLab. Organization admins can then reach every HTTP service listening on localhost, including the admin API of Kratos, so loopback addresses stay blocked by default

### Changed

- **Faster VEX recommendations** — the recommendation daemon only evaluates vulnerabilities again if they, their artifacts or a matching dataset rule changed, instead of all open vulnerabilities on every run. The first run after the upgrade still evaluates the vulnerabilities of all dataset rules
- **VEX datasets only contain path pattern rules** — CEL rules no longer vote in crowdsourced vexing, and CEL statements in datasets of the exploitability exchange are ignored. CEL rules of an asset still work as before
- `POST /organizations/{org}/projects/` returns the same project format as the other project endpoints, so internal fields such as `organizationId` and `state` are no longer part of the response
- The openCode container images moved to `registry.opencode.de/open-code/devguard/devguard-api-server`, `devguard-cli verify-digests` checks the new location

### Fixed

- **Deadlocks between parallel scans** — parallel scans and the asset pipeline locked the same rows in a different order, so PostgreSQL aborted one of them with a deadlock error (`40P01`)
- **Parallel scans hanging forever** — every scan needed a second database connection while holding one for its transaction, so enough parallel scans could exhaust the connection pool and wait for each other
- **Justification missing in the VEX export** — the CycloneDX VEX export did not contain the mechanical justification of false positives, so it was lost on import. `vulnerable_code_cannot_be_controlled_by_adversary` is still not exported, since CycloneDX has no matching justification

---

## [v1.21.0] - 2026-12-22

Thanks to external contributors [@dakshhhhh16](https://github.com/dakshhhhh16) for syncing the archived state of GitLab projects and groups and for making organizations with webhooks or invitations deletable, [@jay23606](https://github.com/jay23606) for fixing the asset sync of re-synced external projects and the outdated OpenSSF Scorecard scores, and [@nn3s](https://github.com/nn3s) for fixing the PostgreSQL port in `docker-compose.yaml`! 🎉

**Back up the database before upgrading.** Several migrations rewrite or delete existing data: compliance controls and postures are moved to scoped catalogs, VEX rules get new ids and are converted to path patterns, disabled VEX rules and label attachments on projects and assets are deleted, the ticket thresholds are converted to CEL expressions, labels with the same name on the same level are renamed, and logs and dependency proxy secrets of already deleted organizations, projects and assets are removed. See [Backup & Restore](https://docs.devguard.org/how-to-guides/administration/backup-restore/)

### Security

- **GitHub App installations can only be connected by users with access on GitHub** — finishing an installation trusted the installation id from the request, so any organization member could connect an installation that no organization had connected yet and then see its repositories. DevGuard now checks the id against the installations of the GitHub user who authorized the OAuth code. Connecting (`POST .../integrations/finish-installation/`, previously `GET`) requires the admin role
- **Unsigned GitHub webhooks are rejected** — without `GITHUB_WEBHOOK_SECRET`, the webhook endpoint skipped the signature check, so anyone could send GitHub events, for example to delete installations or to accept vulnerabilities via forged comments. Webhooks are now rejected if the secret is missing or the signature is invalid, rejections are logged, and the API warns at startup if `GITHUB_WEBHOOK_SECRET` is not set
- **Changes to public projects and assets require membership** — endpoints which change data (vulnerability events and mitigations, VEX rules, license risk decisions, compliance posture events and statements) were only closed to anonymous requests, so every logged-in user could change the vulnerabilities of a public asset. They now require the new `write` permission, which organization, project and asset members and admins have. A migration grants it to the members of all existing organizations, projects and assets
- **Scans require membership** — uploading SBOMs, SARIF results, VEX documents and attestations (`/api/v1/scan/`, `/api/v1/sarif-scan/`, `/api/v1/vex/`, `/api/v1/attestations/`, `/api/v2/scan/`, `/api/v2/sarif-scan/`) only required read access, so a token of any user could upload results into a public asset. They now require `write` on the asset
- **Dependency proxy URLs require membership** — `GET .../dependency-proxy-urls/` on organizations, projects and assets returned the proxy URLs, including the proxy secret, to everyone with read access, including visitors of public projects and assets. It now requires `write`
- **Logs and organization-wide first party vulnerabilities for admins only** — `GET .../logs/` on organizations, projects and assets and `GET /organizations/{org}/first-party-vulns/` now require the admin role
- **Public info endpoint without diagnostics** — `GET /api/v1/info/` returned runtime, memory, database pool and migration details to anyone. It now only returns the DevGuard and vulnerability database versions. The full diagnostics moved to the instance admin endpoint `GET /api/v1/admin/info/`
- Only users, not organization, project or asset tokens, can trigger the sync of an organization managed by an external entity provider

### Added

- **Teams** — organization admins can group members and pending invitations into teams (`/organizations/{org}/teams/`) and give a team the `member` or `admin` role on projects (`.../projects/{project}/teams/{teamID}/`) and assets (`.../assets/{asset}/teams/{teamID}/`). Everyone in the team gets that role. Teams granted on a parent project are listed on child projects and assets with their `inheritedRole` and can only be removed where they were granted. Roles that a user inherits (through a team or a parent project) cannot be downgraded or removed further down. See [Teams API](https://docs.devguard.org/reference/api/teams/)
- **Pending invitations as members** — an invitation to an organization now acts as a pending member: it can be added to projects, assets and teams before it is accepted, and all of its roles move to the user on acceptance. Admins change or remove the role of an invitation with `PUT` / `DELETE .../members/invitations/{invitationID}/` on projects and assets. Member lists show pending invitations with `pending: true`. Organization admins see the `code` of pending invitations in the organization details until the invitation expires, not only in the response of the invite request. A daemon removes the roles of expired invitations every hour
- **Label rules** — a label can have a `celExpression` which decides which artifacts carry it, using the artifact name and the ref of the artifact (e.g. `ref.defaultBranch`, `ref.type`, `ref.isLatestTagByCreatedAt`, `ref.isLatestTagBySemverStable`, `ref.tagRankBySemverStable`). Rules are applied after scans, when the default branch or a rule changes, and by the asset pipeline. Labels with a rule cannot be attached or detached manually. Every top-level project gets the labels `latest` (artifacts of the most recently created tag) and `default-branch`, existing projects get them by migration. See [Artifact Labels](https://docs.devguard.org/explanations/core-concepts/artifact-labels/)
- **Detach labels** — `POST .../artifacts/{artifactName}/labels/detach/` removes labels from an artifact
- **Label dashboard** — `GET .../stats/label-statistics/` on organizations, projects and assets returns statistics for the artifacts carrying all given `labels` (opened and closed vulnerabilities by risk and CVSS compared to the previous period, remediation times, risk history, dependency age, scorecard, ecosystems, artifacts with a contact). Paged sub-endpoints list the artifacts (grouped by asset, and by asset version with `.../artifacts/asset-versions/?asset=`), known exploited CVEs, malicious packages and outdated artifacts (no SBOM in the last 30 days). `GET .../stats/labels/` lists the labels for the filter. Requires the admin role on organizations and projects, and read access on assets
- **Impact search** — `GET .../impact/` on organizations, projects and assets searches CVE ids (including aliases) and package URLs in the artifacts carrying all given `labels` and groups the hits, sortable by `maxRisk` or `maxCvss`. `GET .../impact/occurrences/?key=` lists every affected artifact with its contact. Requires the admin role on organizations and projects, and read access on assets
- **Outgoing webhooks for assets** — webhooks can be configured on assets (`.../assets/{asset}/integrations/webhook/...`). Events of an asset are sent to the webhooks of its organization, project and the asset itself. See [Custom Webhooks](https://docs.devguard.org/how-to-guides/integrations/custom-webhooks/)
- **Compliance catalogs and components per scope** — OSCAL catalogs (`.../compliance-postures/catalogs/`) and OSCAL component definitions (`.../compliance-components/`) are uploaded to organizations, projects and assets and apply to everything below. If two catalogs have the same name, the closest one wins. Uploading requires the admin role of the scope. The web UI offers the BSI catalogs (Grundschutz++, Lieferkettensicherheit, Anforderungen zum Risikomanagement) for activation. See [Track Compliance Posture](https://docs.devguard.org/how-to-guides/compliance/track-compliance-postures/)
- **Exploitability exchange (opt-in)** — set `INSTANCE_PRIVATE_KEY_PATH` (a P-256 key, e.g. from `devguard-cli gen-admin-key`) to connect the instance to the exploitability exchange (`EXPLOITABILITY_EXCHANGE_URL`, default `https://api.exploitability-exchange.org`). Once a day, the instance submits its false positive VEX rules (risk acceptances are never submitted) and downloads the published VEX datasets, which become recommendations for matching vulnerabilities. Set `EXPLOITABILITY_EXCHANGE_ARTIFACT_PUBLIC_KEY_PATH` to verify the signatures of downloaded datasets, without it they are not checked. `INSTANCE_PUBLIC_KEY_PATH` is optional and checked against the private key. `DISABLE_GLOBAL_VEX_SHARING=true` turns submission and download off
- **Crowdsourced vexing** — an hourly daemon computes the `crowdsourced-vexing` dataset from the VEX rules with a mechanical justification of the organizations on the instance (organizations younger than 15 days do not vote). Votes are weighted by the trust score of the project or organization, the confidence is capped at 1, and only false positive results become recommendations. The dataset stays on the instance and is not shared with the exploitability exchange
- **Automatic application of VEX recommendations** — assets have a `recommendationConfidenceThreshold` (default `1`). Recommendations reaching it are copied into the asset's VEX rules automatically, statements without confidence (e.g. from the asset's own VEX documents) reach every threshold. `null` turns the automatic application off. `POST .../vex-rules/recommendations/accept/` accepts several recommendations at once
- **VEX datasets** — uploaded VEX documents and VEX external references of an asset are datasets of the asset, applied through recommendations. `GET .../vex-rules/datasets/` lists them, `GET .../vex-rules/datasets/{dataset}/packages/` and `.../packages/vulns/` show their rules, and `DELETE .../vex-rules/datasets/{dataset}/` deletes an uploaded document with its rules. VEX rules can also add a `comment` event
- **Views grouped by package** — `GET .../dependency-vulns/packages/` lists the packages with vulnerabilities of an asset version, `.../dependency-vulns/packages/vulns/?package=` the vulnerabilities of a package grouped by CVE. VEX rules (`.../vex-rules/packages/`) and recommendations (`.../vex-rules/recommendations/packages/`) have the same views
- **Asset CSAF** — `GET .../assets/{asset}/csaf.json/` returns a CSAF advisory with the unfixed vulnerabilities of all asset versions. For assets which share information, it is also available at `/api/v1/public/{assetID}/csaf.json/`
- **Background job status of an asset** — `GET .../assets/{asset}/pipeline/` returns whether background jobs of the asset are running and the state of every asset pipeline step (`notRun`, `waiting`, `queued`, `running`, `retrying`, `completed`, `failed`) with its start and finish time. Finished jobs are kept for 24 hours
- **Instance admin malicious packages** — `GET /api/v1/admin/statistics/malicious-packages/` lists the malicious packages found on the instance, paged. They are no longer part of the instance statistics overview
- **`devguard-cli` error tracking** — `devguard-cli` loads `.env` from the working directory and sends errors to error tracking if `ERROR_TRACKING_DSN` is set. `CPUPROFILE`, `MEMPROFILE` and `MEMPROFILE_THRESHOLD_MB` write CPU and heap profiles

### Changed

- **Breaking for self-hosted GitHub Apps** — enable `Request user authorization (OAuth) during installation` in your GitHub App, generate a client secret and set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` on the API. Without them, connecting a GitHub App installation fails. With Helm, set `api.github.clientId` and `api.github.existingClientSecretSecretName`. See [Create a GitHub App for Self-Hosted DevGuard](https://docs.devguard.org/how-to-guides/integrations/github/self-hosted-github-app/)
- **Breaking: automatic tickets are configured with a CEL expression** — `ticketRangeCelExpression` replaces `enableTicketRange`, `cvssAutomaticTicketThreshold` and `riskAutomaticTicketThreshold` on assets. A ticket is created for every vulnerability the expression matches, it can use the `vuln` fields of VEX rules and the `ref` of the vulnerability. The migration converts existing thresholds, e.g. to `ref.defaultBranch == true && ((vuln.cve != null && vuln.cve.cvss >= 7) || (vuln.riskAssessment != null && vuln.riskAssessment >= 5))`. See the [CEL Expression Reference](https://docs.devguard.org/reference/vex-cel-reference/)
- **Breaking: labels are attached to artifacts only** — a migration deletes all label attachments on projects and assets, and `POST .../labels/attach/` on projects and assets is removed. Labels are still defined on organizations, projects and assets
- **Label names are unique per level** — two labels on the same organization, project or asset can no longer have the same name with different colors. The migration keeps the name of the newest label and appends a part of the id to the names of the others
- **Breaking: slimmer webhook payloads** — the `organization`, `project` and `asset` objects of webhook payloads only contain the fields identifying them (`id`, `name`, `slug`, plus `parentId` / `projectId`), the asset version object no longer contains `signingPubKey` and `metadata`. Webhook consumers using other fields must look them up via the API
- **Breaking: invite request body** — `POST .../members/` on projects and assets takes `{"members": [{"id": "...", "type": "user" | "invitation"}]}` instead of `{"ids": [...]}`
- **Breaking: VEX rules** — rules are either a path pattern or a CEL expression. CEL expressions which describe a path pattern are converted on creation and by a migration, and rule ids are recalculated (events are moved to the new ids). Disabled rules are deleted. The asset flag `paranoidMode` is removed, the migration sets `recommendationConfidenceThreshold` to `null` for assets which had it on. `wasRecommended` is removed from the create request. Upstream VEX documents are no longer applied directly but as datasets through recommendations, the asset pipeline stage `SyncUpstream` is now called `SyncAssetDatasets`
- **Breaking: dependency vulnerabilities of an asset version are listed flat** — `GET .../refs/{ref}/dependency-vulns/` no longer groups by package and the `flat` parameter is gone. Use `.../dependency-vulns/packages/` for the grouped view
- **Breaking: compliance postures are addressed by control hash** — `:frameworkControlID` in the compliance posture routes is replaced by `:controlHash`, a hash of the control's content. Responses contain `controlHash`, `frameworks`, `documentIds` and `parentControlId` instead of `frameworkControlId`, `framework` and `mappedControls`. Lists, statistics and the OSCAL export only include the catalogs that apply to the scope. Organization posture events and statements require `write` instead of the admin role
- **Breaking: the OSCAL export requires a framework** — `GET .../compliance-postures/oscal/` returns `400` without the `framework` query parameter, since a system security plan can only import one catalog. The export now references the catalog of the framework in `import-profile`
- **External references detect their VEX format** — `type` and `csafPackageScope` are no longer part of the request. A URL whose format cannot be detected is rejected
- **Members can attach signing keys and in-toto links** — `POST .../signing-key/` and `POST .../in-toto/` require `write` instead of the admin role
- **`devguard-cli daemon trigger`** runs `vexrules.crowdsourcedVexing` by default, the exploitability exchange daemons are `vexrules.exploitabilityExchange.submit` and `vexrules.exploitabilityExchange.fetch`. `devguard-cli` asset pipeline stages: `SyncUpstream` is renamed to `SyncAssetDatasets`, `ApplyArtifactLabelRules` is new
- **Faster ticket sync** — the refs of an asset are loaded once per sync instead of once per ticket
- **Email verification in the example Kratos config** — `.kratos/kratos.example.yml` shows the verification UI after registration and profile changes, verified GitHub emails are marked as verified, and `docker-compose.yaml` passes `COURIER_SMTP_CONNECTION_URI` to Kratos. Self-hosted instances with their own Kratos config can copy the hooks
- DevGuard fetches the vulnerability database v5.2, which no longer contains upstream VEX documents. v5.1 is built from v1.20.3 again, so v1.20.x instances can import it ([#3506](https://github.com/l3montree-dev/devguard/issues/3506))
- The scanner image ships Trivy 0.77.0, Semgrep 1.188.0 and Checkov 3.4.14

### Removed

- **Breaking: built-in compliance catalogs** — Grundschutz++, ISO 27001 Annex A, Lieferkettensicherheit, BSI Risikomanagement and the DevGuard component definition are no longer shipped and loaded into the database. Catalogs and component definitions are uploaded per scope instead (see Added). On upgrade, the hash migration keeps the catalogs which have postures as catalogs of the organization or project of those postures, re-keys the postures and copies the used components into their organization or project. Unused catalogs and all ISO 27001 data are deleted. The global `GET /api/v1/compliance-components/` endpoints are removed
- **Breaking: attestation policies** — the Rego policies evaluated against in-toto attestations (`/policies/` on organizations and projects) and the compliance endpoints `GET .../compliance/` and `.../compliance/{policy}/` on projects, assets and asset versions are removed. `devguard-scanner attestations --policy` still evaluates policies locally
- **Breaking: releases** — the project releases (`.../projects/{project}/releases/...`, including their SBOM, VEX and CSAF downloads) are removed
- **Breaking: organization and project vulnerability lists** — `GET /organizations/{org}/dependency-vulns/`, `GET .../projects/{project}/dependency-vulns/` and `GET .../components/` on organizations and projects are replaced by the impact search (`.../impact/`). `GET /organizations/{org}/stats/vuln-statistics/` is replaced by `.../stats/label-statistics/`
- **Upstream VEX from the vulnerability database** — upstream VEX documents (vexhub) are no longer part of the vulnerability database. Instances get shared VEX statements through the exploitability exchange only
- The deprecated `GET /api/v1/renovate/recommendation/` endpoint

### Fixed

- **Uninstalling the GitHub App** — the `installation.deleted` webhook failed with `column "id" does not exist`, so uninstalled installations and their repository connections stayed in DevGuard
- **Vulnerabilities no longer flap between scan and daemon** — the background scan matched packages to CVEs differently than the SBOM upload, so the artifacts of a vulnerability changed with every scan and daemon run. Both use the same matching now
- **License risks on new branches** — license risks taken over from another branch (e.g. the default branch) were not linked to the scanned artifact and could be deleted as orphaned
- **Archived GitLab projects and groups** — the sync did not update the state, so projects and groups archived in GitLab after their first import stayed active in DevGuard
- **Asset sync of re-synced external projects** — projects which already existed got no database id during a re-sync, so their assets were synced without a project. The sync now uses the existing ids and fails loudly instead of writing assets without a project
- **Deleting organizations with webhooks or invitations** — the deletion failed with a foreign key violation as soon as the organization had a webhook or an invitation
- **Leftovers of deleted organizations, projects and assets** — their logs and dependency proxy secrets stayed in the database. They are now deleted with them, existing leftovers are removed by a migration
- **Removing artifacts of external providers** — removing the last artifact left the empty asset version, asset and project behind. They are now removed as well, projects with sub projects are kept
- **Default branch of external provider assets** — asset versions created by an external provider were not marked as default branch
- **Outdated OpenSSF Scorecard scores** — refreshing the project information of a component updated the scorecard, but not the score shown in the dependency table
- **Duplicate UUIDs in the OSCAL export** — an implemented requirement and its component entry had the same UUID
- **Malicious Go modules** — the dependency proxy and the malicious package checker looked up Go modules with the purl type `go` instead of `golang`, so no malicious Go module was found
- **Malicious package statistics** — packages which are only malicious in a semver range were counted for every version. Versions are now checked against the range
- **Dependency proxy config changes apply immediately** — the cached config is invalidated on all instances when a secret or the dependency proxy config of an organization, project or asset changes, instead of being used for up to 5 more minutes
- **Removing the repository provider** — `repositoryProvider` can be reset to empty in an asset patch and is always included in the response, so switching to "other" in the UI works
- **Supplementary SBOMs are no longer dropped** — `devguard-scanner` dropped a supplementary SBOM from `--sbomPath` if its root component was also referenced by a leftover node of the SBOM (e.g. the lockfile node of `trivy fs`)
- **Concurrent exports** — exports run one at a time, concurrent exports could exhaust the database pool and wait on each other forever
- `docker-compose.yaml` exposes PostgreSQL on port 5432, matching `.env.example`

---

## [v1.20.3] - 2026-12-07

### Fixed

- **Artifact labels migration on upgraded instances** — the migration creating the label tables had a timestamp older than migrations which were already released in v1.20.0, so instances upgraded from v1.20.0 skipped it. It now runs with a current timestamp. The migration is idempotent, so instances which already have the tables are not affected
- **Ticket sync for closed vulnerabilities** — closed vulnerabilities with a ticket are selected for the issue sync by their last state change instead of their last update, so tickets of recently closed vulnerabilities are closed reliably. Open vulnerabilities are still synced if they were updated within the sync window
- **Scanner no longer panics on invalid config** — an invalid `--assetName` or `--path` returns an error instead of a panic. The error for an invalid asset name shows the expected formats (`<organization>/<project>/<asset>` or `<organization>/projects/<project>/assets/<asset>`)
- **Scanner release binaries report their version** — the binaries attached to GitHub releases reported version `dev`, because the build injected the version into the wrong package. `devguard-scanner version` and the API version check now see the released version
- `devguard-cli verify-digests` expects the PostgreSQL upstream version 16.16

---

## [v1.20.2] - 2026-12-04

### Added

- **Data transfer between DevGuard instances (preview)** — `devguard-cli data-transfer export` writes an org, project or asset including everything below it (sub projects, assets, vulnerabilities, events, SBOM data, labels) into a tar archive, and `devguard-cli data-transfer import` imports it into another instance in a single transaction. Project archives are imported below a target org or project, asset archives below a target project, and the passed `--owner` gets the highest role on the imported entity. Both instances must run the same DevGuard version, the import is rejected if the database schema versions differ
- **Export endpoints** — `GET .../export/` on organizations, projects and assets streams the same archive. Requires the `manage` scope and the owner or admin role of the entity

### Changed

- **Component enrichment runs in the background** — components are derived from the SBOMs and enriched with license and project information from deps.dev by a background job instead of during the scan. Failed lookups are retried with an exponential backoff (starting at one hour, up to 30 days); packages or versions which deps.dev does not know are marked with the license `unknown` right away. A migration adds the columns for the retry state
- **License risks survive component cleanup** — the foreign key from license risks to components is dropped, so removing an unreferenced component no longer deletes the license risks attached to it
- DevGuard fetches the vulnerability database v5.1

### Fixed

- **Vulnerability database integrity check** — the checksum calculation no longer depends on the collation of the database, so the integrity check no longer fails on databases with a non-`C` collation ([#3432](https://github.com/l3montree-dev/devguard/issues/3432))
- **Organization access denied response** — requesting an organization without access returns the same error format as all other API errors
- `devguard-cli verify-digests` compares the versioned image tag instead of the rolling tag

---

## [v1.20.1] - 2026-11-27

Thanks to external contributor [@Zayed2006](https://github.com/Zayed2006) for scoping first party vulnerabilities to their asset version! 🎉

### Added

- The personal access token API returns the token's `pubKey`

### Fixed

- **First party vulnerabilities are scoped to their asset version** — findings with a fingerprint got the same id in every asset version (and every asset), so the same finding on different branches collided. The id now includes the asset version. A migration recalculates the ids of existing first party vulnerabilities and their events
- **OAuth2 error for anonymous users** — users who are not logged in are no longer redirected to the oauth2 error page when visiting a public organization managed by an external entity provider
- **VEX rule group events** — events which a VEX rule applies to all vulnerabilities with the same asset signature are now loaded with the dependency vulnerabilities, counted in the number of vulnerabilities matched by a VEX rule, and included in the remediation statistics

---

## [v1.20.0] - 2026-11-25

Thanks to external contributors [@Xenira](https://github.com/Xenira) for the Redmine integration and for fixing the integration test sharding, and [@tridev-tej](https://github.com/tridev-tej) for fixing the vulnerable components statistics! 🎉

### Added

- **Redmine integration** — DevGuard can create, update, close and reopen Redmine issues for vulnerabilities, like the existing GitHub, GitLab and Jira integrations. Organizations can configure the tracker, state and priority of the created issues. If an issue was deleted in Redmine, it is recreated on reopen
- **DevGuard secrets** — organizations, projects and assets can store secrets via `GET/POST/DELETE .../devguard-secrets/`. Secrets are inherited down the hierarchy: an asset secret overrides a project secret, which overrides a secret of a parent project or the organization. Secret values are encrypted and never returned by the API
- **Multiple npm registries for the dependency proxy** — `registries.npm` is now a list. Each entry can be bound to package scopes (e.g. `@my-company`), and the entry without scopes is used for all other packages
- **Authenticated upstream registries** — npm and Maven registries of the dependency proxy accept an `auth` block of type `token` or `basic-auth`. Tokens and passwords reference a DevGuard secret (`$MY_SECRET`) instead of being stored in plain text
- **Scanner version check** — `devguard-scanner` warns if its minor version differs from the DevGuard API version
- `FUNDING.yml`

### Changed

- **`devguard-scanner` requires `--assetName` when a token is provided** — a scan without a token still runs, but shows a warning box stating that the results were not saved to DevGuard
- **Readable scanner errors** — API errors are shown with their message in a highlighted box instead of the raw response body, and "not found" and missing scope errors for token requests are explained
- **npm registry config migration** — existing `npm: <url>` dependency proxy configs are migrated to the new list format. Rules and comments in the config are kept
- The dependency proxy caches resolved configs for 5 minutes and deduplicates concurrent lookups, so an `npm install` no longer causes a burst of database queries
- An index on `(signature, id)` of open dependency vulnerabilities speeds up the VEX rule recommendation daemon

### Fixed

- **External entity garbage collection** — only projects and assets of the provider which manages the organization are garbage collected. Previously, provider-created projects and assets in organizations whose members only hold organization level roles were deleted
- **Vulnerable components statistics** — CVEs without a CVSS score no longer show up as components with `0 0 0 0` vulnerabilities
- **Integration test sharding** — a quarter of the integration tests was not executed in CI
- The scanner API version check uses the egress client

---

## [v1.19.2] - 2026-11-20

Thanks to external contributor [@amalsaidov](https://github.com/amalsaidov) for scoping the project search to the current subgroup! 🎉

### Added

- **Asset version retention policy (Preview)** — each asset has a configurable `assetVersionRetentionPolicy`, a CEL expression deciding which asset versions the daemon keeps. The default reproduces the former hard coded cleanup: tags are kept, branches are deleted after 7 days without a scan.
- **Asset versions are addressable by name** — if the path parameter is not a known asset version slug, it is looked up as the asset version name. The `devguard-scanner slug` command is removed, as it is no longer needed
- `security-insights.yml` describing the security posture of the project

### Changed

- Asset version slugs are unique per asset. The migration renames colliding slugs (e.g. `feature/foo` and `feature-foo`): the oldest asset version keeps the slug, the others get the first free `-<n>` suffix

### Fixed

- **Tickets of fixed vulnerabilities are closed again** — the ticket sync skipped every vulnerability which was not open, so tickets of fixed (or accepted / false positive) dependency and first party vulnerabilities were no longer updated and closed
- **OAuth2 error on public resources** — requests targeting a public project or asset no longer require a valid oauth2 token for the external entity provider
- **Project search in subgroups** — a search from inside a subgroup is restricted to its descendants, so matches outside the subgroup no longer push the subgroup's own results out of the page
- **Integration deletion** — the asset repository connection is cleared when the GitHub, GitLab or Jira integration is deleted
- **VEX path patterns** — fixes an error in the path pattern matching
- **Withdrawn CVEs** — the `withdrawn` flag is now included in the CVE API response
- An empty CWE list is returned for CVEs without CWEs
- Nix flake check passes again

---

## [v1.19.1] - 2026-11-18

### Changed

- The PostgreSQL image is bumped to `16.16`, and the PostgreSQL version of the Nix dev shell is pinned so the `devguard-maint` CLI works again
- The GitLab mirror workflow uses a concurrency group

### Fixed

- **OAuth2 reauthorization redirect** — for organizations backed by an external entity provider (e.g. GitLab) the oauth2 token is now verified against the provider, so users with an expired token are redirected to reauthorize instead of running into errors. Successful checks are cached for 15 minutes
- **Conflicting VEX rules** — if several VEX rules matched the same vulnerability, their events were written with the same timestamp and applied in random order. The event is now picked deterministically (`falsePositive` > `reopened` > `accepted`, then the smallest rule id)
- **Migration for VEX rule conflicts** — removes the conflicting VEX rule events and rebuilds the vulnerability state intervals and the current state of the affected vulnerabilities
- **Vulnerability state intervals** — events sharing a timestamp no longer start two intervals at the same `valid_from`

---

## [v1.19.0] - 2026-11-17

Thanks to external contributors [@shounakjoshi88-a11y](https://github.com/shounakjoshi88-a11y) for serving the OpenVEX document with the JSON content type, [@magndotcc](https://github.com/magndotcc) for accepting SBOMs whose root component has no `bom-ref`, [@xi72yow](https://github.com/xi72yow) for fixing the Red Hat layered products matching, and [@sarankumar1325](https://github.com/sarankumar1325) for the SARIF and package sorting fixes! 🎉

### Added

- **VEX rule recommendations per branch** — recommendations can now be requested for a single asset version via `GET .../refs/:assetVersionSlug/vex-rules/recommendations/`
- **Weaknesses are available in CEL rules** — the CWEs of a CVE can be used in VEX rule expressions
- **`vuln_state_intervals` table** — the time ranges in which a vulnerability was in a given state are now stored explicitly and used to build the artifact risk history

### Changed

- **Statistics are calculated from vulnerability state intervals** — the release risk history and the `last_history_update` column are removed, and the artifact risk history repository was rewritten on top of the new table
- **Asset version and artifact primary keys are single `uuid` columns** — the foreign key references are migrated, and orphaned foreign keys are cleaned up
- Only vulnerabilities that actually changed are saved when a scan is processed
- CI workflows abort in-progress runs from the same ref

### Fixed

- **Toggling VEX rules** — enabling and disabling a rule now applies correctly, and a deadlock in a migration is fixed
- **Duplicate license risks and events** — duplicate license risk events and other duplicated vulnerability events are removed by migration, and a bug that created "fixed" license risk events is fixed
- **Ticket updates and sync** — ticket integration updates are synchronized correctly
- **Risk assessment `displayName`** is now set to the id
- **SBOMs whose root component has no `bom-ref`** are accepted
- **Red Hat layered products** — rpm packages are matched against their own Red Hat product only
- **SARIF results** without a location, and all locations of a result, are kept
- **Packages are sorted by distinct CVE count**, the count shown in the UI
- The dependency proxy no longer returns the Alpine signing key in the asset version DTO
- The OpenVEX document is served with the JSON content type

---

## [v1.18.2] - 2026-11-06

### Changed

- **Telemetry ping is sent daily** — instead of once on API startup, the instance now sends its anonymous usage ping every day at 06:00 as a daemon job.

### Fixed

- **`replace_pg_semver_with_bytea` migration no longer loads the `pg_semver` library** — the shared library is no longer shipped, so `ALTER COLUMN ... TYPE` and `TRUNCATE` (which rebuilds indexes) failed on it. The migration now drops the `semver_introduced` and `semver_fixed` columns of `affected_components` and `malicious_affected_components`, re-adds them as `bytea` and recreates their indexes
- **GitLab risk labels are refreshed every 7 days** — the labels were created only once per asset and never updated afterwards
- **Default branch not set for scans without `X-Asset-Ref`** — if the header is missing, the ref falls back to `main`, and `main` is now also used as the default branch
- **Nix setup no longer overrides PostgreSQL Python packages**, which caused a reproducibility issue

---

## [v1.18.1] - 2026-11-06

### Fixed

- **API ran out of memory during the hourly vulnerability scan** — the scan determines the paths from a vulnerable component to every SBOM containing it. It enumerated every single path, even though at most 11 paths per SBOM are stored. Dependency graphs in which many packages share the same dependencies (e.g. the Rust proc-macro crates around `proc-macro2`) have millions of such paths, so the scan used up all memory and the pod was OOM killed.
---

## [v1.18.0] - 2026-11-05

Thanks to external contributors [@Xenira](https://github.com/Xenira) for caching the lint target, which cuts the lint time from about 4 minutes to 6 seconds, and [@lsmith77](https://github.com/lsmith77) for fixing the `publiccode.yml` source repository URL! 🎉

### Added

- **CEL rules for the dependency proxy** — proxy configs are now written as CEL expressions instead of fixed options. This applies to all ecosystems (npm, Go, PyPI, Maven, Composer, Aline and Debian). The package struct available in expressions has optional types, and undefined fields are guarded. Configs are validated with struct tags, and the hash of the proxy configs is part of the cache key
- **Alpine dependency proxy** — the proxy now serves Alpine packages. The package index only lists allowed packages and is signed with a per-secret signing key. Existing secrets get a key through a backfill migration, and new secrets get one on creation
- **Debian proxy builds its own `Packages.xz` and `Packages.gz`**, so tools like Renovate can read the filtered index. Release times are fetched twice a day
- **Dependency proxy hides malicious versions** from the package metadata it serves
- **Maven proxy supports `HEAD` requests** and sets the `Last-Modified` header
- **Dependency table search by alias** — the dependency table can now be searched for CVE aliases
- **`devguard-scanner sca` warns about shallow Go binaries** — for a compiled Go binary only the flat module list is known, without the dependencies between the modules. The scanner warns and shows how to provide a supplementary SBOM via `--sbomPath`
- **VulnDB v5** — new workflow for exporting the vulnerability database. The `vulndb` workflow has a `diffToPrevious` input to disable the quick-diff when exporting to a new vulndb path. Scheduled runs always diff

### Changed

- **CSAF VEX import maps more information to VEX rules** — CSAF flags and description notes are mapped to VEX rule justifications, and products are also read from `product_tree` branches
- **Risk assessment can be "N/A"** — CVEs without a CVSS score (`-1`) now yield `-1` for the risk and all risk metrics instead of a calculated value
- The proxy limits the size of upstream responses, strips upstream response headers and sets content type headers on its own responses
- `pg_semver` is no longer required. The extension is removed from the migrations, the init SQL and the Nix setup
- The `make lint` target caches its results, which cuts the lint time considerably
- `publiccode.yml` points `url` to the source repository
- **`devguard-scanner` uses private temp directories** — SBOMs, scan results (SAST, IaC, secret scanning), the semgrep home and downloaded scanner configs are written to a fresh directory per run (config files with `0600`) and removed afterwards, instead of to fixed or guessable paths in the shared temp directory
- **`devguard-scanner` fails on configs it cannot sanitize** — if a downloaded scanner config cannot be parsed or re-marshaled for sanitization, the scan now fails instead of using the unsanitized config

### Fixed

- **`last_state_change` not updated** when a group VEX rule event was applied
- **Overview statistics showed risk and CVSS as equal**
- **Mermaid diagrams** — all non-alphanumeric characters in node ids are sanitized, which fixes broken diagrams
- **Danger zone validation** — an asset can no longer be made public while its project is private (the update is rejected with a `409`), and the organization and project controllers received similar checks
- Sanitization of request paths in the dependency proxy
- **Organization access errors** — a missing organization and denied access to one both return `404` with "could not find organization", and the middleware no longer writes the status code twice
- **VulnDB v2, v3, v4 and v4.1 workflows failed** since GitHub's `ubuntu-latest` moved to Ubuntu 26, which has no `apt-key`. The PostgreSQL apt key is now set via `signed-by`, so the vulnerability database is exported for older versions again

### Dependencies

- Flake update. The dependency proxy model uses new column names, which are migrated automatically
- **PostgreSQL image** — barman's Python dependencies are patched to pyasn1 0.6.5 ([GHSA-2qm8-x737-gmw5](https://github.com/advisories/GHSA-2qm8-x737-gmw5)) and PyJWT 2.15.0 (PYSEC-2026-4183) until nixpkgs ships the fixed versions

---

## [v1.17.2]

### Added

- **`devguard-scanner provenance generate`** — generates the unsigned in-toto statement with a SLSA v1 provenance predicate for the artifacts a CI run built, to be passed on to `provenance sign`. `--image` takes built images (reference with digest), `--path` takes built files to hash, `--input key=value` (repeatable) records the workflow inputs under `externalParameters.inputs`, `--startedOn` / `--finishedOn` set the build times (RFC3339) and `--output` writes to a file instead of stdout
- Path flags of the scanner accept comma separated lists of paths

### Changed

- **SLSA build provenance references the workflow** — the signed provenance records the CI configuration that started the run (repository, path and ref, derived from `workflow_ref` on GitHub and `ci_config_ref_uri` on GitLab) instead of recording all token claims in `internalParameters`. For GitLab the `ci_config_ref_uri` has to belong to the instance that issued the token, otherwise the request is rejected
- The error returned for untrusted issuers now tells verifiers to pin the full `builder.id` including the host

### Fixed

- **SLSA signing key id mismatch** — the signature key id is now the sha256 of the DER encoded public key, which verifiers can compute from the published public key, instead of the TUF key id derived by securesystemslib

### Dependencies

- Updated all Go and Python dependencies

---

## [v1.17.1] - 2026-10-27

### Fixed

- **SLSA build provenance builder id** — `devguard-scanner` v1.17.0 set `runDetails.builder.id` in generated SLSA provenance to `https://devguard.org` instead of `devguard.org`. Admission policies that pin the builder id to `devguard.org`, like the Kyverno `verify-image-signatures` policy of the Helm chart, rejected the v1.17.0 images. The id is `devguard.org` again. Provenance already attested on v1.17.0 images keeps `https://devguard.org`, so policies that verify it need to accept both values (the Helm chart does since its next release)
- **`devguard-cli vulndb export` failed to start** — the events module was missing from the command's setup. It is registered again

---

## [v1.17.0] - 2026-10-26

### Security

- This release fixes some security issues. We will release further information later.

### Added

- **SLSA build provenance signing** — `POST /slsa/build-provenance/` takes an in-toto v1 statement with a SLSA v1 provenance predicate and the CI job's OIDC workload identity token (`X-Workload-Identity-Token` header). DevGuard verifies the token with its issuer, writes the verified identity into the provenance and signs it.
- **Custom upstream registries for the dependency proxy** — dependency proxy configs take a new `registries` map (`npm`, `go`, `pypi`, `maven`, `composer`, `deb` → URL), so a proxy can sit in front of a private or mirrored registry instead of the public default
- **Dependency proxy cache statistics** — `GET /admin/statistics/dependency-proxy-cache/` returns stats for the whole instance, and `GET …/dependency-proxy/cache-stats/` returns them per organization, project and asset (requires `manage` scope and update permission)
- **Supplementary components in `devguard-scanner sca`** — `--upstreamPURL` adds components that no package manifest lists (for example vendored dependencies in a container image) to the SBOM. `--upstreamVCS` (`vcsType:vcsURL@vcsRevision`) adds VCS information and is matched to `--upstreamPURL` by index. Both flags can be repeated, and the scanner validates the given purls and warns about suspicious ones
- `NumberForAssetsWithSBOM` on the instance dashboard
- The scanner now links to the scanned artifact's dependency risks, using an `?artifact=` query parameter ([#2601](https://github.com/l3montree-dev/devguard/issues/2601))
- `FindLicenseRisks` asset pipeline stage
- `make vulndb` imports the vulnerability database, for faster local setup
- `jq` is now part of the scanner image. Static binaries are copied out of the Nix store so their paths are predictable
- River UI added to `docker-compose.yaml`, available on port `4040`

### Changed

- **Background jobs run on River Queue** — the daemons and the asset pipeline are now [River](https://riverqueue.com) jobs. River's tables live in the regular DevGuard database and its migrations run automatically, so no extra infrastructure is needed. Leader election and the old worker package have been removed
- **Overhauled vulnerability scan in the asset pipeline** — vulnerable paths are now resolved in memory with a breadth-first search over the SBOM merkle tree, which stops early when the number of paths explodes.
- **Auto reopen is now a VEX rule** — the per-asset `vulnAutoReopenAfterDays` setting is replaced by a "reopened" VEX rule that is evaluated against accepted vulnerabilities.
- **Unauthenticated dependency proxy routes removed** — the dependency proxy (npm, Go, PyPI, Maven, Composer, Debian and OCI) is now only served under the secret-scoped `/dependency-proxy/{secret}/…` and `/v2/{secret}/…` routes. `DEPENDENCY_PROXY_OCI_PUBLIC_ENABLED` no longer has any effect. **Breaking** for clients that used the routes without a secret
- **Dependency proxy cache split per organization** — every organization (secret) gets its own cache. `DEPENDENCY_PROXY_CACHE_MAX_SIZE_MB` (default 1024) is now the total size for the whole instance and is spread across all caches.
- **Breaking:** `vulnerabilityName` in vuln events was renamed to `resourceIdentifier`
- Request DTOs now have upper length limits on free-text fields (for example title 256, description 4000), and a new semgrep rule flags unbounded string fields. DTO types lost their `DTO` suffix
- Project tokens need `manage` scope and project create permission to create releases, and the same scope and permission model applies to creating projects
- `LOG_LEVEL` is now respected (`debug`, `info`, `warn`, `error`). The default is still `debug`
- GitHub App installation callbacks return proper HTTP errors, and failures to save the installation now return 500 instead of 400
- Removed `POST …/components/licenses/refresh/` and `POST …/dependency-vulns/sync/`. Licenses and dependency vulnerabilities are refreshed by the asset pipeline

### Fixed

- **Scanner showed CVSS as risk** — `devguard-scanner` treated any CVSS rating as the risk value and only recognised CVSS 3.x ratings. Risk is now read only from the `DevGuard` rating and shows `-` when there is none, and the scan endpoint reports the correct CVSS version for each vector ([#3077](https://github.com/l3montree-dev/devguard/issues/3077))
- PAT public keys with leading zero bytes were encoded incorrectly, which could break PAT authentication for those keys
- Project tokens can create assets, and organization tokens can create projects
- Event links for compliance posture events now include `framework_control_id`, so the frontend can build them
- Project avatars are kept in search results
- Kratos database password mismatch in `initdb.sql`
- Trailing slashes in the web UI URL no longer produce double slashes in scanner links

## [v1.16.1] - 2026-10-08

### Added

- **`externalBotUserLink` on assets** — assets linked to an external GitLab provider now expose a link to that provider's bot user profile (`{baseURL}/-/u/{userID}`) in `AssetDTO`. The link is built from the `GITLAB_{PROVIDER}_BASEURL` and `GITLAB_{PROVIDER}_BOTUSERID` environment variables and is omitted when either is unset

### Fixed

- **Vulnerability database sync no longer gets the database OOM-killed** — `computeDiffFromStage` built its delete/insert diffs with `EXCEPT`, which PostgreSQL plans as a `HashSetOp` that ignores `work_mem` and cannot spill to disk. On the ~17M row `cve_affected_component` table a single diff allocated ~2.4 GB in one backend. The diffs are now `NOT EXISTS` anti joins, which stream over the key indexes or spill in batches, and the staging table is `ANALYZE`d first so the planner picks a good join
  - `maintenance_work_mem` during index rebuilds lowered from 4 GB to 1 GB, well below the 8 Gi memory limit of the PostgreSQL pod in the Helm chart
  - A failed import is now reported as `vulndb import failed` instead of `integrity validation failed`, since the error is not always an integrity check

## [v1.16.0] - 2026-10-06

### Added

- **Maven, Composer and Debian dependency proxies** — the dependency firewall now proxies three more ecosystems, available at `/dependency-proxy/maven/*`, `/dependency-proxy/composer/*` and `/dependency-proxy/deb/*` (and under the secret-scoped `/dependency-proxy/{secret}/…` variants). Requests are checked against the malicious-package database and the configured `minReleaseAge`, including on the initial request, and responses are cached
  - Maven packages and metadata share a single path tree and are served through one route
  - Debian packages are compared using Debian version semantics and use the `debian` ecosystem name in the frontend
  - The fake malicious packages used to verify the firewall setup now cover `composer` and `deb`
- Empty state for repositories when no repository provider is connected

### Changed

- **Faster CVE listing filtered by ecosystem** — the ecosystem filter now goes through a new `cve_ecosystem` materialized view (distinct CVE/ecosystem pairs, about 389k rows instead of 13.7M in `cve_affected_component`) with an index-only prefix scan, instead of joining the full join table on every request.
- **Malicious-package lookup keeps the case of Maven and Go names** — package names are lowercased for all other ecosystems, but Maven and Go names are case-sensitive and are now matched as given.
- PostgreSQL container image now ships the tools required to run under the CloudNativePG operator
- Updated all Go, Nix and Python dependencies;

### Fixed

- **npm tarballs without a known release time are no longer cached** — a response was cached even when its release time could not be determined, so a later `minReleaseAge` check could be evaluated against a zero timestamp
- Patched a gRPC vulnerability in the bundled Kratos build

## [v1.15.0] - 2026-09-30

### Added

- **Error log storage** — asset and project errors are now persisted as logs instead of only being emitted to stdout, with the actual error details stored alongside each entry. Log listing supports search, filter and sort, is available at the org level with project/asset names joined in, and can list a project's logs without requiring an asset scope.
- **Permalink resolve endpoint** — `GET /resolve/` turns an org, project or asset UUID into its slug path (`OrganizationSlug`/`ProjectSlug`/`AssetSlug`), so the frontend can resolve a link without already knowing the slug.
- **Org-wide dependency search** — `GET /organizations/{organization}/components` searches component occurrences across every project in an organization, reusing the existing per-project search against the full list of child project IDs
- **`minReleaseAge` enforcement extended to Go and PyPI proxies** — the Go module proxy and the PyPI simple index/tarball proxy now block packages younger than the configured minimum release age, matching the existing npm behavior
- `POSTGRES_SSL_MODE` environment variable — defaults to `disable` (unchanged behavior), can be set to `require`
- `DISABLE_DAEMONS` environment variable — skips starting background daemon jobs, for running API-only instances
- Timestamps added to SARIF, VEX and CycloneDX SBOM export output

### Changed

- **PyPI downloads routed through the firewall** — tarball fetches now go through `files.pythonhosted.org`, malicious-package and `minReleaseAge` checks are performed from the filename before falling back to the PyPI JSON API for release time, and requests fail closed once `MinReleaseAge` is configured and a release time cannot be determined. The `/simple/` index route now runs the malicious-package check itself instead of deferring it to version resolution, and rewrites absolute URLs in the returned index HTML to keep subsequent requests routed through the proxy
- **PyPI package name normalization** — package names are normalized (lowercased, `-`/`_`/`.` collapsed to `-`) before being matched against the database, so requests like `Typing_Extensions` correctly match `typing-extensions`
- **Python version comparison is now PEP440-aware** — rule and allowlist evaluation for the Python ecosystem no longer uses naive semver-style comparison; the same comparison interface is shared across the npm, Go and OCI ecosystems
- **OCI purl matching keeps the registry qualifier** — building a purl match key for OCI images previously stripped all qualifiers, which meant an image name like `nginx` matched the same database entry regardless of registry. A normalized `repository_url` qualifier is now retained, since an OCI purl's name is only the last path segment. `MinReleaseAge` does not apply to OCI images, since registries have no reliable publish timestamp
- **npm tarball proxy checks release time before downloading** — `ProxyNPMTarball` now resolves and checks the package's release time before fetching the tarball body from upstream, instead of downloading first and discarding blocked packages afterwards. A TTL cache was added for metadata lookups, and npm audit signature support was added
- **Batched deletion of resolved dependency vulnerabilities** — `UserDidNotDetectDependencyVulnInArtifactAnymore` now deletes resolved `artifact_dependency_vulns` in a single batched statement instead of one `DELETE` per vulnerability
- **PAT `last_used_at` updates throttled** — the timestamp is now only written if at least a minute has passed since the last update, reducing write amplification on PAT-authenticated requests
- Added database indexes to speed up dashboard loading (asset/asset-version lookups on compliance postures, advisories, vuln events, artifact risk history and dependency vulns)
- Upgraded to Go 1.27.1

### Fixed

- **PyPI `minReleaseAge` comparison was inverted for cached responses** — packages younger than the configured minimum release age were being let through while older ones were incorrectly blocked
- **VEX rule recommendations no longer consider closed rules** — `VexRuleRecommendationController` was recommending against VEX rules that had already been closed or expired ([#3042](https://github.com/l3montree-dev/devguard/issues/3042))
- Fixed artifact distribution across assets in the bundled GitHub Action and GitLab CI templates

## [v1.14.2] - 2026-09-18

### Changed

- **`arbitraryJSONData` removed from vulnerability events** — the column held a free-form JSON blob per event that only ever duplicated data already stored on the vulnerability itself (risk report, scanner IDs, artifact names, ticket ID/URL, final license decision, compliance component title). It was the widest column of `vuln_events`, the largest table in DevGuard. It is now gone from the model, the DTO and the API responses, and the event constructors no longer take the values that fed it. This is a breaking API change: `arbitraryJSONData` is no longer part of `VulnEventDTO`
  - The column is dropped by migration `20260917123342`, followed by a `VACUUM FULL public.vuln_events` to actually reclaim the space. Statements like this cannot run inside the migration transaction, so migrations now support post-migration statements, executed once after the migration of that version has been committed — a failure there is logged and leaves nothing but unreclaimed space behind
  - Risk assessment and final license decision are set on the vulnerability by the caller before the event is applied, instead of being parsed back out of the event in `statemachine.Apply`
  - Branch diffing carries both values over explicitly: a vulnerability detected on a new branch takes its risk from the matching vulnerability on another branch, and a license risk takes the decision from the branch with the most recent license decision event
- **`/projects/{project}/components/` sped up** — `SearchComponentOccurrencesByProject` now walks the merkle tree keyed by distinct root hash rather than per `sboms` row, so asset versions and artifacts sharing an identical tree expand that subtree once instead of once per row, and the `sboms` rows are joined back afterwards. The total is taken from a window count over the same CTE instead of running the recursive walk a second time, the `LIKE` filter is omitted entirely when no search string is given, and paging is now deterministic (`component_id, asset_version_name, artifact_name, asset_id`)
- **`/vulndb/cve-ecosystem-distribution/` sped up and its counts corrected** — both queries now cut the ecosystem to its reported prefix and deduplicate inside SQL rather than summing per-ecosystem counts in Go. A CVE listed under both `debian:11` and `debian:12` counted twice before and counts once now, and malicious packages are counted per package instead of per `malicious_affected_components` row. Ecosystem-less rows no longer produce an empty-string bucket

## [v1.14.1] - 2026-09-17

### Added

- Log duration analysis in the `devguard-maint` CLI

### Changed

- **Vulnerability event feed query reworked** — `ReadEventsByAssetIDAndAssetVersionName` now drives the query from the vuln tables via `UNION ALL` instead of an `OR`-ed `ANY (...)` filter that seq-scanned `vuln_events`. The feed also covers license risks, compliance postures and advisories, pages deterministically (`created_at DESC, id DESC`), and counts separately from the page

### Fixed

- **Self-healing VEX rules** — a rule is re-applied when the vulnerability is no longer in the state the rule dictates, and a failed state or event write now aborts the scan instead of leaving vulns and their event history out of sync

## [v1.14.0] - 2026-09-17

### Added

- **SBOM Merkle tree storage** — SBOMs are now stored and compared as a Merkle tree (nodes/edges tables, UUID-keyed hashes) instead of the old flat `component_dependencies` table, letting DevGuard detect unchanged subtrees and diff SBOMs without recomputing the whole graph. This includes a CycloneDX-to-Merkle-tree transformer, a new SBOM repository, transactional tree saves, a hash migration that backfills existing data into the new edges/nodes tables, and an index tuned for upward tree traversal (`idx_sbom_merkle_edges_child`, extended with `subtree_hash`). SBOM garbage collection now runs as a background job, and the old `component_dependencies` table has been dropped now that everything reads from the tree
- **External entity garbage collection** — a new background daemon job deletes projects and assets belonging to external entity providers once they no longer have any member, cleaning up orphaned data left behind

### Changed

- **Major CVE query performance overhaul** — several hot database paths used for vulnerability scanning and listing were reworked to make better use of indices:
  - Redundant shadow indexes were dropped and CVE pagination `Count` queries fixed
  - The `idx_cve_affected_component_cve_id` index is now a btree index (was a hash index), matching the `IN` queries run against it
  - A new ecosystem index on affected components lets that query avoid a broader scan, and the query itself no longer uses `ILIKE`
  - New indices on `cves.date_published` and `cves.cvss` speed up paginated/sorted CVE listing
  - `purl_comparer` now issues `UNION ALL` queries instead of `OR`-ed conditions, letting Postgres use indices per branch instead of falling back to a sequential scan
- **Scan hot path optimized** — dependency vulnerability scanning no longer preloads all vuln events, and now only fetches other vulnerabilities matching the asset signature instead of the whole set, reducing memory and query cost per scan
- `attachGroupEvent` moved to a repository-scoped method
- Ticket state is only resolved when the affected dependency vulnerabilities array is non-empty, avoiding unnecessary provider calls
- OTel metrics now trim the span name option in SQL
- Removed the unused `componentId` parameter from the SBOM merkle tree build path

### Fixed

- **Purl epoch normalization for deb and rpm packages** — RPM packages are now included when prepending the epoch to a purl version, and a missing epoch now defaults to `0` for both deb and rpm purls, fixing missed vulnerability matches
- Fixed a malformed database query caused by a missing `pg.Array` call in the compliance posture and dependency vuln repositories
- Fixed project session permission logic incorrectly applied to non-project objects
- Fixed wrong image tags being used in the `devguard-maint` CLI
- Fixed the merge of supplementary SBOMs creating phantom components

## [v1.13.7] - 2026-09-11

### Added
- Add an `--offline` flag to the `attest` command in `devguard-scanner`, allowing attestations to be generated without writing/pushing results.


## [v1.13.6] - 2026-09-08

### Changed

- **Trailing-slash normalization now covers the OCI registry routes too** — `addTrailingSlash` exempted every `/v2/` path, because the OCI Distribution Spec routes were registered without a trailing slash and appending one made them stop matching. Those routes now carry the normalising slash like every other route in DevGuard, so the special case is gone and all requests take one path through the middleware. Image pulls are unaffected: the OCI proxy rebuilds the upstream request path from its route parameters, so the appended slash is never forwarded to docker.io, ghcr.io or quay.io
- Regression coverage for the percent-encoded path fix shipped in v1.13.5 — `ResourceFetchMiddleware` is now tested against an organization slug carrying an encoded `@` (`%40test-org`), and the trailing-slash routing test exercises `/organizations/%40opencode` rather than an unescaped slug

## [v1.13.5] - 2026-09-08

### Fixed

- **Routing of percent-encoded paths** — requests whose path carried a `%xx` escape were not matched against the intended route and fell through to a broader-scoped one, answering `403` or `404`. Echo's `AddTrailingSlash` middleware appends the normalising slash to `URL.Path` only, while echo's router matches on `URL.RawPath` whenever that field is set — which `net/url` does for every escaped path. DevGuard now normalises both fields. Most visibly this made organizations whose slug starts with `@` (the reserved external-entity-provider orgs, e.g. `/api/v1/organizations/%40opencode`) unreachable, returning a 404 in the web UI for logged-in members

## [v1.13.4] - 2026-09-08

### Fixed

- **VEX ingest from an external SBOM URL** — the ingest path was reworked and moved into `scan_service`, fixing a bug where VEX statements attached to externally-hosted SBOMs weren't picked up during scanning
- GitLab CI no longer builds Kratos and PostgreSQL images for `main`, reducing pipeline time

### Changed

- `python-tools` dependencies updated (`uv.lock` now includes `gitpython==3.1.59`)

## [v1.13.3] - 2026-09-02

### Added

- `devguard-maint`'s Helm and Docker deployment releases are now separate commands (`release_helm_chart` / `release_docker_deployment`) instead of one combined release path, each with its own changelog generation
- `verify_digests` now supports `upstream_version`, matching GitLab pipelines the same way GitHub Actions already did, and prints progress while verifying
- Dynamic batch sizing for GORM's DB-wide create/delete-batch operations, replacing the old best-effort batching heuristic
- RHEL vulnerability matching now filters by ecosystem using the `distro` query parameter, and unmatchable RHEL product lines are excluded from purl matching

### Changed

- vulndb bumped to v4.1
- `aiohttp` dependency updated

### Fixed

- **Artifact names containing special characters were stored URL-encoded, making them unreachable** — the write path now normalizes artifact names consistently, `X-Artifact-Name` is normalized on read in the attestation controller too, and a new migration deletes artifacts left unreachable in the database from the old encoding (#2579)
- **Compliance posture and component requirement endpoints failed to look up path-escaped identifiers** — inputs are now path-unescaped before lookup
- Purl matching now also considers the original (non-normalized) version when comparing versions, fixing missed matches (#2941)
- GitHub Actions asset names corrected in the DevGuard scanner workflow

## [v1.13.2] - 2026-08-31

### Fixed

- **Advisory creation failing with a check-constraint error** — hash migration v5 replaced the `vuln_events` constraint without including `security_advisory_id`, so every advisory-created event was rejected (`vuln_events_dependency_vuln_id_or_asset_signature`, SQLSTATE 23514); a new hash migration v6 repairs the constraint on installations that already ran v5
- `devguard-maint`'s Helm release command now updates the `KRATOS_TAG` image variable and includes kratos in its generated changelog entries, matching DevGuard's own Kratos image

## [v1.13.1] - 2026-08-31

### Added

- **Per-branch risk history** — a new endpoint exposes risk history scoped to each branch/asset version instead of only the asset as a whole (#2907)
- **Richer OSV import** — CWE/weakness information and the `withdrawn` state are now imported from and exported to OSV, with new DTO/migration support so the frontend can surface withdrawn vulnerabilities (#2890)
- **Instance-configurable base URL** — external issue provider base URLs (`providerIdToBaseUrl`) are now served through a dedicated instance settings endpoint instead of being hardcoded (#2929)
- External references now support pagination, search and sorting, and include their VEX rule count (#2907)
- Dependency vulnerability and VEX rule signatures are now exposed in DTOs
- Added `publiccode.yml` so DevGuard is listed on openCode (#2919)
- Improved API reference documentation for custom webhooks (#2909)

### Changed

- **VEX rule recommendations reworked** — recommendations are now paginated and deduplicated at the database layer, reads no longer apply an unintended ownership scope, and searching now matches on `cve_scope`/title instead of `cve_id` (#2901)
- DevGuard now runs its own vexed Kratos image, built and published via a dedicated Nix pipeline, instead of the upstream Kratos image (#2916)
- SBOMs are now normalized (via a `jq` filter) before comparison so builds on different machines produce byte-identical output
- CI now caches Go build artifacts and shards integration test execution to reduce pipeline runtime
- The PostgreSQL OCI image now bundles the `tar` binary and no longer enables `fakechroot` (#2928)

### Fixed

- **Duplicate VEX rule recommendations from concurrent sessions** — recommendation generation is now deduplicated per session
- Dependency vulnerability filters now support an `IS NOT NULL` condition
- Webhook types were moved out of the asset controller into their own DTO package, and related asset DTO/transformer/controller code was cleaned up

## [v1.13.0] - 2026-08-24

### Added

- **Per-asset exposure metrics** — the backend now tracks and exposes additional per-asset exposure metrics, and the internet-reachability flag was removed in favor of the richer metric set (#2881)
- **Webhook payloads are now HMAC-signed** — outgoing webhook deliveries carry an HMAC signature so receivers can verify the payload came from DevGuard and wasn't tampered with in transit
- **Dependency proxy file cache rework** — the npm, Go, Python, and OCI dependency firewalls now share a single on-disk file cache implementation with a configurable maximum size in MB, replacing the ad-hoc per-firewall caching logic (#2905)
- Daemon runner now alerts on collection errors and on failures during VEX rule recommendation, and crowdsourced VEX rule matching now only recommends rules that have a CVE scope
- `devguard-maint`'s Helm release command was updated to work with the new Docker-based deployment, and the try-it Docker Compose file was removed in favor of it
- A `now()` function was added to the CEL evaluation environment used for VEX rule expressions
- Vulnerability models gained a "last state change" column, and unused columns were dropped (#2902)

### Changed

- Database connections in the fixed-version daemon are now reused instead of a new connection being opened on every run
- Schema migration version fetching was fixed to report the correct version (#2891)

### Fixed

- **Nil pointer when syncing external entities with matching names** — carried forward fix for `Asset.Same`/`Project.Same` nil dereferences during external entity sync (#2872)
- **Duplicated key error managing artifacts** — saving/updating artifacts no longer fails with a duplicate key error (#2895)
- **Sample SBOM used an outdated CycloneDX version** — the bundled sample SBOM now uses CycloneDX 1.6 (#2900)
- **Empty webhook secrets no longer break signing** — webhooks configured without a secret are now ignored instead of erroring when computing the HMAC signature
- Risk recalculation now records a justification for the change
- Asset DTOs/transformers and the asset controller were fixed and cleaned up (removed redundant `if` statements in favor of a generic helper) as part of the exposure-metrics work

## [v1.12.5] - 2026-08-19

### Added

- **New compliance frameworks** — added support for ISO 27001 Annex A, BSI "Anforderungen zum Risikomanagement", Lieferkettensicherheit, and a Grundschutz++ mapping derived from IT-Grundschutz, each shipped with its own control catalog, seeding, and a mapping service to relate controls across frameworks (#2831)
- **Org/project/asset context in external issue labels** — GitHub, GitLab, and Jira issues created by DevGuard now carry an extra label encoding the organization/project/asset slugs, making it easier to identify where a synced issue originated (#2848)
- Purl matching now uses an in-memory cache for repeated affected-component and malicious-package lookups, cutting redundant database round trips during scanning and the fixed-version daemon (#2819, #2805)

### Changed

- **VEX rule recommendation daemon rewritten for reliability** — the daemon now runs as part of a dedicated asset pipeline, computes recommendations more robustly, and RBAC/hash-migration handling around VEX rules was reworked accordingly (#2865)
- **Fixed-version daemon improvements** — purl comparison logic was reworked to batch affected-component matching and filter before preloading, avoiding database parameter limits on instances with many versions, plus new integration test coverage (#2830)
- **More resilient Kratos session handling** — session lookups now retry on transient Ory Kratos connection failures, and authentication now fails fast on the first verification failure instead of continuing with a bad session (#2867)
- **"Sync all sources" reworked** — the button's scan/VEX-sync logic was refactored into a dedicated VEX rule ingest controller and service, fixing cases where triggering a full sync from the UI didn't actually sync all upstream sources (#2797)
- Malicious-package detection was reworked into its own checker with clearer request handling across the npm, Go, Python, and OCI dependency firewalls (#2805)
- Statistics queries now filter out fake/placeholder components so dependency counts and risk aggregates aren't inflated by them (#2832)
- Compliance controls are now upserted on conflict instead of plain-inserted, and obsolete SCF controls are removed via migration instead of truncating shared tables, avoiding data loss on shared schemas (#2868, #2863)

### Fixed

- **Nil pointer when syncing external entities with matching names** — `Asset.Same` (and the equivalent `Project.Same`) could dereference a nil field when comparing assets/projects during external entity sync; comparisons are now nil-safe (#2872)
- **Organization invitations rejected for existing users** — inviting a user who already had an account elsewhere failed an unnecessary check; the invite flow now correctly recognizes and accepts them (#2869)
- **CSAF report generation failing with zero vulnerabilities** — generating a CSAF report for an advisory with no vulnerabilities no longer errors out (#2860)
- **Advisory CSAF export security fix** — hardened the CSAF controller against an issue surfaced by new advisory integration tests (#2866)
- **Dependency vulnerability query hitting the database parameter limit** — loading other asset versions' dependency vulnerabilities could exceed Postgres's parameter limit on assets with many versions; the query is now chunked (#2861)
- **Webhook `createdAt` reset on update** — updating a webhook integration no longer overwrites its original creation timestamp (#2854)
- **Broken links in GitLab issue markdown** — risk explanation links generated for GitLab issues now render as working links (#2822)
- **Affected component data missing for vulndb-sourced vulnerabilities** — dependency vulnerability DTOs and transformers now populate the affected component correctly (#2824)
- The try-it Docker Compose setup now generates its encryption key without a stray backslash escape that broke key generation on old docker versions (#2851)

## [v1.12.4] - 2026-08-10

### Changed

- **VEX rule recommendation daemon now batches over open vulnerabilities** — instead of loading every open vulnerability into memory at once, the daemon streams them in batches of 10,000, fetching upstream rules and computing/saving recommendations per batch, reducing peak memory usage on large instances
- Updated Go and Go module dependencies, and bumped `gitpython` to 3.1.58

### Fixed

- **Dependency proxy failing on paths with a trailing slash** — the npm dependency firewall's package path parser now trims a trailing slash before parsing, fixing requests that previously failed to resolve the correct package

## [v1.12.3] - 2026-08-05

### Fixed

- **Duplicated affected packages on advisory drafts** (#2779) — saving an advisory draft repeatedly no longer duplicates its affected packages; updates now go through `Association.Replace` plus an orphan cleanup instead of a plain association save, so packages removed from the draft are actually deleted rather than left behind
- **VEX rule application no longer skips open vulnerabilities** — a `DISTINCT ON (cve_id, vulnerability_path)` clause used when loading open vulnerabilities for VEX rule matching silently dropped vulns that shared a CVE/path pair, so applying a VEX rule didn't close all of the vulnerabilities it should have; the query now returns every open vuln
- **Duplicate VEX rule recommendations** — recommendations for the same rule (upstream or crowdsourced) returned more than once when multiple matches existed for a vulnerability; results are now deduplicated by rule identity before being returned
- **Artifact upload producing an incomplete dependency graph** — the root component's dependency edges were wired to the artifact node instead of the SBOM's info-source node, and an `@artifact` suffix appended to some SBOM origins wasn't stripped when resolving the information source, both of which could corrupt the normalized SBOM graph for an uploaded artifact
- Dependency vulnerabilities are now sorted by the correct table column when ordering by `max_risk` or `max_cvss` (the field name collided with a joined table), and child dependency vulns are sorted by the same field as their parent package instead of always falling back to risk
- Mechanical justification is now included in generated OpenVEX statements, and only the first matching VEX statement is used when resolving a vulnerability's justification instead of the last one found

## [v1.12.2] - 2026-08-04

### Changed

- **Custom golang-migrate implementation** — migrations now run through a custom runner able to roll back multiple migrations at once, with the schema search path correctly reset to `public` afterward
- Upstream VEX rule identity now also hashes mechanical justification, justification, title, and VEX source, so content-identical rules from different sources dedupe correctly; deduplication now happens once at fetch time in the GitHub VEX daemon instead of on every staging insert

### Fixed

- **Cross-branch VEX export no longer overrides a branch's own vulnerability state** — a vulnerability marked false positive (or otherwise explicitly assessed) on one branch was silently reported as fixed in that branch's exported VEX whenever the same CVE/component happened to be fixed on the default branch; each branch's own state is now authoritative
- **`vulndb import` duplicate-key failure on `upstream_vex_rules`** — fixed a data race in the gob-streaming importer where a reused buffer was handed to a concurrent consumer goroutine while still being overwritten by the next batch, corrupting rows into duplicates and aborting the import with a `upstream_vex_rules_pkey` violation
- **Dependency statistics overview** — risk aggregation's day-boundary calculation now normalizes to UTC before truncating to day, fixing incorrect statistics near timezone edges
- `docker-compose-try-it.yaml` now documents the required `DEVGUARD_API_URL_PUBLIC_INTERNET` environment variable

## [v1.12.1] - 2026-08-02

### Fixed

- Fixed issue in migration file if duplicate rows exist in `external_references` table, which would cause the migration to fail when dropping the `asset_version_name` column and enforcing the new composite primary key on `(asset_id, url)`. The migration now deduplicates rows before adding the primary key constraint.

## [v1.12.0] - 2026-08-02

Thanks to @eliashaeussler for their first contribution to DevGuard! 🎉

### Added

- **Crowdsourced VEX rule recommendations** — VEX rules are now expressed as CEL expressions and matched via a new `vexrules` engine; a daemon periodically computes, for every open vulnerability, either a matching upstream VEX rule or a crowdsourced recommendation voted on across other organizations' rules for the same package, exposed through new asset/asset-version recommendation endpoints
- **Upstream VEX source ingestion** — DevGuard now ingests VEX/CSAF documents from external upstream sources (OpenVEX and CSAF formats) into a dedicated `upstream_vex_rules` table, feeding the recommendation engine above
- **Priority recommendations within your own organization** — when a matching VEX rule already exists on another asset within the same organization, it's now surfaced ahead of cross-organization crowdsourced recommendations
- Alerting is now sent (via `monitoring.Alert`) whenever a request to Kratos fails with a 5xx or is unreachable, instead of the failure being silently swallowed

### Changed

- **Organization member list caching** — fetching an organization's members (RBAC + Kratos identities + third-party integrations) is now served from a stale-while-revalidate cache instead of re-fetching on every request; the cache is explicitly invalidated whenever membership changes (invite accepted, member removed, role changed)
- VEX rule matching was migrated from raw path-pattern comparison to compiled CEL expressions, with compiled expressions cached to avoid recompiling on every evaluation
- Batching was added across VEX rule application and crowdsourced recommendation calculation to significantly reduce the number of database round-trips for large scans
- Added `vex_rule_id`, `lower(cve_id)`, and asset/state composite indexes to speed up recommendation calculation and vuln-event/CVE lookups

### Fixed

- **SARIF export** — now only includes open first-party vulnerabilities, instead of also exporting closed or third-party ones
- **VulnEvent spam** — fixed an issue causing duplicate/excessive vuln events to be created
- **VEX rule state sync** — `newState` is now kept in sync with vulnerability states updated by VEX rule application; VEX rules are matched correctly across branches and correctly reverted when deleted, even under replay
- **Organization overview "no data" bug** (#2665) and a project-slug bug affecting the top-assets view (thanks @eliashaeussler!)
- **`vex_rule_recommendations` foreign key violation** — a recommendation is either an upstream-rule match or a crowdsourced match against an existing local rule, never both; the schema now allows either FK column to be null instead of requiring both, and the crowdsourced code path was assigning its rule ID to the wrong column
- **SBOM external-reference URLs** — the version segment is now slugified (matching `devguard-scanner slug`) before being embedded in the SBOM's external-reference URL, so branch/tag names containing `/` or other unsafe characters no longer produce a broken URL
- Fixed several SAST findings and linting issues

## [v1.11.0] - 2026-07-24

### Added

- **EUVD/KEV integration** — the devguard vulnerability database now fetches and imports EUVD (European Union Vulnerability Database) data, including known-exploited-vulnerability (KEV) information, which now feeds into risk score calculation alongside the existing CISA KEV catalog; EUVD aliases are resolved to their downstream CVE equivalents before being written to `cve_relationships`, and export/import now carries EUVD information end to end
- **BSI and Netherlands CSAF sync** — the devguard vulnerability database now also syncs CSAF advisories published by Germany's BSI (CERT-Bund) and the Dutch NCSC
- **Related CVE information on vulnerability endpoints** — the dependency vuln and vulnerability database fetching endpoints now also return related advisories alongside the vulnerability itself
- **Project access tokens** — access tokens are now split into personal and project-scoped tokens, with permission checks enforced per org/project/asset token via casbin RBAC
- **`iac` scan auto-detection** — the scanner now auto-detects whether the scan target is a file or a directory instead of always scanning as a directory
- **Frontmatter in generated scanner docs** — `devguard-maint docs` now adds frontmatter to the generated markdown reference pages

### Changed

- **Scanner keyring prompts** — reduced the number of password prompts when requesting credentials from the OS keyring during `auth`

### Fixed

- **Owner role naming** — reverted an unintended rename of the owner role
- **`devguard-maint release devguard`** — now runs `make docs` before tagging and fails the release if it errors; regenerated docs (backend `docs/` and the copied scanner reference in `devguard-documentation`) are automatically committed and pushed instead of blocking the release
- Fixed a Swagger annotation bug where `ExternalReferenceDTO`/`CreateExternalReferenceRequest` were missing their `dtos.` package qualifier, breaking `make docs`

## [v1.10.3] - 2026-07-21

### Changed

- **SCA result table** — vulnerabilities are now sorted by CVSS score (descending) within each library, and the library column no longer breaks row merging when only some of its vulnerabilities exceed the fail-on threshold

### Fixed

- **Affected components with no version constraints** (#5829) — `CheckVersion` now treats a component with no introduced/fixed/exact version as matching any looked-up version, instead of erroring out
- **`purl-inspect`** — the PURL is now percent-encoded before being sent to the API, so qualifiers (e.g. `?arch=amd64`) are no longer dropped or misparsed as an HTTP query string
- **`purl-inspect` affected components table** — the CVEs column is now wrapped at a fixed width instead of stretching the table across the full terminal width

## [v1.10.2] - 2026-07-20

- Just linter fixes

## [v1.10.1] - 2026-07-20

### Changed

- **Compliance posture permissions** — changing an organization's compliance posture is now restricted to org admins, instead of any org member

### Fixed

- **`devguard-maint release helm-chart`** — no longer fails when `docker-compose-try-it.yaml` is already up to date (previously tried to commit an empty diff and aborted); the command now regenerates the Helm chart's `values.yaml`/`Chart.yaml`/`questions.yaml` via `devguard-helm-chart/schema`'s `bun run generate` instead of hand-rolled regex edits, and also verifies a matching `devguard-ci-components` release exists before proceeding

## [v1.10.0] - 2026-07-20

Thanks to @nicksan222 for their first contribution to DevGuard! 🎉

### Added

- **Compliance posture** — a new compliance module tracking framework controls and posture per project/org, seeded from the Grundschutz++ and Secure Controls Framework (SCF) catalogs, with a new API (`compliance_posture_controller`) and OSCAL/CSAF-based control mappings
- **OSCAL component support** — compliance components can now be ingested from an OSCAL component definition (with a Grundschutz control mapping), stored, and queried per project, including filtering for vulnerabilities that are solvable via a given component
- **Evidence links in OSCAL export** — the OSCAL/compliance posture export now includes evidence links back to the originating findings
- **Advisory tab (first approach)** — a new advisory feature backed by its own model, repository, state machine, and CSAF-driven service, exposed through a dedicated advisory API and router
- **Faster SCA scanning** — `devguard-scanner sca` can now use an embedded Trivy source DB for faster scans
- **Component reparenting in SBOMs** — root components' direct children are now reparented under the detected artifact name during SBOM normalization, improving dependency tree accuracy for SARIF/SCA scans

### Changed

- **Database health check** — the health check endpoint now fails when the PostgreSQL pub/sub listener disconnects, instead of reporting healthy while broker notifications are silently lost ([#2589](https://github.com/l3montree-dev/devguard/issues/2589))
- Compliance migrations renamed/reordered for consistent ordering after the compliance posture and OSCAL components features landed side by side

### Fixed

- **Vulnerability report PDF generation (opencode template)** — added the missing highlighting-macros include to the opencode LaTeX template, fixing PDF generation for that report style

## [v1.9.3] - 2026-07-15

### Added

- **GitHub issue reconciliation** — DevGuard now closes stray GitHub issues that carry the `devguard` label but no longer correspond to a tracked vulnerability for the asset, mirroring the reconciliation already available for other providers

### Changed

- **Unified "not connected" handling** — GitHub, GitLab, and Jira integrations now share a single `commonint.ErrNotConnected` error instead of each defining their own, so the asset pipeline can swallow the error consistently across providers; Jira sync errors are now also swallowed when the integration is not connected
- `licenses` command moved from `devguard-cli` to `devguard-maint`
- Added highlighting-macros include to the vulnerability report LaTeX template, fixing PDF generation (https://github.com/l3montree-dev/devguard/issues/2120)

### Fixed

- **GitHub issue comparison** — corrected the logic used to compare tracked vulnerabilities against existing GitHub issues

## [v1.9.2] - 2026-07-14

### Fixed

- **Ory Kratos connectivity** — the Ory API client now uses its own dedicated HTTP client instead of the shared egress client, working around the new egress SSRF protections blocking the configured Ory domain in some deployments

### Changed

- Removed now-redundant per-integration rate limiters in the GitLab client factory and the open-source-insights service, since outgoing requests are already rate-limited per host by the shared egress client
- Refreshed the dependency license manifest (`licenses.json`)

## [v1.9.1] - 2026-07-14

(Multiple security fixes. Information on the vulnerabilities will be added later.)

## [v1.9.0] - 2026-07-14

Thanks to @domzoric for their first contribution to DevGuard! 🎉

### Added

- **SBOM enrichment & Nix build SBOMs** — major overhaul of SBOM generation: implements a `sboms` directory standard, extracts SBOMs from OCI image tar files, and enriches generated SBOMs with external references; Nix-built images now produce a corrected, self-describing SBOM during OCI image builds
- **CSAF VEX ingestion** — a new CSAF VEX report endpoint per artifact is used to ingest VEX statements during SBOM generation, and dependency vulnerability scans now ingest VEXes automatically
- **Invitation revocation & expiry** — organisation invitations can now be revoked and carry an expiry date/time, surfaced through new DTOs and returned to the frontend
- **Bulk selection for code risk (web)** — added multi-select support for bulk-updating code risk findings
- **Artifact-scoped badge route** — the authenticated badge endpoint is now also exposed per artifact (`.../refs/:assetVersionSlug/artifacts/:artifactName/badges/:badge/`), matching the scoping already available on the public share router, so the badge preview reflects the selected branch/tag/artifact ([#2198](https://github.com/l3montree-dev/devguard/issues/2198))
- **`--print-token` flag** — `devguard-scanner auth` can now print the resolved token for debugging
- **Flag passthrough for `devguard-scanner`** — arbitrary flags can now be forwarded to the underlying scanner using a double dash (`--`)
- **`--path` argument for SCA** — the SCA scan command now accepts a path argument to scan a specific directory

### Changed

- **SBOM artifact strategy** — when multiple SBOMs are supplied for the same artifact, the last one now wins instead of merging, simplifying re-scan semantics
- **Asset name normalization** — asset names are now normalized consistently, fixing links that previously pointed to the wrong URL
- **Unresolved component warnings** — components are now checked transitively for versioned children before being reported as unresolved
- **GitHub label handling** — labels are deduplicated (can occur after truncation) and truncated to GitHub's 50-character limit
- **Risk threshold calculation** — fixed an inverted open/closed condition when evaluating risk thresholds
- **Dependency updates** — Go, Python (including a `soupsieve` patch to 2.8.4, and `pyjwt` to 2.13.0), and `oras-go` (to v2.6.1) dependencies updated; Ory Kratos updated to v26.2.0; Trivy updated

### Fixed

- **VEX rule SQL error** — fixed a broken SQL query in VEX rule handling
- **Exploits table truncation** — the exploits table is now truncated correctly on reset, and an obsolete foreign key drop was removed
- **Attestation map** — fixed an issue in the attestation output map, with added unit test coverage
- **Result printing link** — fixed a broken link shown when printing scan results
- **Quick fixes** — corrected an issue in the quick-fix flow
- **CI hardening** — removed a code-scanning pin, pinned the release action and `cache-nix` action, and fixed a hardcoded API URL used in CI

## [v1.8.0] - 2026-07-01

### Added

- **Automatic ownership scoping** — GORM repositories now enforce ownership/tenant scoping automatically at the query layer, closing off a class of cross-tenant data leakage (BOLA) that previously relied on each repository remembering to filter manually; covered by a new `semgrep` rule set and repository-level tests
- **Dynamic external project handling** — new endpoints and routing to create, list, and delete projects/assets backed by external providers, including a project tree transformer, release population on project creation, and e2e coverage
- **`devguard-maint release k8s-integration`** — new subcommand to tag and push the `devguard-k8s-image-inventory` repo, following the same changelog-verification and signed-tag flow as the other release commands

### Changed

- **Instance settings cache** — settings updates now synchronize the in-memory cache immediately (with proper mutex protection), avoiding a window where stale settings could be served after an update

### Fixed

- **In-toto path traversal / zip-slip** — the in-toto controller and service now validate link file paths, preventing path traversal and zip-slip when processing in-toto attestations
- **CI/IaC hardening** — CI pipeline no longer swallows code-scanning failures, Checkov IaC findings addressed, and a previously dropped Semgrep severity rule was restored

## [v1.7.3] - 2026-06-23

### Added

- **Telemetry on startup** — DevGuard now sends anonymous telemetry to the instance's configured Umami endpoint when starting up; runs in a background goroutine so it does not block the HTTP server; respects an opt-out env var and logs a info message when disabled

### Changed

- **Semgrep output** — Semgrep scanner output is now logged at `WARN` level instead of `DEBUG`, making SAST scan issues easier to spot in production logs

### Fixed

- **GitLab issue creation** — the GitLab integration now returns the created issue even when the follow-up comment creation fails, preventing a silent no-op when the comment endpoint errors

## [v1.7.2] - 2026-06-23

### Added

- **`devguard-maint` CLI** — new Go-based maintenance tool under `cmd/devguard-maint` replacing the old shell release scripts; provides `release devguard`, `release web`, `release helm-chart`, `release ci-components`, and `docs` subcommands with changelog-entry verification, automatic version detection, and signed tag support
- **Versioning documentation** — `VERSIONING.md` added to the repo root explaining the shared-minor-version strategy across all DevGuard components; compatibility guarantees and a component table are also surfaced in the installation docs and release bodies

### Fixed

- **CI release pipeline** — `devguard-scanner.yaml` now correctly extracts the minor version for release notes and marks `-rc`/`-alpha`/`-beta` tags as GitHub prereleases; `devguard-cli` binary is included in the release artifacts

## [v1.7.1] - 2026-06-22

### Changed

- **Go modernization** — codebase updated with `gopls/modernize` to use current Go idioms (e.g. `min`/`max` builtins, loop variable capture, slice/map literals); no behaviour changes
- **Ticket creation logging** — GitHub, GitLab, and Jira integrations now log when ticket creation is skipped or triggered, making dry-run and live pipeline debugging easier
- **CSAF controller cleanup** — removed unnecessary pointer indirection (`Ptr` calls) in `csaf_controller.go` and `csaf_service.go`; safe nil-dereference via `utils.SafeDereference` in the dry-run integration

## [v1.7.0] - 2026-06-19

### Added

- **Instance admin dashboard** — the instance-wide admin area introduced in v1.6.1 is now functional: the actions are wired to their backend endpoints, an "Organisation Creation" toggle gates whether users may create organisations, and the dashboard surfaces instance settings, technical info, and daemon triggers. Admin requests are signed in the browser using an in-memory signing key, and the admin session now expires after a configurable timeout
- **`decrypt` CLI command** — counterpart to the existing `encrypt` commands, decrypts secrets for inspection/debugging
- **Daemon asset-pipeline dry-run** — a `--dry-run` flag on the daemon asset pipeline runs the full pipeline without persisting results or firing integrations (new in-memory dry-run integration), simplifying debugging of GitHub/GitLab/Jira ticket flows

### Changed

- **RBAC rule cleanup on deletion** — deleting an organisation, project, or asset now cascades to remove its Casbin RBAC rules instead of leaving them orphaned; a migration cleans up rules orphaned by previous deletions. Org creation also returns a more expressive error on failure
- **SAST scanning** — SAST suppressions are stripped before upload, scanner config discovery was improved, and Semgrep debug output was added; the project Semgrep config moved to `.semgrep.yml`
- **SSE streaming (web)** — the admin daemon-trigger streaming was refactored into a reusable `src/lib/sse.ts` helper; signed request bodies are now enforced as strings and SSE CRLF line endings are handled correctly
- **CI / e2e tooling** — pipelines migrated from `devguard-action` to the reusable `devguard-ci-component`; Playwright e2e suite reworked with a dedicated auth setup and updated Playwright/Ory versions

### Fixed

- **Scan v2 authorization** ([#2163](https://github.com/l3montree-dev/devguard/issues/2163)) — authenticated `/api/v2/scan` and `/api/v2/sarif-scan` endpoints now require only `read` on the asset (down from `update`) and reject public requests; fixes a 500/authorization regression for CI scans
- **Panic in `getBestDescription`** — guards against a nil-pointer panic when a SARIF reporting descriptor lacks description fields
- **Missing SARIF URI** — the unauthenticated SARIF scan path no longer drops the result URI in the generated SARIF
- **Config file editor (web)** — config-file editor filenames now match what the scanner expects
- **Dashboard stats (web)** — instance dashboard statistics are rounded to two decimals; dashboard loading/error states and a login-domain warning were corrected

## [v1.6.1] - 2026-06-17

### Added

- **pprof basic auth** — profiling endpoints (`/debug/pprof`) are now protected by HTTP Basic Auth when the `PPROF_PASSWORD` environment variable is set; the Helm chart auto-generates and persists the password as a Kubernetes secret; the password is logged on startup
- **Instance admin dashboard** (unfinished) — new `/admin` routes exposing instance-wide statistics (top CVEs, top components, malicious packages, average open risks, most vulnerable projects); asymmetric-key-based admin authentication via `devguard-cli gen-admin-key`; admin-scoped RBAC; daemon trigger endpoints with a 5-minute rate limit; separate admin router and controller

### Fixed

- **Goroutine leak in `errGroup`** — a `defer eg.startCollecting()` in `WaitAndCollect` pre-armed a new collector goroutine that was never drained when the `errGroup` was not reused, causing goroutines to accumulate unboundedly; fixed with a lazy re-arm via a `needsReset` flag checked in `Go`

### Changed

- **HTTP client hygiene** — all outgoing HTTP clients now use `utils.EgressTransport` (adds `User-Agent` and OpenTelemetry trace propagation) and carry explicit timeouts; `http.NewRequestWithContext` is used throughout; enforced via three new semgrep rules (`http-new-request-without-context`, `http-client-missing-egress-transport`, `http-client-egress-transport-missing-timeout`)
- **Context threading** — `ctx context.Context` propagated through repository and service method signatures that were missing it; repository methods consistently carry `tx *gorm.DB` as a second parameter

## [v1.6.0] - 2026-06-16

### Added

- **App-side encryption** — integration secrets (GitLab, Jira, webhook tokens) are now encrypted at rest using AES-GCM with an operator-provided key; a `devguard encrypt migrate` CLI command re-encrypts existing plaintext secrets (offline only), and a `devguard encrypt rotate` command swaps to a new key without service downtime; the `--key` flag on the migrate command allows seeding the key file on first-time setup
- **PAT expiry dates** — Personal Access Tokens now carry a mandatory expiry date (default 365 days); expiry is enforced at authentication time
- **Bearer token auth for scanner** — the scanner now accepts symmetric bearer tokens (PATs) in addition to session cookies; a new `devguard-scanner auth` command stores the token in the system keyring with a local-file fallback
- **Scan v2 endpoints** — new `/scan/v2` API routes return VEX and SARIF directly in a single response; v1 scan endpoints are marked deprecated in Swagger docs; scanner CLI updated to invoke v2 by default
- **Unauthenticated SARIF upload endpoint** — CI pipelines can push SARIF results without a session token; directory scan mode added for secret scanning
- **Scanner `--noWrite` flag** — scanner runs without persisting results (dry-run mode)
- **VulnDB relationship data** — `/vulndb` endpoints now include related CVE/GHSA relationships in responses
- **Golang license case-insensitive fallback** — Go module license resolution retries with a `v`-prefixed version when the bare version returns no result

### Changed

- **Dependency path in integration tickets** — GitHub, GitLab, and Jira tickets now render the component dependency tree directly from the stored `vulnerability_path` field ([#2144](https://github.com/l3montree-dev/devguard/issues/2144)) instead of re-querying the component graph on every ticket update, removing a database round-trip per ticket operation
- **RBAC mutex** — Casbin enforcer uses `RLock` for read operations instead of a full write-lock, reducing contention under concurrent requests
- **SCA scanner output** — terminal print output improved; VEX documents now include CVE description, corrected source link, vulnerability path, and `directDependencyFixedVersion`
- All Go dependencies updated; Go toolchain bumped to v1.26.3

### Fixed

- Reauthorization errors now return HTTP 403 with a specific `reauthorize` error code so clients can distinguish token expiry from other auth failures
- Missing avatar URLs in sub-project and asset list queries
- Pull request finding edge case that could miss findings in certain repository states

## [v1.5.1] - 2026-05-28

### Fixed

- Hash migration v4 no longer re-runs on every startup — the config version was not persisted after the full vulndb re-import, causing it to trigger again on each restart

## [v1.5.0] - 2026-05-28

### Added

- Packagist integration — DevGuard now queries Packagist to enrich PHP package metadata and licensing information
- Single artifact sync endpoint re-added — the per-artifact sync endpoint was restored along with a missing trailing slash in the Swagger docs
- QuickFix direct dependency support — an `if` statement guard ensures the quickfix path applies correctly to direct dependencies
- Programmatic CI support — DevGuard CI workflows now use reusable `devguard-ci-components` / `github-v1` workflow references

### Changed

- Component dependencies table overhauled — composite primary key replaces the surrogate `id` column; obsolete indexes and columns removed; SBOM graph normalisation updated accordingly
- All dependencies updated; reusable GitHub Actions workflow references updated to `github-v1`
- Content-Length header is now forwarded through the OCI proxy

### Fixed

- License risks not being closed correctly; Packagist DTO parsing fixed
- Open source insight service: incorrect variable declaration in `getVersion` default case
- Go license version prefix — versions without the `v` prefix are now retried with it
- VulnDB: `lastAffected` ranges in OSV transformation were not respected
- Migration retry — opens a new connection pool after closing the migrator to avoid `sql: database is closed` errors
- Maven vulnerability fixed-version resolution
- Sitemap `listIDsByCreationDate` endpoint column mismatch

### Web

#### Added

- Theme toggler — light/dark mode toggle on sign-in and sign-up pages
- Star/GitHub banner
- CVSS badge shown in risk handling view (users were confused by the absence of CVSS highlighting)
- Guided tour hints — contextual hints added to existing first-access tours

#### Changed

- QuickFix: fallback to direct dependency removed (handled in backend); hidden when there are too many paths
- Risk badge reworked
- `RiskGroup`: "across other branches" suffix removed
- Link colours made consistent across components; drawer button link uses `--link` CSS variable
- Code colour fixed to black in light mode

#### Fixed

- Filter button styling
- Link colour inconsistency across the application
- Description/code colour in Markdown component
- Gitleaks config editor now uses TOML format
- Member invitation dialog: improved contextual descriptions and sub-project support
- Package URL qualifiers truncated to prevent display overflow
- Invalid package URLs now return `null` instead of throwing

### Contributors

[@iccccccccccccc](https://github.com/iccccccccccccc) — Go license v-prefix fix, Gitleaks TOML fix; [@resolvicomai](https://github.com/resolvicomai) — truncate PURL qualifiers

## [v1.4.2] - 2026-05-20

### Fixed

- SBOM graph normalization panicked when a component had multiple info-source parents — multi-parent cases are now handled
- Cascade delete for `github_app_installations` and `artifact_license_risks` — installations and license risks are removed when their parent records are deleted (migration uses the correct `license_risk_id` column name)
- **Web:** PDF download path; autosetup loading state on failure

### Added

- `DisablePublicRequest` middleware to enforce the public-request toggle at the route level, with router tests verifying it is applied to the intended endpoints

### Contributors (Web)

[@seb-kw](https://github.com/seb-kw); external: [@resolvicomai](https://github.com/resolvicomai) (Mauro Marques Filho) — autosetup fix

## [v1.4.1] - 2026-05-19

### Fixed

- Nil pointer dereference in `asset_version_service`
#### API
- Nil pointer dereference in `asset_version_service`

#### Web
- last-active-org redirect: SSR hydration mismatch
- localStorage placeholder-org guards, session update on org registration
- streaming-chunk buffering for newline-delimited JSON parsing
- SBOM/SARIF order in the own-scanner upload flow


### Changed

- **Web:** CVE marked optional on vulnerability views (matches backend foreign-key removal); lightmode severity colors adjusted for contrast

### Contributors (Web)

[@timbastin](https://github.com/timbastin), [@refoo0](https://github.com/refoo0), [@juliankepka](https://github.com/juliankepka)

## [v1.4.0] - 2026-05-19

### Added

- VulnDB v2 — Complete rewrite of the vulnerability database pipeline. The published VulnDB image is now distributed as a single streaming bundle of gob-encoded, Zstandard-compressed datasets (CVEs, affected components, CVE relationships, EPSS, CISA KEV, exploits, and malicious packages), replacing the previous model of fetching multiple data sources at runtime. In addition, every table is checksummed during the GitHub Actions build process, and the resulting artifact embeds metadata containing these checksums. After both quick-diff and full streaming imports, integrity is verified by ensuring the imported state matches the original build output using Merkle-tree-based validation.
- Quick-diff incremental updates — VulnDB clients apply only the rows that changed since the last sync via a stage-table EXCEPT-based diff, with a streaming fallback if quick-diff fails and a monitoring alert when it does
- Streaming imports — Streaming transformers pipe gob files into PostgreSQL using buffered channels and bulk inserts; staging tables are flushed once per stream; index rebuild is triggered if the local vulndb is older than 7 days
- Embedded vulndb cosign public key — The cosign pubkey used to verify the vulndb image is embedded in the DevGuard binary; content-hash columns added to malicious packages and exploits for integrity verification
- Crowdsourced VEX — Recommendation algorithm with project-based recommendations, vote keying, VEX rules included in recommendation output, and matching DTOs
- Deep search — Search endpoint that returns projects together with their subprojects and assets in a single query
- Admin instance settings — Endpoint and middleware to read and update instance-level settings; `DISABLE_ORG_CREATION` config option for single-organization deployments
- OCI proxy hardening — SSRF protection for the public OCI dependency proxy; path-parameter validation; GitLab registry support;
- User-agent propagation — User agent threaded through controllers, services, and integrations (events, license decisions, Jira); `user_agent` column on the events table; MCP-server `CreateEvent` calls are tagged accordingly
- Fixable CVSS counts in risk statistics; risk calculation uses the highest risk per CVE/PURL pair. This builds upon the QuickFix Algoritm (https://docs.devguard.org/explanations/supply-chain-security/transitive-vulnerability-path-analysis/)
- Daemon pipeline timeout raised to 2 hours to surface stuck imports instead of blocking the queue
- Integration tests for scoped SBOM scans with artifact-specific vulnerabilities
- OpenTelemetry spans on vulndb `ImportRC` and `checkIfTokenIsValid`, including retry attributes
- Dedicated health-check database connection; db-stats logging on failing health checks

### Changed

- VulnDB export now writes a single zip of gob files with deterministic ordering and timestamp consistency between OSV CSV and stored records; checksum is computed after import and the `modified_id.csv` file is mirrored on fetch
- VulnDB import: parallel work and on-the-fly table truncation; only reachable CVEs are stored; CISA KEV and EPSS enrichment is deterministic and applied directly (no relationship expansion); tie-breaker added for CISA KEV import
- `cves` table — surrogate ID column added; primary key on the old text column dropped; CISA and EPSS values are part of the table checksum
- CVE references on `dependency_vulns` and `vex_rules` are now nullable, allowing rows to survive a CVE wipe
- `ProjectAssetDTO` field renamed from `type` to `resourceType` (queries updated accordingly)
- Vulnerability state update no longer filters by `deleted_at` when selecting the last event; legacy `fixed`/`reopened` system events from the `system` user are deleted and state is rebuilt
- Down migrations removed — migrations are forward-only
- Dependencies updated; `go-git` bumped to a non-vulnerable version; Python `urllib3` patched to 2.7.0
- Docker Compose `try-it`: corrected image versions, added `tmpfs` mounts for `/run/postgresql`, `uid`/`gid` flags added

### Fixed

- SBOM graph path finding — extends through component parents and respects scope during path resolution; nil check added after the termination-condition change
- Incremental import silently skipping new CVEs with stale modified timestamps
- Partial imports not applying EPSS and CISA KEV data
- Exploits table being wiped via cascade delete — exploits are retained and CVE-affected-components are deleted dynamically with a scoped cleanup job
- Migration hanging; migration connection leakage
- Integrity verification failing because of missing EPSS values
- Quick-diff fallback running on the original (poisoned) transaction; now uses a new transaction
- "Cannot scan NULL to string" error during vulndb import
- Duplicate entries in `failingTables` during integrity validation
- VulnDB queries are case-insensitive
- Wrong HTTP status code on a public endpoint
- Preallocated-slice bug in vulndb export
- Defer rollback bug; orphan CVE entries left in the database after import

### Web

- **Added:** Reactour-based guided tours and help center (org settings + three more flows); DocDrawer component for inline docs; tools dropdown (package inspector, vulnerability database); subgroups + assets shown in one list with active-state search (min. 3 chars); collapsible group headers in the risk assessment feed; AI-applied actions indicated on event messages (uses `userAgent` from backend); crowdsourced VEX display; share VEX/SBOM option in the "Share your…" modal; last active org remembered across sessions; quickfix badges and CVSS quickfix variants; tooltip on recommendations; robots.txt; mobile support page; Umami tracking on help center, tours, and docu
- **Changed:** Glacier theme refined and set as default; CSS consolidated into semantic tokens with new `--grid-line-color`; client-side fetching used for the landing-page tunnel; `devguard-landing-page-tunnel` added; member-invite form cleared after success; copyright year bump; Next.js → 15.5.18, lodash refreshed
- **Fixed:** Welcome modal logo and white-on-white image bug; inner-scrollbar issue replaced by a fully scrollable modal; skeleton loader consistency on org/project lists; VEX modal manual button and column alignment; misc border, spacing, and icon cleanup; help dropdown Umami location

### Contributors

Thanks to everyone who contributed to this release:
[@timbastin](https://github.com/timbastin), [@Hubtrick-Git](https://github.com/Hubtrick-Git), [@Dboy0ZDev](https://github.com/Dboy0ZDev), [@refoo0](https://github.com/refoo0), [@seb-kw](https://github.com/seb-kw), [@juliankepka](https://github.com/juliankepka), [@5byuri](https://github.com/5byuri)

Special thanks to external contributors [@gauravshinde1729](https://github.com/gauravshinde1729) for the OCI proxy SSRF hardening and kill switch, and [@mine-13-zoom](https://github.com/mine-13-zoom) for the admin org-settings endpoint.

## [v1.3.1] - 2026-04-28

### Fixed

- Wrong digest verification — Added trim suffix to correctly parse and compare image digests (oci dependency proxy)
- PostgreSQL exporter tag being updated unintentionally during release
- Go scanner helper binaries — Added `CGO_ENABLED` flag to ensure static binaries

### Changed

- Release scripts — Added confirmation message before applying changes; files are now auto-staged after confirmation
- Helm chart — `values.yaml` is now included in release script updates

## [v1.3.0] - 2026-04-27

### Added

- **OCI Dependency Proxy** — New proxy for OCI registries with content digest verification, protecting against supply chain attacks
- **Package Rules** — Configurable allow/block patterns for NPM, PyPI, and Go packages; path traversal protection built in
- **Dependency Proxy Secrets** — Per-organization/project secret management for authenticated upstream registries; dedicated ecosystem controllers with independent routing per package manager
- **Renovate Integration** — New recommendation endpoint returning update suggestions scoped to `packageName` and `currentValue`
- Daily fixable vulnerability history now tracked per artifact and exposed via API
- Vulnerabilities are automatically reopened with an event when re-detected in subsequent scans
- Quickfix dashboard statistics: vulnerability distribution added to artifact risk history
- All DevGuard images now built with Nix for fully reproducible, hermetic builds with multi-architecture support (AMD64 + ARM64); Python dependencies (Semgrep, Checkov) built via `uv2nix`
- `DISABLE_TICKET_SYNC` environment variable added

### Fixed

- Webhook retry logic now only retries on 5xx, 408, and 429 responses
- Remote descriptor retrieval in attestation fetching now authenticates correctly
- VEX rules not applying for direct dependencies; `ROOT` wildcard removed
- SARIF upload size limit enforced with nil-pointer guards
- CVSS conversion panics from OSV data removed
- Search query trimming fixed to use whitespace-specific function

### Changed

- Internal vulnerability IDs migrated to 128-bit UUIDs (fully transparent — no API changes)
- Mutex guards added around Casbin enforcer calls to prevent race conditions

### Contributors

Thanks to everyone who contributed to this release:
[@timbastin](https://github.com/timbastin), [@Hubtrick-Git](https://github.com/Hubtrick-Git), [@refoo0](https://github.com/refoo0), [@Dboy0ZDev](https://github.com/Dboy0ZDev), [@seb-kw](https://github.com/seb-kw), [@5byuri](https://github.com/5byuri), [@juliankepka](https://github.com/juliankepka)

Special thanks to the external contributor [@gauravshinde1729](https://github.com/gauravshinde1729) for fixing VEX rules for direct dependencies!

## [v1.2.3] - 2026-04-23

### Fixed

- Remote authentication flow for attestations now works correctly when fetching attestations

## [v1.2.2] - 2026-04-22

### Fixed

- Security vulnerability in middleware implementation (more details will be added later)

## [v1.2.1] - 2026-04-08

### Fixed

- Renaming an asset, project, or organization no longer overwrites its slug — slugs are now immutable after creation, preventing broken URLs and references when a resource is renamed

## [v1.2.0] - 2026-03-30

### Added

- New VEX and SBOM endpoints on asset versions — clients can now retrieve VEX documents and SBOM data directly from asset version routes; the artifact service was updated to collect and surface VEX information alongside SBOM graphs
- `MergeGraph` now tracks removed nodes and edges so callers can detect deletions when merging two SBOM graphs
- Config-file management endpoints for asset, organization, and project controllers — authenticated clients can read and update their DevGuard config files via the API; the scanner gained matching support for writing config files to disk
- RBAC authorization added to the organization overview dashboard endpoint
- Crowdsourced VEX algorithm: calculates a confidence/trust score for VEX justifications based on community signals, using an exponential-decay diminishing function and tie-breaking logic; includes a new CLI command to generate trust scores for organizations and projects
- Quick Fix feature: given a vulnerable PURL, the API resolves recommended fixed versions by querying upstream package registries (NPM, Debian) and walking the dependency tree to find the closest safe version; supports semver constraints and optional dependencies

### Changed

- CSAF HTML index: unified title generation and vulnerability fetching across yearly index pages; events are now chunked together for more coherent report sections; index entries are cached for 12 hours to reduce redundant database queries
- CSAF report title logic and tracking ID generation revised; revision entry ordering corrected; textual summary of revision history entries updated
- NPM fixed-version resolver migrated to full semver parsing and constraint evaluation; no longer writes a `package.json` to disk as a side effect
- Debian package mapping: `packages.xz` parsing memory footprint reduced from ~70 MB to ~9 MB by using a single arena allocation and token-based lookup instead of building a full map
- Vulnerability code snippets exceeding 10 KB are now dropped before storage to prevent excessive database bloat
- Jsonnet user mapper updated to fall back to GitHub login when no explicit name is available
- `isCVE` helper function rewritten to use a regex for stricter CVE-ID validation
- Orphaned record cleanup (`CleanupOrphanedRecordsSQL`) is now managed by a dedicated background daemon, replacing the previous fire-and-forget goroutine

### Fixed

- Nil pointer panic in the Debian package resolver when processing packages without version information; Debian package mapping files removed as they are no longer used
- Double asset-version entries created when processing PURLs with identical coordinates
- Inconsistent product-ID construction in CSAF reports leading to mismatched references
- Incorrect SQL `COALESCE` syntax in statistics queries
- Null values appearing in average-score aggregations
- Total-count query returning incorrect results for vulnerability statistics
- Org risk history endpoint returning stale or incorrect data

## [v1.1.1] - 2026-03-23

### Fixed

- Vulnerability state incorrectly inherited `fixed` status from other branches — `fixed` events from other asset version branches are no longer applied to a vulnerability that is still actively detected on the current branch
- `SaveBatchBestEffort` failed repeatedly after the first PostgreSQL "extended protocol limited to 65535 parameters" error because the transaction was left in an aborted state — savepoints are now used so the transaction remains usable for split-and-retry attempts

## General notes

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The release notes MUST identify every publicly known run-time vulnerability fixed in this release that already had a CVE assignment or similar when the release was created.

You can find the public key for verifying the image and SBOM signatures here: [cosign.pub](https://github.com/l3montree-dev/devguard/blob/main/cosign.pub)

## [v1.1.0] - 2026-03-17

### Security

- No publicly assigned run-time CVE fixes were identified in this release window.

### Added

- Consolidated organization statistics in DevGuard API server, including additional metrics for CVEs, open vulnerabilities, first-party vulnerabilities, component age, ecosystems, and risk history endpoints.
- New tracing and observability capabilities in DevGuard API server and deployment manifests, including OpenTelemetry instrumentation, trace context propagation, Jaeger integration, span metrics, and Helm support for tracing options.
- Scanner and policy capabilities in DevGuard API server and supporting components, including policy loading from URL and additional scanner output metadata.
- DevGuard Helm chart updates for tracing, ServiceMonitor connector endpoint support, and Kyverno policy support for build provenance verification.
- DevGuard CI component enhancements for attestation pipeline orchestration, including improved source attestation flow, job dependency handling, and scanner update to v1.1.0.
- DevGuard Web improvements, including a structured cross-page filter system for risk views, billing URL handling for payment-required flows, dynamic issue tracker URLs, and onboarding/project configuration refinements.

### Changed

- DevGuard API server SQL queries and statistics implementation were refactored for better performance and consistency, including query parallelization, endpoint consolidation, and interface cleanup.
- DevGuard API server security data ingestion changed by removing Debian Security Tracker synchronization and related workflow/import logic.
- DevGuard API server build and runtime stack changed with dependency refreshes, Go upgrade to 1.25.7, and migration from standalone cosign binary usage to library-based signing.
- DevGuard Web remediation-time and dependency/risk UI logic were refactored to align with unified backend endpoints and updated filtering semantics.

### Fixed

- DevGuard API server fixed stack overflow conditions in SBOM processing via node elision and test coverage.
- DevGuard API server fixed transaction commit behavior, tracing context issues across external providers, dependency proxy tracing bugs, and edge cases in remediation-time queries.
- DevGuard API server fixed image tag generation to sanitize slash characters in generated tags.
- DevGuard Helm chart fixed Kyverno policy issues and namespace handling in chart resources.
- DevGuard CI component fixed YAML formatting/syntax issues and corrected attestation job configuration regressions.
- DevGuard Web fixed compliance visibility toggling, CVSS badge image source handling, asset-version deletion flow behavior, and several UI consistency regressions.

## [v1.0.1] - 2025-03-03

### Added

- Unauthenticated scanning: assets can now be scanned without requiring authentication, enabling easier integration into public CI/CD pipelines
- `sbom validate` CLI command to validate CycloneDX SBOMs before uploading
- SBOM reading from stdin in the CLI (`devguard-scanner sbom`)
- Mermaid diagram support for single-node dependency paths in vulnerability reports
- PURL inspect endpoint now returns the associated component project

### Fixed

- IO_URING syscalls blocked by container seccomp profiles — `EIO_BACKEND` is now set to `posix` to avoid kernel-level syscall restrictions in hardened environments
- SBOM upload failed silently when a CycloneDX component had no name — the component's BOM-Ref is now used as a fallback name
- Dashboard URL in VEX reports always pointed to the main artifact instead of the correct artifact version
- GitLab auto-setup overwrote existing `.gitlab-ci.yml` files — the setup now performs a non-destructive YAML merge to preserve existing pipeline configuration
- Empty path to root component in GitLab vulnerability tickets
- Vulnerable components badge counted all dependency paths instead of unique CVE/component combinations, inflating the displayed count
- `merge-sbom` command did not include all root components in the resulting SBOM
- Bug in VulnDB CVE endpoint and package distribution endpoint

### Changed

- GitHub Actions workflows hardened: all action versions are now pinned and permissions follow the principle of least privilege
- Updated Go to 1.25.6, Trivy to v0.69.2, and all Go module dependencies

## [v1.0.0] - 2025-02-20

This is the first stable release of DevGuard. It marks the transition from the `v0.4.x` series and includes major architectural improvements, new scanning capabilities, and a significantly expanded API surface.

### Added

**SBOM & Dependency Graph**
- Complete rewrite of the SBOM dependency model using a graph-based approach — artifacts are now placed directly in the SBOM tree, replacing the former `artifact → component_dependencies` pivot table
- `keepOriginalSbomRootComponent` flag on assets: uploaded SBOMs can preserve their declared root component rather than being re-rooted automatically
- SBOM scoping to info sources: SBOMs can now be filtered and scoped based on their originating information source
- `merge-sbom` CLI command to combine multiple CycloneDX SBOMs into one
- External reference model and controller for managing external references on artifacts

**VEX & Vulnerability Management**
- VEX Rules: persistent rules for marking vulnerabilities as false positives or accepted risks, with path-pattern matching to scope rules to specific dependency paths
- VEX Download endpoint: export VEX documents directly from the API
- Vulnerability paths: full path tracking from the root component to each vulnerable dependency, exposed in all relevant API responses and tickets

**CSAF**
- Full CSAF 2.0 report generation: product tree, relationships, remediations, threat statements, and external URL references
- Dynamic analysis report type added to VEX/CSAF external references

**CI / Scanner**
- `kyverno2sarif` and `sarif2md` conversion utilities for infrastructure-as-code and policy scan results
- Automated attestation generation from the DevGuard scanner (cosign-signed)
- Configurable scanner timeout (`--timeout` flag); default increased to 300 seconds
- `--ignore-upstream-attestations` and `--ignore-external-references` flags for scanner CLI
- Red Hat ecosystem CVEs are now ingested and correlated

**Assets & Projects**
- Archived state for assets and projects from gitlab is preserved in DevGuard, allowing for historical data retention without cluttering active listings
- Pagination for asset and subproject listings with consistent default sort order (by name)
- Dependency proxy with VulnDB integration: proxy package registry requests through DevGuard for real-time vulnerability screening

**Platform**
- Documentation policy check: assets can be evaluated against a documentation standard policy
- Multi-organization RBAC middleware using Casbin v3
- Daemon pipeline: background processing of asset versions is now managed through a structured daemon pipeline
- Sitemap generation API endpoint for public vulnerability data
- Read-only root filesystem support in the DevGuard container image
- Improved API documentation (OpenAPI)

**Badges**
- CVSS badge width now adjusts dynamically based on the score string length
- New route to retrieve CVSS badges without authentication

### Changed

- Dependency injection refactored to use [Uber FX](https://github.com/uber-go/fx), improving modularity and testability
- VEX rule creation no longer emits spurious "detected" events
- License risk lifecycle handling improved; risks are no longer incorrectly copied between artifact versions
- Scanner result output refactored to group and deduplicate dependency vulnerabilities by PURL
- Upgraded Casbin to v3, updated all Go module dependencies

### Fixed

- Risk history being recalculated on every request even when no data changed
- Artifact deletion not cascading to associated dependency vulnerabilities
- Duplicate CVEs and threat elements in CSAF reports
- VEX reports shown under all artifact names instead of the correct one
- Version string appended to artifact name when qualifiers were already present in the PURL
- Components whose BOM-Ref and PURL differ not being found during path resolution
- CVSS query filter not applying correctly
- License risks being incorrectly marked as fixed when the license expression did not change
- GitLab ticket links using un-slugified refs
- Various database constraint and migration errors

[unstable]: https://github.com/l3montree-dev/devguard/compare/v1.4.2...main
[v1.4.2]: https://github.com/l3montree-dev/devguard/compare/v1.4.1...v1.4.2
[v1.4.1]: https://github.com/l3montree-dev/devguard/compare/v1.4.0...v1.4.1
[v1.4.0]: https://github.com/l3montree-dev/devguard/compare/v1.3.1...v1.4.0
[v1.3.1]: https://github.com/l3montree-dev/devguard/compare/v1.3.0...v1.3.1
[v1.3.0]: https://github.com/l3montree-dev/devguard/compare/v1.2.3...v1.3.0
[v1.2.3]: https://github.com/l3montree-dev/devguard/compare/v1.2.2...v1.2.3
[v1.2.2]: https://github.com/l3montree-dev/devguard/compare/v1.2.1...v1.2.2
[v1.2.1]: https://github.com/l3montree-dev/devguard/compare/v1.2.0...v1.2.1
[v1.2.0]: https://github.com/l3montree-dev/devguard/compare/v1.1.1...v1.2.0
[v1.1.1]: https://github.com/l3montree-dev/devguard/compare/v1.1.0...v1.1.1
[v1.1.0]: https://github.com/l3montree-dev/devguard/compare/v1.0.1...v1.1.0
[v1.0.1]: https://github.com/l3montree-dev/devguard/compare/v1.0.0...v1.0.1
[v1.0.0]: https://github.com/l3montree-dev/devguard/compare/v0.4.7...v1.0.0
