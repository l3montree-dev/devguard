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

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/database/repositories"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"
)

// These tests cover the queries of the label dashboard: which artifacts carry the selected labels
// and the statistics computed over them. Everything is counted per artifact.

func TestLabelStatisticsQueries(t *testing.T) {
	db, _, terminate := InitDatabaseContainer("../initdb.sql")
	defer terminate()
	ctx := context.Background()

	// -- structure ---------------------------------------------------------
	// org
	// ├── group (project)        asset A with the artifacts image and binary
	// │   └── sub group           asset B with the artifact service
	// └── other group             asset C with the artifact worker
	org, group, assetA, versionA := CreateOrgProjectAndAssetAssetVersion(db)

	subGroup := models.Project{Name: "Sub Group", Slug: "sub-group", OrganizationID: org.ID, ParentID: &group.ID}
	require.NoError(t, db.Create(&subGroup).Error)
	otherGroup := models.Project{Name: "Other Group", Slug: "other-group", OrganizationID: org.ID}
	require.NoError(t, db.Create(&otherGroup).Error)

	createAsset := func(project models.Project, slug string) (models.Asset, models.AssetVersion) {
		asset := models.Asset{Name: slug, Slug: slug, ProjectID: project.ID}
		require.NoError(t, db.Create(&asset).Error)
		version := models.AssetVersion{Name: "main", Slug: "main", AssetID: asset.ID, DefaultBranch: true, Type: "branch"}
		require.NoError(t, db.Create(&version).Error)
		return asset, version
	}
	assetB, versionB := createAsset(subGroup, "asset-b")
	assetC, versionC := createAsset(otherGroup, "asset-c")

	createArtifact := func(name string, asset models.Asset, version models.AssetVersion) models.Artifact {
		artifact := models.Artifact{ArtifactName: name, AssetVersionID: version.ID, AssetID: asset.ID}
		require.NoError(t, db.Create(&artifact).Error)
		return artifact
	}
	image := createArtifact("image", assetA, versionA)
	binary := createArtifact("binary", assetA, versionA)
	service := createArtifact("service", assetB, versionB)
	worker := createArtifact("worker", assetC, versionC)

	// -- labels ------------------------------------------------------------
	createLabel := func(text string, projectID, assetID *uuid.UUID) models.Label {
		label := models.Label{Label: text, BackgroundColor: "#000000", OrganizationID: org.ID, ProjectID: projectID, AssetID: assetID}
		require.NoError(t, db.Create(&label).Error)
		return label
	}
	prod := createLabel("prod", nil, nil)
	team := createLabel("team", &group.ID, nil)
	createLabel("sub", &subGroup.ID, nil)
	createLabel("asset-a", &group.ID, &assetA.ID)
	prodOfAssetA := models.Label{Label: "prod", BackgroundColor: "#ffffff", OrganizationID: org.ID, ProjectID: &group.ID, AssetID: &assetA.ID}
	require.NoError(t, db.Create(&prodOfAssetA).Error)
	// the contact of the group also counts for the assets of its sub group
	createLabel("contact=ops@example.com", &group.ID, nil)

	labelRepo := repositories.NewLabelRepository(db)
	attach := func(artifact models.Artifact, labels ...models.Label) {
		ids := make([]uuid.UUID, 0, len(labels))
		for _, l := range labels {
			ids = append(ids, l.ID)
		}
		require.NoError(t, labelRepo.CreateLabelAttachmentBatch(ctx, nil, ids, artifact.ID))
	}
	attach(image, prod, team)
	attach(binary, prod)
	attach(service, prod, team)
	attach(worker, prod)

	// -- vulns -------------------------------------------------------------
	for _, cve := range []models.CVE{
		{CVE: "CVE-2026-80001", CVSS: 9.5, DatePublished: time.Now(), DateLastModified: time.Now(), CISAExploitAdd: new(datatypes.Date(time.Now()))},
		{CVE: "CVE-2026-80002", CVSS: 5.0, DatePublished: time.Now(), DateLastModified: time.Now()},
		{CVE: "CVE-2026-80003", CVSS: 7.5, DatePublished: time.Now(), DateLastModified: time.Now()},
	} {
		require.NoError(t, db.Create(&cve).Error)
	}

	createVuln := func(cveID, purl string, state dtos.VulnState, risk float64, componentFixed, directFixed *string) uuid.UUID {
		vuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				AssetVersionID: versionA.ID,
				AssetID:        assetA.ID,
				State:          state,
			},
			AssetVersionName:             versionA.Name,
			CVEID:                        cveID,
			ComponentPurl:                purl,
			RiskAssessment:               &risk,
			VulnerabilityPath:            []string{purl},
			ComponentFixedVersion:        componentFixed,
			DirectDependencyFixedVersion: directFixed,
		}
		require.NoError(t, db.Create(&vuln).Error)
		return vuln.ID
	}
	// critical and known exploited, found in image and binary, fixable by updating the direct dependency
	critical := createVuln("CVE-2026-80001", "pkg:npm/kev@1.0.0", dtos.VulnStateOpen, 9, new("1.0.1"), new("2.0.0"))
	// medium, only in image, a fixed version exists but no direct dependency update
	medium := createVuln("CVE-2026-80002", "pkg:npm/medium@1.0.0", dtos.VulnStateOpen, 5, new("1.2.0"), nil)
	// high, only in image, fixed four days after it was found
	high := createVuln("CVE-2026-80003", "pkg:npm/high@1.0.0", dtos.VulnStateFixed, 7.5, nil, nil)

	link := func(vulnID uuid.UUID, artifacts ...models.Artifact) {
		for _, artifact := range artifacts {
			require.NoError(t, db.Exec("INSERT INTO artifact_dependency_vulns (artifact_id, dependency_vuln_id) VALUES (?, ?)", artifact.ID, vulnID).Error)
		}
	}
	// a fixed vuln is not linked to the artifact anymore
	link(critical, image, binary)
	link(medium, image)

	today := time.Now().UTC().Truncate(24 * time.Hour)
	day := func(i int) time.Time { return today.AddDate(0, 0, i-10) }
	event := func(vulnID uuid.UUID, eventType dtos.VulnEventType, onDay int, artifactID *uuid.UUID) {
		require.NoError(t, db.Create(&models.VulnEvent{
			CreatedAt:        day(onDay).Add(12 * time.Hour),
			Type:             eventType,
			DependencyVulnID: new(vulnID),
			ArtifactID:       artifactID,
			UserID:           "system",
		}).Error)
	}
	event(critical, dtos.EventTypeDetected, 0, nil)
	event(critical, dtos.EventTypeDetectedInArtifact, 0, &image.ID)
	event(critical, dtos.EventTypeDetectedInArtifact, 0, &binary.ID)
	event(medium, dtos.EventTypeDetected, 0, nil)
	event(medium, dtos.EventTypeDetectedInArtifact, 0, &image.ID)
	event(high, dtos.EventTypeDetected, 0, nil)
	event(high, dtos.EventTypeDetectedInArtifact, 0, &image.ID)
	event(high, dtos.EventTypeFixed, 4, nil)
	event(high, dtos.EventTypeFixedInArtifact, 4, &image.ID)

	riskHistoryRepo := repositories.NewArtifactRiskHistoryRepository(db)
	require.NoError(t, riskHistoryRepo.RecalculateForAsset(ctx, nil, assetA.ID))

	// -- sbom of the image -------------------------------------------------
	// image -> pkg:npm/direct -> pkg:golang/deep, deep is a malicious package
	sbomRepo := repositories.NewSBOMRepository(db)
	require.NoError(t, sbomRepo.SaveTree(ctx, nil, sbomFor(t, db, versionA, "image", "sbom:lock.json"), tree(map[string][]string{
		"root-ref":             {"pkg:npm/direct@1.0.0"},
		"pkg:npm/direct@1.0.0": {"pkg:golang/deep@1.0.0"},
	})))

	published := time.Now().Add(-48 * time.Hour)
	require.NoError(t, db.Create(&models.ComponentProject{ProjectKey: "github.com/example/direct", ScoreCardScore: new(6.0)}).Error)
	require.NoError(t, db.Save(&models.Component{ID: "pkg:npm/direct@1.0.0", Published: &published, ComponentProjectKey: new("github.com/example/direct")}).Error)

	maliciousPkg := models.MaliciousPackage{ID: "MAL-0002", Summary: "evil package", Published: time.Now(), Modified: time.Now()}
	require.NoError(t, db.Create(&maliciousPkg).Error)
	require.NoError(t, db.Create(&models.MaliciousAffectedComponent{
		ID:                 "MAL-0002-deep",
		MaliciousPackageID: maliciousPkg.ID,
		PurlWithoutVersion: "pkg:golang/deep",
		Ecosystem:          "golang",
	}).Error)

	artifactRepo := repositories.NewArtifactRepository(db)
	statsRepo := repositories.NewStatisticsRepository(db)

	t.Run("GetArtifactIDsByLabels only returns artifacts which have all labels", func(t *testing.T) {
		find := func(projectID *uuid.UUID, labels ...string) []uuid.UUID {
			ids, err := artifactRepo.GetArtifactIDsByLabels(ctx, nil, org.ID, projectID, nil, labels)
			require.NoError(t, err)
			return ids
		}

		assert.ElementsMatch(t, []uuid.UUID{image.ID, binary.ID, service.ID, worker.ID}, find(nil, "prod"))
		assert.ElementsMatch(t, []uuid.UUID{image.ID, service.ID}, find(nil, "prod", "team"))
		assert.ElementsMatch(t, []uuid.UUID{image.ID, binary.ID, service.ID, worker.ID}, find(nil, "prod", "prod"), "a duplicate label must not hide every artifact")
		assert.Empty(t, find(nil, "unknown"))
		assert.Empty(t, find(nil, "prod", "unknown"))
	})

	t.Run("GetArtifactIDsByLabels with a project includes its sub projects", func(t *testing.T) {
		ids, err := artifactRepo.GetArtifactIDsByLabels(ctx, nil, org.ID, &group.ID, nil, []string{"prod"})
		require.NoError(t, err)
		assert.ElementsMatch(t, []uuid.UUID{image.ID, binary.ID, service.ID}, ids, "the worker of the other group must not show up")

		ids, err = artifactRepo.GetArtifactIDsByLabels(ctx, nil, org.ID, &subGroup.ID, nil, []string{"prod"})
		require.NoError(t, err)
		assert.ElementsMatch(t, []uuid.UUID{service.ID}, ids, "the parent group must not show up in the sub group")
	})

	t.Run("GetArtifactIDsByLabels with an asset only returns the artifacts of that asset", func(t *testing.T) {
		ids, err := artifactRepo.GetArtifactIDsByLabels(ctx, nil, org.ID, &group.ID, &assetA.ID, []string{"prod"})
		require.NoError(t, err)
		assert.ElementsMatch(t, []uuid.UUID{image.ID, binary.ID}, ids)

		ids, err = artifactRepo.GetArtifactIDsByLabels(ctx, nil, org.ID, &group.ID, &assetA.ID, []string{"prod", "team"})
		require.NoError(t, err)
		assert.ElementsMatch(t, []uuid.UUID{image.ID}, ids)

		ids, err = artifactRepo.GetArtifactIDsByLabels(ctx, nil, org.ID, &subGroup.ID, &assetB.ID, []string{"prod"})
		require.NoError(t, err)
		assert.ElementsMatch(t, []uuid.UUID{service.ID}, ids)
	})

	t.Run("GetArtifactIDsByLabels without labels returns every artifact of the scope and nothing outside of it", func(t *testing.T) {
		otherOrg := models.Org{Name: "Other Org", Slug: "other-org"}
		require.NoError(t, db.Create(&otherOrg).Error)
		otherOrgProject := models.Project{Name: "Foreign", Slug: "foreign", OrganizationID: otherOrg.ID}
		require.NoError(t, db.Create(&otherOrgProject).Error)
		foreignAsset, foreignVersion := createAsset(otherOrgProject, "foreign-asset")
		foreign := createArtifact("foreign", foreignAsset, foreignVersion)

		ids, err := artifactRepo.GetArtifactIDsByLabels(ctx, nil, org.ID, nil, nil, nil)
		require.NoError(t, err)
		assert.ElementsMatch(t, []uuid.UUID{image.ID, binary.ID, service.ID, worker.ID}, ids, "the artifact of the other org must not show up")

		ids, err = artifactRepo.GetArtifactIDsByLabels(ctx, nil, org.ID, &group.ID, nil, nil)
		require.NoError(t, err)
		assert.ElementsMatch(t, []uuid.UUID{image.ID, binary.ID, service.ID}, ids, "only the group and its sub groups")

		ids, err = artifactRepo.GetArtifactIDsByLabels(ctx, nil, org.ID, &otherOrgProject.ID, nil, nil)
		require.NoError(t, err)
		assert.Empty(t, ids, "a project of another org must not leak its artifacts")

		ids, err = artifactRepo.GetArtifactIDsByLabels(ctx, nil, otherOrg.ID, nil, nil, nil)
		require.NoError(t, err)
		assert.ElementsMatch(t, []uuid.UUID{foreign.ID}, ids)
	})

	t.Run("SearchImpact groups the matching CVEs and packages", func(t *testing.T) {
		componentRepo := repositories.NewComponentRepository(db)
		groupKeys := func(search string, sort ...shared.SortQuery) []string {
			paged, err := componentRepo.SearchImpact(ctx, nil, []uuid.UUID{image.ID, binary.ID}, shared.PageInfo{Page: 1, PageSize: 10}, search, sort)
			require.NoError(t, err)
			keys := []string{}
			for _, group := range paged.Data {
				keys = append(keys, group.Key)
			}
			return keys
		}

		const matchesCVEsAndPackages = "0"
		assert.Equal(t, []string{"CVE-2026-80001", "CVE-2026-80002", "pkg:golang/deep@1.0.0", "pkg:npm/direct@1.0.0"}, groupKeys(matchesCVEsAndPackages), "by default the highest risk comes first")
		assert.Equal(t, []string{"pkg:npm/direct@1.0.0", "pkg:golang/deep@1.0.0", "CVE-2026-80002", "CVE-2026-80001"}, groupKeys(matchesCVEsAndPackages, shared.SortQuery{Field: "key", Operator: "desc"}))
		assert.Equal(t, []string{"pkg:npm/direct@1.0.0"}, groupKeys("DIRECT"))
		assert.Equal(t, groupKeys(matchesCVEsAndPackages), groupKeys(matchesCVEsAndPackages, shared.SortQuery{Field: "maxRisk; DROP TABLE cves", Operator: "asc"}), "an unknown sort field falls back to the default order")
		assert.Equal(t, []string{"CVE-2026-80002", "CVE-2026-80001", "pkg:golang/deep@1.0.0", "pkg:npm/direct@1.0.0"}, groupKeys(matchesCVEsAndPackages, shared.SortQuery{Field: "maxCvss", Operator: "asc"}), "packages have no CVSS and come last")

		paged, err := componentRepo.SearchImpact(ctx, nil, []uuid.UUID{image.ID, binary.ID}, shared.PageInfo{Page: 1, PageSize: 1}, "CVE-2026-8000", nil)
		require.NoError(t, err)
		assert.Equal(t, int64(2), paged.Total)
		require.Len(t, paged.Data, 1)
		assert.Equal(t, 2, paged.Data[0].Total, "the CVE occurs in image and binary")
		require.NotNil(t, paged.Data[0].MaxCVSS)
		assert.InDelta(t, 9.5, *paged.Data[0].MaxCVSS, 0.001)
	})

	t.Run("SearchImpact and GetImpactTreeLevel without artifacts return empty pages", func(t *testing.T) {
		componentRepo := repositories.NewComponentRepository(db)
		groups, err := componentRepo.SearchImpact(ctx, nil, nil, shared.PageInfo{Page: 1, PageSize: 10}, "", nil)
		require.NoError(t, err)
		assert.Equal(t, int64(0), groups.Total)
		assert.Empty(t, groups.Data)

		for _, key := range []string{"CVE-2026-80001", "pkg:npm/direct@1.0.0"} {
			artifacts, err := componentRepo.GetImpactTreeLevel(ctx, nil, nil, key, nil, shared.PageInfo{Page: 1, PageSize: 10}, nil)
			require.NoError(t, err)
			assert.Equal(t, int64(0), artifacts.Total)
			assert.Empty(t, artifacts.Data)
		}
	})

	t.Run("GetImpactTreeLevel lists only the projects and assets a CVE or package occurs in", func(t *testing.T) {
		componentRepo := repositories.NewComponentRepository(db)
		artifactIDs := []uuid.UUID{image.ID, binary.ID, service.ID, worker.ID}
		page := shared.PageInfo{Page: 1, PageSize: 10}
		for _, key := range []string{"CVE-2026-80001", "pkg:npm/direct@1.0.0"} {
			roots, err := componentRepo.GetImpactTreeLevel(ctx, nil, artifactIDs, key, nil, page, nil)
			require.NoError(t, err)
			require.Len(t, roots.Data, 1)
			assert.Equal(t, group.ID, roots.Data[0].ID)
			assert.Equal(t, "contact=ops@example.com", *roots.Data[0].Contact)

			children, err := componentRepo.GetImpactTreeLevel(ctx, nil, artifactIDs, key, &group.ID, page, nil)
			require.NoError(t, err)
			require.Len(t, children.Data, 1)
			assert.Equal(t, assetA.ID, children.Data[0].ID)
			assert.Equal(t, dtos.ProjectTreeNodeTypeAsset, children.Data[0].Type)
			assert.Equal(t, "contact=ops@example.com", *children.Data[0].Contact)
		}
	})

	t.Run("GetImpactAssetVersions groups the occurrences of a CVE or package by asset version", func(t *testing.T) {
		componentRepo := repositories.NewComponentRepository(db)
		assetPath := group.Slug + "/" + assetA.Slug
		page := shared.PageInfo{Page: 1, PageSize: 10}
		refs, err := componentRepo.GetImpactAssetVersions(ctx, nil, []uuid.UUID{image.ID, binary.ID}, "CVE-2026-80001", assetPath, page, nil)
		require.NoError(t, err)
		require.Len(t, refs.Data, 1)
		assert.Equal(t, versionA.Slug, refs.Data[0].Key)
		assert.Equal(t, 2, refs.Data[0].Total, "counts the artifacts")
		require.Len(t, refs.Data[0].Items, 2)
		assert.Equal(t, "binary", refs.Data[0].Items[0].ArtifactName)
		for _, occurrence := range refs.Data[0].Items {
			assert.Equal(t, critical, *occurrence.DependencyVulnID)
			assert.Equal(t, dtos.VulnStateOpen, *occurrence.State)
			assert.Equal(t, "contact=ops@example.com", *occurrence.Contact)
			assert.Equal(t, string(versionA.Type), occurrence.AssetVersionType)
		}

		refs, err = componentRepo.GetImpactAssetVersions(ctx, nil, []uuid.UUID{image.ID, binary.ID}, "pkg:npm/direct@1.0.0", assetPath, page, nil)
		require.NoError(t, err)
		require.Len(t, refs.Data, 1)
		require.Len(t, refs.Data[0].Items, 1)
		occurrence := refs.Data[0].Items[0]
		assert.Equal(t, "image", occurrence.ArtifactName)
		assert.Equal(t, "pkg:npm/direct@1.0.0", occurrence.ComponentPurl)
		assert.Nil(t, occurrence.DependencyVulnID)
		assert.Nil(t, occurrence.State)
	})

	t.Run("GetPackagesByAssetVersionPaged groups the vulns of an asset version by package", func(t *testing.T) {
		vulnRepo := repositories.NewDependencyVulnRepository(db)
		paged, err := vulnRepo.GetPackagesByAssetVersionPaged(ctx, nil, versionA.ID, shared.PageInfo{Page: 1, PageSize: 10}, "", nil, nil)
		require.NoError(t, err)
		assert.Equal(t, int64(3), paged.Total)
		require.Len(t, paged.Data, 3)

		kevPackage, highPackage, mediumPackage := paged.Data[0], paged.Data[1], paged.Data[2]
		assert.Equal(t, "pkg:npm/kev@1.0.0", kevPackage.Key, "by default the highest risk comes first")
		assert.Equal(t, 1, kevPackage.Total, "the vuln linked to two artifacts is one CVE")
		require.NotNil(t, kevPackage.MaxRisk)
		assert.InDelta(t, 9, *kevPackage.MaxRisk, 0.001, "the artifact join must not change the aggregates")
		assert.Equal(t, []string{dtos.GroupFlagExploited}, []string(kevPackage.Flags), "the direct fixed version is no purl, so there is no quick fix")
		assert.Equal(t, "pkg:npm/high@1.0.0", highPackage.Key)
		assert.Empty(t, highPackage.Flags, "a fixed vuln has no quick fix")
		assert.Equal(t, "pkg:npm/medium@1.0.0", mediumPackage.Key)
		assert.Equal(t, []string{dtos.GroupFlagFixable}, []string(mediumPackage.Flags), "the component fix applies to the direct dependency")

		paged, err = vulnRepo.GetPackagesByAssetVersionPaged(ctx, nil, versionA.ID, shared.PageInfo{Page: 1, PageSize: 10}, "", []shared.FilterQuery{{Field: "state", Operator: "is", FieldValue: "open"}}, []shared.SortQuery{{Field: "maxRisk", Operator: "asc"}})
		require.NoError(t, err)
		require.Len(t, paged.Data, 2, "the filter applies before grouping")
		assert.Equal(t, "pkg:npm/medium@1.0.0", paged.Data[0].Key)

		paged, err = vulnRepo.GetPackagesByAssetVersionPaged(ctx, nil, versionA.ID, shared.PageInfo{Page: 1, PageSize: 10}, "", []shared.FilterQuery{{Field: "artifact_dependency_vulns.artifact_artifact_name", Operator: "is", FieldValue: "binary"}}, nil)
		require.NoError(t, err)
		require.Len(t, paged.Data, 1)
		assert.Equal(t, "pkg:npm/kev@1.0.0", paged.Data[0].Key)
	})

	t.Run("GetByPackageAndAssetVersionPaged groups the vulns of a package by CVE", func(t *testing.T) {
		vulnRepo := repositories.NewDependencyVulnRepository(db)
		paged, err := vulnRepo.GetByPackageAndAssetVersionPaged(ctx, nil, versionA.ID, "pkg:npm/kev@1.0.0", shared.PageInfo{Page: 1, PageSize: 10}, "", nil)
		require.NoError(t, err)
		assert.Equal(t, int64(1), paged.Total)
		require.Len(t, paged.Data, 1)
		assert.Equal(t, "CVE-2026-80001", paged.Data[0].Key)
		assert.Equal(t, 1, paged.Data[0].Total)
		require.Len(t, paged.Data[0].Items, 1)
		assert.Equal(t, critical, paged.Data[0].Items[0].ID)
		require.NotNil(t, paged.Data[0].Items[0].CVE, "the CVE is loaded for the row")
		assert.Len(t, paged.Data[0].Items[0].Artifacts, 2)
	})

	t.Run("GetSelectableIDsByPackages leaves out fixed vulns", func(t *testing.T) {
		vulnRepo := repositories.NewDependencyVulnRepository(db)
		ids, err := vulnRepo.GetSelectableIDsByPackages(ctx, nil, versionA.ID, []string{"pkg:npm/kev@1.0.0", "pkg:npm/medium@1.0.0", "pkg:npm/high@1.0.0"}, "", nil)
		require.NoError(t, err)
		assert.ElementsMatch(t, []uuid.UUID{critical, medium}, ids)
	})

	t.Run("GetArtifactIDsByLabels matches a contact through the contact which applies to the asset", func(t *testing.T) {
		find := func(labels ...string) []uuid.UUID {
			ids, err := artifactRepo.GetArtifactIDsByLabels(ctx, nil, org.ID, nil, nil, labels)
			require.NoError(t, err)
			return ids
		}

		assert.ElementsMatch(t, []uuid.UUID{image.ID, binary.ID, service.ID}, find("contact=ops@example.com"), "the contact of the group counts for its assets and sub groups")
		assert.ElementsMatch(t, []uuid.UUID{image.ID, service.ID}, find("contact=ops@example.com", "team"))
		assert.Empty(t, find("contact=unknown@example.com"))

		override := createLabel("contact=dev@example.com", &subGroup.ID, &assetB.ID)
		defer db.Delete(&override)
		assert.ElementsMatch(t, []uuid.UUID{image.ID, binary.ID}, find("contact=ops@example.com"), "the contact of the asset wins over the one of the group")
		assert.ElementsMatch(t, []uuid.UUID{service.ID}, find("contact=dev@example.com"))
	})

	t.Run("ListUniqueLabels lists the labels which can be attached in the scope", func(t *testing.T) {
		toTexts := func(labels []models.Label) []string {
			texts := make([]string, 0, len(labels))
			for _, l := range labels {
				texts = append(texts, l.Label)
			}
			return texts
		}

		labels, err := labelRepo.ListUniqueLabels(ctx, nil, org.ID, nil, nil)
		require.NoError(t, err)
		texts := toTexts(labels)
		assert.Equal(t, []string{"asset-a", "contact=ops@example.com", "prod", "sub", "team"}, texts)

		labels, err = labelRepo.ListUniqueLabels(ctx, nil, org.ID, &group.ID, nil)
		require.NoError(t, err)
		texts = toTexts(labels)
		assert.Equal(t, []string{"asset-a", "contact=ops@example.com", "prod", "sub", "team"}, texts, "the labels of the sub group and the assets are included")

		labels, err = labelRepo.ListUniqueLabels(ctx, nil, org.ID, &subGroup.ID, nil)
		require.NoError(t, err)
		texts = toTexts(labels)
		assert.Equal(t, []string{"contact=ops@example.com", "prod", "sub", "team"}, texts, "the labels of the parent group are included, the ones of its assets are not")

		labels, err = labelRepo.ListUniqueLabels(ctx, nil, org.ID, &group.ID, &assetA.ID)
		require.NoError(t, err)
		texts = toTexts(labels)
		assert.Equal(t, []string{"asset-a", "contact=ops@example.com", "prod", "team"}, texts, "the labels of the asset and its ancestors, not the ones of the sub group")
		for _, l := range labels {
			if l.Label == "prod" {
				assert.Equal(t, "#000000", l.BackgroundColor, "the color of the org label wins over the one of the asset")
			}
		}

		labels, err = labelRepo.ListUniqueLabels(ctx, nil, org.ID, &subGroup.ID, &assetB.ID)
		require.NoError(t, err)
		texts = toTexts(labels)
		assert.Equal(t, []string{"contact=ops@example.com", "prod", "sub", "team"}, texts, "the labels of every ancestor group are included, the ones of other assets are not")

		labels, err = labelRepo.ListUniqueLabels(ctx, nil, org.ID, &group.ID, nil)
		require.NoError(t, err)
		for _, l := range labels {
			if l.Label == "prod" {
				assert.Equal(t, "#000000", l.BackgroundColor, "the color of the org label wins over the one of the asset")
			}
		}
	})

	t.Run("ListThroughHierarchy includes the labels of all parent projects", func(t *testing.T) {
		labels, err := labelRepo.ListThroughHierarchy(ctx, nil, &org.ID, &subGroup.ID, &assetB.ID)
		require.NoError(t, err)
		texts := make([]string, 0, len(labels))
		for _, l := range labels {
			texts = append(texts, l.Label)
		}
		assert.ElementsMatch(t, []string{"prod", "team", "sub", "contact=ops@example.com"}, texts)
	})

	allArtifacts := []uuid.UUID{image.ID, binary.ID, service.ID, worker.ID}
	firstPage := shared.PageInfo{Page: 1, PageSize: 10}

	t.Run("GetArtifactSummary counts the structure, scans, contacts and fixable vulns", func(t *testing.T) {
		summary, err := statsRepo.GetArtifactSummary(ctx, nil, allArtifacts, day(-2))
		require.NoError(t, err)

		assert.Equal(t, dtos.ArtifactStructureDistribution{AmountOfProjects: 3, AmountOfAssets: 3, AmountOfAssetVersions: 3, AmountOfArtifacts: 4}, summary.Structure)
		assert.Equal(t, 1, summary.ScannedArtifacts, "only the image has an sbom")
		assert.Equal(t, 2, summary.AssetsWithContact, "the contact of the group counts for asset a and the asset of the sub group")
		assert.Equal(t, 3, summary.Fixable, "the critical vuln counts in image and binary")
		assert.Equal(t, 2, summary.QuickFixable)
	})

	t.Run("GetArtifactTreeLevel lists the root projects with the counts of everything nested", func(t *testing.T) {
		page, err := statsRepo.GetArtifactTreeLevel(ctx, nil, allArtifacts, nil, firstPage, "", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 2, "the sub group is only listed below its parent")
		assert.Equal(t, int64(2), page.Total)

		root := page.Data[0]
		assert.Equal(t, group.ID, root.ID, "the project with the most open vulns comes first")
		assert.Equal(t, dtos.ProjectTreeNodeTypeProject, root.Type)
		assert.Equal(t, 2, root.NumAssets, "the asset of the sub group counts")
		assert.Equal(t, 2, root.NumAssetVersions, "refs with the same slug in different assets are counted separately")
		assert.Equal(t, 3, root.OpenVulns, "the shared vuln is counted in every artifact")
		assert.Equal(t, 2, root.OpenVulnDistribution.Critical)
		assert.Equal(t, 1, root.OpenVulnDistribution.Medium)
		assert.Equal(t, 2, root.OpenVulnDistribution.CriticalCVSS)
		assert.Equal(t, 2, root.KnownExploitedVulns)
		assert.Equal(t, 3, root.Fixable)
		assert.Equal(t, 2, root.QuickFixable)
		assert.Equal(t, otherGroup.ID, page.Data[1].ID)
		assert.Equal(t, 0, page.Data[1].OpenVulns)

		page, err = statsRepo.GetArtifactTreeLevel(ctx, nil, allArtifacts, nil, shared.PageInfo{Page: 2, PageSize: 1}, "", nil)
		require.NoError(t, err)
		assert.Equal(t, int64(2), page.Total)
		require.Len(t, page.Data, 1)
		assert.Equal(t, otherGroup.ID, page.Data[0].ID)
	})

	t.Run("GetArtifactTreeLevel lists the sub projects and assets directly below a project", func(t *testing.T) {
		page, err := statsRepo.GetArtifactTreeLevel(ctx, nil, allArtifacts, &group.ID, firstPage, "", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 2)
		assert.Equal(t, assetA.ID, page.Data[0].ID)
		assert.Equal(t, dtos.ProjectTreeNodeTypeAsset, page.Data[0].Type)
		assert.Equal(t, group.Slug, page.Data[0].ProjectSlug)
		assert.Equal(t, 3, page.Data[0].OpenVulns)
		assert.Equal(t, subGroup.ID, page.Data[1].ID)
		assert.Equal(t, dtos.ProjectTreeNodeTypeProject, page.Data[1].Type)

		page, err = statsRepo.GetArtifactTreeLevel(ctx, nil, allArtifacts, &subGroup.ID, firstPage, "", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, assetB.ID, page.Data[0].ID)

		page, err = statsRepo.GetArtifactTreeLevel(ctx, nil, []uuid.UUID{worker.ID}, &group.ID, firstPage, "", nil)
		require.NoError(t, err)
		assert.Empty(t, page.Data, "a project without any of the artifacts has no children")
	})

	t.Run("the artifact tree search only matches artifact names", func(t *testing.T) {
		page, err := statsRepo.GetArtifactTreeLevel(ctx, nil, allArtifacts, nil, firstPage, "IMAG", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, group.ID, page.Data[0].ID)
		assert.Equal(t, 2, page.Data[0].OpenVulns, "only the matching artifact counts")

		refs, err := statsRepo.GetAssetVersionsForAsset(ctx, nil, allArtifacts, group.Slug+"/"+assetA.Slug, firstPage, "IMAG", nil)
		require.NoError(t, err)
		require.Len(t, refs.Data, 1)
		require.Len(t, refs.Data[0].Items, 1)
		assert.Equal(t, "image", refs.Data[0].Items[0].ArtifactName)

		for _, name := range []string{group.Name, assetA.Name, versionA.Name} {
			page, err = statsRepo.GetArtifactTreeLevel(ctx, nil, allArtifacts, nil, firstPage, name, nil)
			require.NoError(t, err)
			assert.Empty(t, page.Data, name)
		}
	})

	t.Run("the artifact tree is sortable by every count", func(t *testing.T) {
		for _, field := range []string{"critical", "criticalCvss", "knownExploitedVulns", "fixable", "quickFixable"} {
			page, err := statsRepo.GetArtifactTreeLevel(ctx, nil, allArtifacts, nil, firstPage, "", []shared.SortQuery{{Field: field, Operator: "asc"}})
			require.NoError(t, err)
			require.Len(t, page.Data, 2)
			assert.Equal(t, otherGroup.ID, page.Data[0].ID)

			refs, err := statsRepo.GetAssetVersionsForAsset(ctx, nil, allArtifacts, group.Slug+"/"+assetA.Slug, firstPage, "", []shared.SortQuery{{Field: field, Operator: "asc"}})
			require.NoError(t, err)
			require.Len(t, refs.Data, 1)
			assert.Len(t, refs.Data[0].Items, 2)
		}
	})

	t.Run("GetAssetVersionsForAsset counts the open vulns per artifact, grouped by asset version", func(t *testing.T) {
		page, err := statsRepo.GetAssetVersionsForAsset(ctx, nil, allArtifacts, group.Slug+"/"+assetA.Slug, firstPage, "", []shared.SortQuery{{Field: "critical", Operator: "desc"}})
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, versionA.Slug, page.Data[0].Key)
		require.Len(t, page.Data[0].Items, 2, "only the artifacts of asset A")
		assert.Equal(t, "image", page.Data[0].Items[0].ArtifactName, "the artifact with the most open vulns comes first")
		byName := map[string]dtos.ArtifactStatistics{}
		for _, row := range page.Data[0].Items {
			byName[row.ArtifactName] = row
		}

		imageRow := byName["image"]
		assert.Equal(t, string(versionA.Type), imageRow.AssetVersionType)
		assert.Equal(t, 2, imageRow.OpenVulns, "the fixed vuln does not count")
		assert.Equal(t, 1, imageRow.KnownExploitedVulns)
		assert.Equal(t, 2, imageRow.Fixable)
		assert.Equal(t, 1, imageRow.QuickFixable)
		assert.Equal(t, 1, imageRow.OpenVulnDistribution.Critical)
		assert.Equal(t, 1, imageRow.OpenVulnDistribution.Medium)
		assert.Equal(t, 1, imageRow.OpenVulnDistribution.CriticalCVSS)
		assert.Equal(t, 1, imageRow.OpenVulnDistribution.MediumCVSS)

		binaryRow := byName["binary"]
		assert.Equal(t, 1, binaryRow.OpenVulns, "the shared vuln is counted in every artifact")
		assert.Equal(t, 1, binaryRow.KnownExploitedVulns)

		page, err = statsRepo.GetAssetVersionsForAsset(ctx, nil, allArtifacts, otherGroup.Slug+"/"+assetC.Slug, firstPage, "", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, 0, page.Data[0].Items[0].OpenVulns, "an artifact without vulns is listed")
	})

	t.Run("GetKnownExploitedCVEsForArtifacts groups the known exploited vulns by CVE", func(t *testing.T) {
		page, err := statsRepo.GetKnownExploitedCVEsForArtifacts(ctx, nil, []uuid.UUID{image.ID, binary.ID}, firstPage, "", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, int64(1), page.Total)
		maxRisk, maxCVSS := 9., 9.5
		assert.Equal(t, dtos.Group{Key: "CVE-2026-80001", Total: 2, MaxRisk: &maxRisk, MaxCVSS: &maxCVSS}, page.Data[0], "counts the artifacts")

		page, err = statsRepo.GetKnownExploitedCVEsForArtifacts(ctx, nil, []uuid.UUID{image.ID, binary.ID}, firstPage, "bin", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 1, "the search matches the artifact name")
	})

	t.Run("GetKnownExploitedCVEsForArtifacts accepts a sort by a known column", func(t *testing.T) {
		page, err := statsRepo.GetKnownExploitedCVEsForArtifacts(ctx, nil, []uuid.UUID{image.ID, binary.ID}, firstPage, "", []shared.SortQuery{{Field: "maxCvss", Operator: "asc"}})
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
	})

	t.Run("GetKnownExploitedCVETreeLevel lists only the projects and assets affected by the CVE", func(t *testing.T) {
		page, err := statsRepo.GetKnownExploitedCVETreeLevel(ctx, nil, allArtifacts, "CVE-2026-80001", nil, firstPage, "", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 1, "the other group is not affected")
		assert.Equal(t, group.ID, page.Data[0].ID)
		assert.Equal(t, dtos.ProjectTreeNodeTypeProject, page.Data[0].Type)
		assert.Equal(t, 1, page.Data[0].NumAssets, "the asset of the sub group is not affected")
		assert.Equal(t, 9., page.Data[0].MaxRisk)
		assert.Equal(t, 9.5, page.Data[0].MaxCVSS)

		page, err = statsRepo.GetKnownExploitedCVETreeLevel(ctx, nil, allArtifacts, "CVE-2026-80001", &group.ID, firstPage, "", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, assetA.ID, page.Data[0].ID)
		assert.Equal(t, dtos.ProjectTreeNodeTypeAsset, page.Data[0].Type)
		assert.Equal(t, group.Slug, page.Data[0].ProjectSlug)

		page, err = statsRepo.GetKnownExploitedCVETreeLevel(ctx, nil, allArtifacts, "CVE-2026-80002", nil, firstPage, "", nil)
		require.NoError(t, err)
		assert.Empty(t, page.Data, "the medium vuln is not known to be exploited")
	})

	t.Run("GetAssetVersionsForKnownExploitedCVE groups the vulns of a CVE by asset version", func(t *testing.T) {
		assetPath := group.Slug + "/" + assetA.Slug
		page, err := statsRepo.GetAssetVersionsForKnownExploitedCVE(ctx, nil, allArtifacts, "CVE-2026-80001", assetPath, firstPage, "", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, versionA.Slug, page.Data[0].Key)
		assert.Equal(t, 2, page.Data[0].Total, "counts the artifacts")
		require.Len(t, page.Data[0].Items, 2)
		assert.Equal(t, "binary", page.Data[0].Items[0].ArtifactName, "ordered by artifact name")
		for _, vuln := range page.Data[0].Items {
			assert.Equal(t, critical, vuln.ID)
			assert.Equal(t, "pkg:npm/kev@1.0.0", vuln.ComponentPurl)
			assert.Equal(t, assetA.Slug, vuln.AssetSlug)
			assert.Equal(t, versionA.Name, vuln.AssetVersionName)
			assert.Equal(t, string(versionA.Type), vuln.AssetVersionType)
		}

		page, err = statsRepo.GetAssetVersionsForKnownExploitedCVE(ctx, nil, allArtifacts, "CVE-2026-80001", assetPath, firstPage, "bin", nil)
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Len(t, page.Data[0].Items, 1)

		page, err = statsRepo.GetAssetVersionsForKnownExploitedCVE(ctx, nil, allArtifacts, "CVE-2026-80001", otherGroup.Slug+"/"+assetC.Slug, firstPage, "", nil)
		require.NoError(t, err)
		assert.Empty(t, page.Data)
	})

	t.Run("the trees of a CVE sort every level by the highest risk", func(t *testing.T) {
		componentRepo := repositories.NewComponentRepository(db)
		archive := createArtifact("archive", assetA, versionA)
		minor := createVuln("CVE-2026-80001", "pkg:npm/minor@1.0.0", dtos.VulnStateOpen, 2, nil, nil)
		link(minor, archive, image, worker)
		defer func() {
			require.NoError(t, db.Exec("DELETE FROM artifact_dependency_vulns WHERE dependency_vuln_id = ?", minor).Error)
			require.NoError(t, db.Exec("DELETE FROM dependency_vulns WHERE id = ?", minor).Error)
			require.NoError(t, db.Delete(&archive).Error)
		}()
		artifactIDs := append([]uuid.UUID{archive.ID}, allArtifacts...)
		assetPath := group.Slug + "/" + assetA.Slug

		for operator, expected := range map[string]struct {
			roots     []uuid.UUID
			artifacts []string
		}{
			"asc":  {[]uuid.UUID{otherGroup.ID, group.ID}, []string{"archive", "binary", "image"}},
			"desc": {[]uuid.UUID{group.ID, otherGroup.ID}, []string{"binary", "image", "archive"}},
		} {
			sort := []shared.SortQuery{{Field: "maxRisk", Operator: operator}}

			exploited, err := statsRepo.GetKnownExploitedCVETreeLevel(ctx, nil, artifactIDs, "CVE-2026-80001", nil, firstPage, "", sort)
			require.NoError(t, err)
			assert.Equal(t, expected.roots, utils.Map(exploited.Data, func(n dtos.KnownExploitedTreeNode) uuid.UUID { return n.ID }), operator)
			impact, err := componentRepo.GetImpactTreeLevel(ctx, nil, artifactIDs, "CVE-2026-80001", nil, firstPage, sort)
			require.NoError(t, err)
			assert.Equal(t, expected.roots, utils.Map(impact.Data, func(n dtos.ImpactTreeNode) uuid.UUID { return n.ID }), operator)

			vulns, err := statsRepo.GetAssetVersionsForKnownExploitedCVE(ctx, nil, artifactIDs, "CVE-2026-80001", assetPath, firstPage, "", sort)
			require.NoError(t, err)
			require.Len(t, vulns.Data, 1)
			assert.Equal(t, expected.artifacts, utils.UniqBy(utils.Map(vulns.Data[0].Items, func(v dtos.KnownExploitedVuln) string { return v.ArtifactName }), func(name string) string { return name }), operator)
			occurrences, err := componentRepo.GetImpactAssetVersions(ctx, nil, artifactIDs, "CVE-2026-80001", assetPath, firstPage, sort)
			require.NoError(t, err)
			require.Len(t, occurrences.Data, 1)
			assert.Equal(t, expected.artifacts, utils.UniqBy(utils.Map(occurrences.Data[0].Items, func(o dtos.ImpactOccurrence) string { return o.ArtifactName }), func(name string) string { return name }), operator)
		}
	})

	t.Run("GetMaliciousPackagesForArtifacts groups the malicious components by malicious package", func(t *testing.T) {
		page, err := statsRepo.GetMaliciousPackagesForArtifacts(ctx, nil, allArtifacts, firstPage, "")
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, dtos.Group{Key: "MAL-0002", Total: 1}, page.Data[0], "counts the artifacts")

		page, err = statsRepo.GetMaliciousPackagesForArtifacts(ctx, nil, []uuid.UUID{binary.ID, worker.ID}, firstPage, "")
		require.NoError(t, err)
		assert.Empty(t, page.Data, "only the image has the malicious package")
	})

	t.Run("GetMaliciousPackageTreeLevel lists only the projects and assets containing the malicious package", func(t *testing.T) {
		page, err := statsRepo.GetMaliciousPackageTreeLevel(ctx, nil, allArtifacts, "MAL-0002", nil, firstPage, "")
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, group.ID, page.Data[0].ID)
		assert.Equal(t, 1, page.Data[0].NumAssets)

		page, err = statsRepo.GetMaliciousPackageTreeLevel(ctx, nil, allArtifacts, "MAL-0002", &group.ID, firstPage, "")
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, assetA.ID, page.Data[0].ID)
		assert.Equal(t, dtos.ProjectTreeNodeTypeAsset, page.Data[0].Type)

		page, err = statsRepo.GetMaliciousPackageTreeLevel(ctx, nil, allArtifacts, "MAL-9999", nil, firstPage, "")
		require.NoError(t, err)
		assert.Empty(t, page.Data)
	})

	t.Run("GetAssetVersionsForMaliciousPackage groups the malicious components by asset version", func(t *testing.T) {
		page, err := statsRepo.GetAssetVersionsForMaliciousPackage(ctx, nil, allArtifacts, "MAL-0002", group.Slug+"/"+assetA.Slug, firstPage, "")
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, versionA.Slug, page.Data[0].Key)
		assert.Equal(t, 1, page.Data[0].Total)
		require.Len(t, page.Data[0].Items, 1)
		component := page.Data[0].Items[0]
		assert.Equal(t, "pkg:golang/deep@1.0.0", component.Component)
		assert.Equal(t, "image", component.ArtifactName)
		assert.Equal(t, assetA.Name, component.AssetName)
		assert.Equal(t, versionA.Name, component.AssetVersionName)
		assert.Equal(t, string(versionA.Type), component.AssetVersionType)
	})

	t.Run("GetOutdatedArtifacts lists the artifacts without a recent sbom", func(t *testing.T) {
		page, err := statsRepo.GetOutdatedArtifacts(ctx, nil, allArtifacts, firstPage, "")
		require.NoError(t, err)
		assert.Equal(t, int64(3), page.Total, "the image received an sbom today")
		for _, artifact := range page.Data {
			assert.NotEqual(t, "image", artifact.ArtifactName)
			assert.Nil(t, artifact.LastSbomAt)
			assert.NotEmpty(t, artifact.AssetVersionName)
		}

		page, err = statsRepo.GetOutdatedArtifacts(ctx, nil, allArtifacts, firstPage, "work")
		require.NoError(t, err)
		require.Len(t, page.Data, 1)
		assert.Equal(t, "worker", page.Data[0].ArtifactName)
	})

	t.Run("GetDependencyInsightsForArtifacts counts every dependency once", func(t *testing.T) {
		// a second artifact with the same dependencies, they still count once
		imageCopy := sbomFor(t, db, versionA, "image-copy", "sbom:lock.json")
		require.NoError(t, sbomRepo.SaveTree(ctx, nil, imageCopy, tree(map[string][]string{
			"root-ref":             {"pkg:npm/direct@1.0.0"},
			"pkg:npm/direct@1.0.0": {"pkg:golang/deep@1.0.0"},
		})))

		averages, ecosystems, err := statsRepo.GetDependencyInsightsForArtifacts(ctx, nil, []uuid.UUID{image.ID, binary.ID, imageCopy.ArtifactID})
		require.NoError(t, err)

		assert.Equal(t, 2, averages.AmountOfDependencies)
		assert.Equal(t, 1, averages.AmountOfDependenciesWithAge)
		assert.Equal(t, 1, averages.AmountOfDependenciesWithScorecard)
		assert.InDelta(t, 6.0, averages.AverageScorecardScore, 0.0001)
		assert.InDelta(t, (48 * time.Hour).Seconds(), averages.AverageAgeSeconds, time.Hour.Seconds())

		ecosystemNames := make([]string, 0, len(ecosystems))
		ecosystemTotal := 0
		for _, e := range ecosystems {
			ecosystemNames = append(ecosystemNames, e.Ecosystem)
			ecosystemTotal += e.TotalCount
		}
		assert.ElementsMatch(t, []string{"npm", "golang"}, ecosystemNames)
		assert.Equal(t, averages.AmountOfDependencies, ecosystemTotal, "every dependency counts once, even if several artifacts have it")
	})

	t.Run("GetVulnFlowForArtifacts counts opened and closed vulns per artifact", func(t *testing.T) {
		opened, closed, averages, err := riskHistoryRepo.GetVulnFlowForArtifacts(ctx, nil, []uuid.UUID{image.ID, binary.ID}, day(-2), today)
		require.NoError(t, err)

		assert.Equal(t, 2, opened.Critical, "the critical vuln was opened in image and binary")
		assert.Equal(t, 1, opened.High)
		assert.Equal(t, 1, opened.Medium)
		assert.Equal(t, 1, closed.High)
		assert.Equal(t, 0, closed.Critical)
		assert.InDelta(t, (4 * 24 * time.Hour).Seconds(), averages.RiskAvgHigh, 1)

		// a time range after the events contains nothing
		opened, closed, _, err = riskHistoryRepo.GetVulnFlowForArtifacts(ctx, nil, []uuid.UUID{image.ID, binary.ID}, day(6), today)
		require.NoError(t, err)
		assert.Equal(t, dtos.VulnSeverityDistribution{}, opened)
		assert.Equal(t, dtos.VulnSeverityDistribution{}, closed)
	})

	t.Run("GetRiskHistoryForArtifacts is a single series counted per artifact", func(t *testing.T) {
		history, err := riskHistoryRepo.GetRiskHistoryForArtifacts(ctx, nil, []uuid.UUID{image.ID, binary.ID}, day(-2), today)
		require.NoError(t, err)
		require.Len(t, history, 13)

		at := func(i int) dtos.OrgRiskHistory {
			row := history[i+2]
			require.True(t, day(i).Equal(row.Day.UTC()), "day %d: got %s", i, row.Day)
			return row
		}

		assert.Equal(t, 0, at(-1).Critical)

		d0 := at(0)
		assert.Equal(t, 2, d0.Critical, "the critical vuln counts in image and binary")
		assert.Equal(t, 1, d0.CVEPurlCritical, "the same cve in the same package counts once")
		assert.Equal(t, 1, d0.High)
		assert.Equal(t, 1, d0.Medium)

		d4 := at(4)
		assert.Equal(t, 0, d4.High, "the high vuln was fixed on day 4")
		assert.Equal(t, 2, d4.Critical)

		later, err := riskHistoryRepo.GetRiskHistoryForArtifacts(ctx, nil, []uuid.UUID{image.ID, binary.ID}, day(6), today)
		require.NoError(t, err)
		assert.Equal(t, history[8:], later, "the time range does not change the days it contains")
	})
}
