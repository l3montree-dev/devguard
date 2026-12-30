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
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/artifact"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const recommendationTestPurl = "pkg:npm/lib@1.0.0"

func createRecommendationTestVuln(t *testing.T, f *TestFixture, asset models.Asset, assetVersion models.AssetVersion, cveID string, state dtos.VulnState) models.DependencyVuln {
	t.Helper()
	require.NoError(t, f.DB.FirstOrCreate(&models.CVE{CVE: cveID, CVSS: 7.5}).Error)
	artifact := models.Artifact{ArtifactName: "app", AssetVersionID: assetVersion.ID, AssetID: asset.ID}
	require.NoError(t, f.DB.Where(artifact).FirstOrCreate(&artifact).Error)
	vuln := models.DependencyVuln{
		Vulnerability: models.Vulnerability{
			AssetVersionID:  assetVersion.ID,
			AssetID:         asset.ID,
			State:           state,
			LastStateChange: time.Now().Add(-time.Hour),
		},
		AssetVersionName:  assetVersion.Name,
		CVEID:             cveID,
		ComponentPurl:     recommendationTestPurl,
		VulnerabilityPath: []string{recommendationTestPurl},
		Artifacts:         []models.Artifact{artifact},
	}
	require.NoError(t, f.DB.Create(&vuln).Error)
	return vuln
}

func storeDatasetRule(t *testing.T, f *TestFixture, dataset models.VEXDataset, statement schemas.VEXStatement) models.DatasetVEXRule {
	t.Helper()
	require.NoError(t, f.App.VexRuleRepository.UpsertDataset(context.Background(), nil, &dataset))
	rules, skipped, err := transformer.DatasetStatementsToRules(dataset.ID, []schemas.VEXStatement{statement})
	require.NoError(t, err)
	require.Zero(t, skipped)
	require.NoError(t, f.DB.Omit("Dataset").Save(&rules[0]).Error)
	rules[0].Dataset = dataset
	return rules[0]
}

func notAffectedStatement(cveID string, confidence *float64) schemas.VEXStatement {
	return schemas.VEXStatement{
		Vulnerability: new(cveID),
		PathPattern:   schemas.PathPattern{"*", recommendationTestPurl},
		Status:        schemas.StatusNotAffected,
		Justification: new(schemas.JustificationVulnerableCodeNotInExecutePath),
		Confidence:    confidence,
	}
}

func createDatasetRule(t *testing.T, f *TestFixture, dataset, cveID string, confidence *float64) models.DatasetVEXRule {
	t.Helper()
	return storeDatasetRule(t, f, models.VEXDataset{Name: dataset}, notAffectedStatement(cveID, confidence))
}

func createAffectedDatasetRule(t *testing.T, f *TestFixture, dataset, cveID string) {
	t.Helper()
	storeDatasetRule(t, f, models.VEXDataset{Name: dataset}, schemas.VEXStatement{
		Vulnerability:   new(cveID),
		PathPattern:     schemas.PathPattern{"*", recommendationTestPurl},
		Status:          schemas.StatusAffected,
		ActionStatement: new("upgrade"),
	})
}

func assetRulesByKind(t *testing.T, f *TestFixture, assetID uuid.UUID) ([]models.VEXRule, []models.VEXRule) {
	t.Helper()
	rules, err := f.App.VexRuleRepository.FindByAssetID(context.Background(), nil, assetID)
	require.NoError(t, err)
	var pathPatternRules, celRules []models.VEXRule
	for _, rule := range rules {
		if rule.IsPathPattern() {
			pathPatternRules = append(pathPatternRules, rule)
		} else {
			celRules = append(celRules, rule)
		}
	}
	return pathPatternRules, celRules
}

func TestVEXRuleRecommendationDaemon_RecommendsAndAppliesDatasetRules(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		ctx := context.Background()
		_, _, asset, assetVersion := f.CreateOrgProjectAssetAndVersion()
		authoritative := createRecommendationTestVuln(t, f, asset, assetVersion, "CVE-2026-2001", dtos.VulnStateOpen)
		uncertain := createRecommendationTestVuln(t, f, asset, assetVersion, "CVE-2026-2002", dtos.VulnStateOpen)
		affected := createRecommendationTestVuln(t, f, asset, assetVersion, "CVE-2026-2003", dtos.VulnStateOpen)
		rancherRule := createDatasetRule(t, f, "rancher", "CVE-2026-2001", nil)
		createDatasetRule(t, f, artifact.GlobalCrowdsourcedVexingDataset, "CVE-2026-2002", new(0.5))
		createDatasetRule(t, f, "rancher", "CVE-2026-2999", nil)
		createAffectedDatasetRule(t, f, "suse", "CVE-2026-2003")

		runner := f.CreateDaemonRunner()
		require.NoError(t, runner.RunVEXRuleRecommendationDaemon(ctx))

		var recommendations []models.VEXRuleRecommendation
		require.NoError(t, f.DB.Order("dependency_vuln_id").Find(&recommendations).Error)
		require.Len(t, recommendations, 3, "a rule for a vulnerability the asset does not have is not recommended")

		paged, err := f.App.VexRuleRecommendationRepository.FindByDependencyVulnIDsAndVexRuleIDsPaged(ctx, nil, []uuid.UUID{authoritative.ID, uncertain.ID}, nil, shared.PageInfo{Page: 1, PageSize: 10}, "", nil, nil)
		require.NoError(t, err)
		require.Len(t, paged.Data, 2)
		dto := transformer.VEXRuleRecommendationToDTO(paged.Data[0])
		assert.Equal(t, "rancher", dto.Source, "an authoritative recommendation comes first")
		assert.Equal(t, dtos.VexRuleRecommendationTypeUpstream, dto.Type)
		assert.Equal(t, dtos.EventTypeFalsePositive, dto.EventType)
		dto = transformer.VEXRuleRecommendationToDTO(paged.Data[1])
		assert.Equal(t, artifact.GlobalCrowdsourcedVexingDataset, dto.Source)
		assert.Equal(t, dtos.VexRuleRecommendationTypeCrowdsourced, dto.Type)
		assert.InDelta(t, 0.5, dto.Confidence, 1e-6)

		require.NoError(t, runner.RunVEXRuleRecommendationApplyDaemon(ctx))
		require.NoError(t, runner.RunVEXRuleRecommendationApplyDaemon(ctx))

		var suseRules []models.VEXRule
		require.NoError(t, f.DB.Where("asset_id = ? AND vex_source = 'suse'", asset.ID).Find(&suseRules).Error)
		require.Len(t, suseRules, 1)
		var pathPatternRules []models.VEXRule
		require.NoError(t, f.DB.Where("asset_id = ? AND vex_source <> 'suse'", asset.ID).Find(&pathPatternRules).Error)
		require.Len(t, pathPatternRules, 1, "only the recommendation reaching the threshold is copied, once")
		assert.Equal(t, "rancher", pathPatternRules[0].VexSource)
		assert.Equal(t, "CVE-2026-2001", *pathPatternRules[0].Vulnerability)
		assert.True(t, pathPatternRules[0].WasRecommended)

		vuln, err := f.App.DependencyVulnRepository.Read(ctx, nil, authoritative.ID)
		require.NoError(t, err)
		assert.Equal(t, dtos.VulnStateFalsePositive, vuln.State)
		vuln, err = f.App.DependencyVulnRepository.Read(ctx, nil, uncertain.ID)
		require.NoError(t, err)
		assert.Equal(t, dtos.VulnStateOpen, vuln.State, "a recommendation below the threshold is only suggested")
		vuln, err = f.App.DependencyVulnRepository.Read(ctx, nil, affected.ID)
		require.NoError(t, err)
		assert.Equal(t, dtos.VulnStateOpen, vuln.State, "an affected statement does not accept the risk")
		var comments int64
		require.NoError(t, f.DB.Model(&models.VulnEvent{}).Where("vex_rule_id = ? AND type = ?", suseRules[0].ID, dtos.EventTypeComment).Count(&comments).Error)
		assert.Equal(t, int64(1), comments, "it comments the vuln")

		require.NoError(t, f.DB.Delete(&rancherRule).Error)
		require.NoError(t, runner.RunVEXRuleRecommendationDaemon(ctx))
		require.NoError(t, runner.RunVEXRuleRecommendationApplyDaemon(ctx))
		require.NoError(t, f.DB.Where("asset_id = ? AND vex_source <> 'suse'", asset.ID).Find(&pathPatternRules).Error)
		assert.Empty(t, pathPatternRules, "a copied rule is deleted once its dataset withdraws the statement")
		vuln, err = f.App.DependencyVulnRepository.Read(ctx, nil, authoritative.ID)
		require.NoError(t, err)
		assert.Equal(t, dtos.VulnStateOpen, vuln.State, "deleting the copy reverts the vuln")
	})
}

func acceptRecommendation(t *testing.T, f *TestFixture, asset models.Asset, recommendationID string) (*httptest.ResponseRecorder, error) {
	t.Helper()
	recorder := httptest.NewRecorder()
	ctx := echo.New().NewContext(httptest.NewRequest("POST", "/", nil), recorder)
	ctx.SetParamNames("recommendationId")
	ctx.SetParamValues(recommendationID)
	shared.SetAsset(ctx, asset)
	shared.SetSession(ctx, NewUserSession(t, "reviewer"))
	return recorder, f.App.VEXRuleController.AcceptRecommendation(ctx)
}

func TestVEXRuleController_AcceptRecommendation(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		ctx := context.Background()
		_, project, asset, assetVersion := f.CreateOrgProjectAssetAndVersion()
		otherAsset := f.CreateAsset(project.ID, "other-asset")
		vuln := createRecommendationTestVuln(t, f, asset, assetVersion, "CVE-2026-4001", dtos.VulnStateOpen)
		createDatasetRule(t, f, artifact.GlobalCrowdsourcedVexingDataset, "CVE-2026-4001", new(0.5))

		runner := f.CreateDaemonRunner()
		require.NoError(t, runner.RunVEXRuleRecommendationDaemon(ctx))
		recommendation, err := f.App.VexRuleRecommendationRepository.FindByDependencyVulnID(ctx, nil, vuln.ID)
		require.NoError(t, err)
		assert.Equal(t, recommendation.ID, transformer.VEXRuleRecommendationToDTO(recommendation).ID)

		_, err = acceptRecommendation(t, f, otherAsset, recommendation.ID)
		var httpErr *echo.HTTPError
		require.ErrorAs(t, err, &httpErr)
		assert.Equal(t, 404, httpErr.Code, "the recommendation of another asset cannot be accepted")

		recorder, err := acceptRecommendation(t, f, asset, recommendation.ID)
		require.NoError(t, err)
		require.Equal(t, 201, recorder.Code, recorder.Body.String())
		pathPatternRules, _ := assetRulesByKind(t, f, asset.ID)
		require.Len(t, pathPatternRules, 1)
		assert.Equal(t, artifact.GlobalCrowdsourcedVexingDataset, pathPatternRules[0].VexSource)
		assert.True(t, pathPatternRules[0].WasRecommended)
		assert.Equal(t, "reviewer", pathPatternRules[0].CreatedByID)
		updated, err := f.App.DependencyVulnRepository.Read(ctx, nil, vuln.ID)
		require.NoError(t, err)
		assert.Equal(t, dtos.VulnStateFalsePositive, updated.State)

		recorder, err = acceptRecommendation(t, f, asset, recommendation.ID)
		require.NoError(t, err)
		require.Equal(t, 200, recorder.Code, recorder.Body.String())
		pathPatternRules, _ = assetRulesByKind(t, f, asset.ID)
		assert.Len(t, pathPatternRules, 1, "accepting again does not create a second rule")

		require.NoError(t, f.DB.Model(&asset).Update("recommendation_confidence_threshold", 0.4).Error)
		require.NoError(t, runner.RunVEXRuleRecommendationApplyDaemon(ctx))
		pathPatternRules, _ = assetRulesByKind(t, f, asset.ID)
		assert.Len(t, pathPatternRules, 1, "the daemon creates the same rule as accepting it")
	})
}

func deleteUploadedDataset(t *testing.T, f *TestFixture, asset models.Asset, datasetID uuid.UUID) (*httptest.ResponseRecorder, error) {
	t.Helper()
	recorder := httptest.NewRecorder()
	ctx := echo.New().NewContext(httptest.NewRequest("DELETE", "/", nil), recorder)
	ctx.SetParamNames("datasetID")
	ctx.SetParamValues(datasetID.String())
	var project models.Project
	require.NoError(t, f.DB.Preload("Organization").First(&project, "id = ?", asset.ProjectID).Error)
	shared.SetOrg(ctx, project.Organization)
	shared.SetProject(ctx, project)
	shared.SetAsset(ctx, asset)
	return recorder, f.App.VEXRuleController.DeleteUploadedDataset(ctx)
}

func createAssetDatasetRule(t *testing.T, f *TestFixture, asset models.Asset, dataset, cveID string) models.DatasetVEXRule {
	t.Helper()
	var project models.Project
	require.NoError(t, f.DB.First(&project, "id = ?", asset.ProjectID).Error)
	return storeDatasetRule(t, f, models.VEXDataset{Name: dataset, OrganizationID: &project.OrganizationID, ProjectID: &project.ID, AssetID: &asset.ID}, notAffectedStatement(cveID, nil))
}

func TestVEXRuleController_DeleteUploadedDataset(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		_, project, asset, _ := f.CreateOrgProjectAssetAndVersion()
		otherAsset := f.CreateAsset(project.ID, "other-asset")
		uploaded := createAssetDatasetRule(t, f, asset, "upload.json", "CVE-2026-5001")
		upstream := createAssetDatasetRule(t, f, asset, "https://example.com/vex.json", "CVE-2026-5002")
		require.NoError(t, f.App.ExternalReferenceRepository.Create(context.Background(), nil, project.OrganizationID, project.ID, &models.ExternalReference{AssetID: asset.ID, URL: upstream.Dataset.Name, Type: dtos.ExternalReferenceTypeOpenVEX}))
		instance := createDatasetRule(t, f, "rancher", "CVE-2026-5003", nil)

		ruleExists := func(rule models.DatasetVEXRule) bool {
			var count int64
			require.NoError(t, f.DB.Model(&models.DatasetVEXRule{}).Where("id = ?", rule.ID).Count(&count).Error)
			return count > 0
		}

		for _, tc := range []struct {
			name      string
			asset     models.Asset
			datasetID uuid.UUID
		}{
			{"another asset cannot delete the uploaded document", otherAsset, uploaded.DatasetID},
			{"an upstream URL is not deleted as uploaded document", asset, upstream.DatasetID},
			{"an instance dataset is not deleted", asset, instance.DatasetID},
			{"an unknown document is not found", asset, uuid.New()},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := deleteUploadedDataset(t, f, tc.asset, tc.datasetID)
				var httpErr *echo.HTTPError
				require.ErrorAs(t, err, &httpErr)
				assert.Equal(t, 404, httpErr.Code)
			})
		}

		t.Run("deletes the rules of the uploaded document", func(t *testing.T) {
			recorder, err := deleteUploadedDataset(t, f, asset, uploaded.DatasetID)
			require.NoError(t, err)
			assert.Equal(t, 204, recorder.Code)
			assert.False(t, ruleExists(uploaded))
			assert.True(t, ruleExists(upstream))
			assert.True(t, ruleExists(instance))
		})
	})
}

func TestVEXRuleRepository_ListDatasets(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		org, project, asset, _ := f.CreateOrgProjectAssetAndVersion()
		otherAsset := f.CreateAsset(project.ID, "other-asset")

		createDatasetRule(t, f, "rancher", "CVE-2026-6001", nil)
		createDatasetRule(t, f, "rancher", "CVE-2026-6002", nil)
		createAssetDatasetRule(t, f, asset, "upload.json", "CVE-2026-6003")
		createAssetDatasetRule(t, f, asset, "upload.json", "CVE-2026-6004")
		otherPackage := createAssetDatasetRule(t, f, asset, "upload.json", "CVE-2026-6005")
		require.NoError(t, f.DB.Model(&otherPackage).UpdateColumn("stated_package", "pkg:npm/a@1.0.0").Error)
		withoutPackage := createAssetDatasetRule(t, f, asset, "upload.json", "CVE-2026-6006")
		require.NoError(t, f.DB.Model(&withoutPackage).UpdateColumn("stated_package", "").Error)
		othersUpload := createAssetDatasetRule(t, f, otherAsset, "upload.json", "CVE-2026-6007")
		require.NoError(t, f.DB.Model(&othersUpload).UpdateColumn("stated_package", "pkg:npm/other@1.0.0").Error)
		createAssetDatasetRule(t, f, otherAsset, "other.json", "CVE-2026-6008")
		upstream := createAssetDatasetRule(t, f, asset, "https://example.com/vex.json", "CVE-2026-6009")
		require.NoError(t, f.App.ExternalReferenceRepository.Create(context.Background(), nil, org.ID, project.ID, &models.ExternalReference{AssetID: asset.ID, URL: upstream.Dataset.Name, Type: dtos.ExternalReferenceTypeOpenVEX, Products: []string{"product"}}))
		require.NoError(t, f.App.ExternalReferenceRepository.Create(context.Background(), nil, org.ID, project.ID, &models.ExternalReference{AssetID: asset.ID, URL: "https://example.com/broken.json", Type: dtos.ExternalReferenceTypeOpenVEX, Error: new("not found")}))

		datasets, err := f.App.VexRuleRepository.ListDatasets(context.Background(), nil, org.ID, &project.ID, &asset.ID)
		require.NoError(t, err)

		byName := map[string]dtos.VEXDataset{}
		for _, dataset := range datasets {
			byName[dataset.Name] = dataset
		}
		require.Len(t, byName, 4, "the documents of another asset are not listed")

		assert.Equal(t, dtos.VEXDatasetKindInstance, byName["rancher"].Kind)
		assert.Equal(t, int64(2), byName["rancher"].RuleCount)
		assert.NotNil(t, byName["rancher"].UpdatedAt)
		assert.Empty(t, byName["rancher"].Products)

		assert.Equal(t, dtos.VEXDatasetKindUpload, byName["upload.json"].Kind)
		assert.Equal(t, int64(4), byName["upload.json"].RuleCount)
		assert.Equal(t, []string{"pkg:npm/a@1.0.0", recommendationTestPurl}, byName["upload.json"].Products)

		assert.Equal(t, dtos.VEXDatasetKindURL, byName[upstream.Dataset.Name].Kind)
		assert.Equal(t, int64(1), byName[upstream.Dataset.Name].RuleCount)
		assert.Equal(t, []string{"product"}, byName[upstream.Dataset.Name].Products)

		broken := byName["https://example.com/broken.json"]
		assert.Equal(t, dtos.VEXDatasetKindURL, broken.Kind)
		assert.Zero(t, broken.RuleCount)
		assert.Nil(t, broken.UpdatedAt)
		assert.Equal(t, new("not found"), broken.Error)
	})
}

func TestVexRuleRecommendationController_AcceptRecommendations(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		org, _, asset, assetVersion := f.CreateOrgProjectAssetAndVersion()
		createRecommendationTestVuln(t, f, asset, assetVersion, "CVE-2026-5001", dtos.VulnStateOpen)
		createRecommendationTestVuln(t, f, asset, assetVersion, "CVE-2026-5002", dtos.VulnStateOpen)
		createDatasetRule(t, f, "rancher", "CVE-2026-5001", new(0.5))
		createDatasetRule(t, f, "rancher", "CVE-2026-5002", new(0.5))
		require.NoError(t, f.CreateDaemonRunner().RunVEXRuleRecommendationDaemon(context.Background()))

		acceptPackage := func(query string) dtos.AcceptVEXRuleRecommendationsResponse {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/?"+query, strings.NewReader(fmt.Sprintf(`{"packages":[%q]}`, recommendationTestPurl)))
			req.Header.Set("Content-Type", "application/json")
			ctx := echo.New().NewContext(req, recorder)
			shared.SetAsset(ctx, asset)
			shared.SetSession(ctx, NewUserSession(t, "reviewer"))
			shared.SetRBAC(ctx, f.App.RBACProvider.GetDomainRBAC(org.ID.String()))
			require.NoError(t, f.App.VexRuleRecommendationController.AcceptRecommendations(ctx))
			var response dtos.AcceptVEXRuleRecommendationsResponse
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
			return response
		}

		assert.Equal(t, 1, acceptPackage("search=CVE-2026-5001").CreatedRules, "a package only accepts the recommendations the search lists")
		assert.Equal(t, 1, acceptPackage("").CreatedRules, "an accepted recommendation is no longer listed")
		pathPatternRules, _ := assetRulesByKind(t, f, asset.ID)
		assert.Len(t, pathPatternRules, 2)
	})
}

func TestVEXRuleRecommendationDaemon_ComputesTheCrowdsourcedVexingDataset(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		ctx := context.Background()
		voterOrg, voterProject, voterAsset, voterVersion := f.CreateOrgProjectAssetAndVersion()
		org := f.CreateOrg("recommended-org")
		project := f.CreateProject(org.ID, "recommended-project")
		asset := f.CreateAsset(project.ID, "recommended-asset")
		assetVersion := f.CreateAssetVersion(asset.ID, "main", true)
		// younger organizations do not vote
		require.NoError(t, f.DB.Model(&models.Org{}).Where("id IN ?", []any{voterOrg.ID, org.ID}).Update("created_at", time.Now().AddDate(0, -2, 0)).Error)
		for _, orgID := range []uuid.UUID{voterOrg.ID, org.ID} {
			require.NoError(t, f.App.RBACProvider.GetDomainRBAC(orgID.String()).GrantRole(ctx, shared.NewSession("owner-"+orgID.String(), shared.SessionActorUser, nil, false), shared.RoleOwner))
		}
		require.NoError(t, f.DB.Create(&models.TrustedEntity{OrganizationID: &voterOrg.ID, TrustScore: 0.8}).Error)
		require.NoError(t, f.DB.Create(&models.TrustedEntity{ProjectID: &voterProject.ID, TrustScore: 0.8}).Error)

		createRecommendationTestVuln(t, f, voterAsset, voterVersion, "CVE-2026-3001", dtos.VulnStateFalsePositive)
		open := createRecommendationTestVuln(t, f, asset, assetVersion, "CVE-2026-3001", dtos.VulnStateOpen)
		// minVoterThreshold needs two distinct voters
		secondVoterAsset := f.CreateAsset(voterProject.ID, "second-voter-asset")
		for _, voterAssetID := range []uuid.UUID{voterAsset.ID, secondVoterAsset.ID} {
			rule := models.VEXRule{AssetID: voterAssetID, CreatedByID: "voter"}
			rule.VexSource = "manual"
			rule.Title = "not exploitable"
			rule.Justification = "the parser is never called"
			rule.MechanicalJustification = dtos.VulnerableCodeNotPresent
			rule.EventType = dtos.EventTypeFalsePositive
			rule.CELExpression = new(fmt.Sprintf(`vuln.cveId == "CVE-2026-3001" && matchesPattern(vuln, ["*", %q])`, recommendationTestPurl))
			rule.SetVulnerabilityFromCELExpression()
			rule.EnsureID()
			rule = transformer.ToPathPatternRule(rule)
			require.True(t, rule.IsPathPattern())
			require.NoError(t, f.DB.Create(&rule).Error)

			for _, celExpression := range []string{`vuln.cveId == "CVE-2026-3001"`, `vuln.cveId == "CVE-2026-3001" && vuln.componentPurl != ""`} {
				rule.CELExpression = new(celExpression)
				rule.PathPattern = nil
				rule.SetPurlIndex(nil)
				rule.SetVulnerabilityFromCELExpression()
				rule.EnsureID()
				withoutPurl := transformer.ToPathPatternRule(rule)
				require.NoError(t, f.DB.Create(&withoutPurl).Error)
			}
		}

		runner := f.CreateDaemonRunner()
		require.NoError(t, runner.RunCrowdsourcedVexingDaemon(ctx))
		require.NoError(t, runner.RunVEXRuleRecommendationDaemon(ctx))

		var internalRules []models.DatasetVEXRule
		require.NoError(t, f.DB.Where("dataset_id IN (SELECT id FROM vex_datasets WHERE name = ?)", models.CrowdsourcedVexingDataset).Find(&internalRules).Error)
		require.Len(t, internalRules, 1, "a CEL rule and a path pattern without purl do not vote")
		assert.True(t, internalRules[0].IsPathPattern(), "a path pattern rule votes as path pattern")
		assert.Equal(t, "CVE-2026-3001", *internalRules[0].Vulnerability)
		require.NotNil(t, internalRules[0].Confidence)

		recommendation, err := f.App.VexRuleRecommendationRepository.FindByDependencyVulnID(ctx, nil, open.ID)
		require.NoError(t, err)
		require.NotNil(t, recommendation.DatasetVEXRule)
		assert.Equal(t, models.CrowdsourcedVexingDataset, recommendation.DatasetVEXRule.Dataset.Name)
	})
}

func recommendedVulnerabilities(t *testing.T, f *TestFixture) []string {
	t.Helper()
	var cveIDs []string
	require.NoError(t, f.DB.Raw(`SELECT v.cve_id FROM vex_rule_recommendations r JOIN dependency_vulns v ON v.id = r.dependency_vuln_id ORDER BY 1`).Scan(&cveIDs).Error)
	return cveIDs
}

func TestVEXRuleRecommendationDaemon_OnlyEvaluatesChangesAgain(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		ctx := context.Background()
		_, _, asset, assetVersion := f.CreateOrgProjectAssetAndVersion()
		runner := f.CreateDaemonRunner()
		longAgo := time.Now().Add(-10 * time.Hour)

		vulns := make(map[string]models.DependencyVuln)
		for _, cveID := range []string{"CVE-2026-6001", "CVE-2026-6002", "CVE-2026-6003", "CVE-2026-6004", "CVE-2026-6005"} {
			vulns[cveID] = createRecommendationTestVuln(t, f, asset, assetVersion, cveID, dtos.VulnStateOpen)
		}
		require.NoError(t, f.DB.Exec("UPDATE dependency_vulns SET last_state_change = ?", longAgo).Error)
		createDatasetRule(t, f, "rancher", "CVE-2026-6001", new(0.5))
		require.NoError(t, f.DB.Exec("UPDATE dataset_vex_rules SET updated_at = ?", longAgo).Error)
		require.NoError(t, runner.RunVEXRuleRecommendationDaemon(ctx))
		require.Equal(t, []string{"CVE-2026-6001"}, recommendedVulnerabilities(t, f), "the first run evaluates the vulns of all rules")

		// the daemon must not notice these rules, so a recommendation proves that the vuln was evaluated again
		for _, cveID := range []string{"CVE-2026-6002", "CVE-2026-6003", "CVE-2026-6005"} {
			createDatasetRule(t, f, "rancher", cveID, new(0.5))
		}
		createAffectedDatasetRule(t, f, "suse", "CVE-2026-6004")
		require.NoError(t, f.DB.Exec("UPDATE dataset_vex_rules SET updated_at = ?", longAgo).Error)
		require.NoError(t, runner.RunVEXRuleRecommendationDaemon(ctx))
		require.Equal(t, []string{"CVE-2026-6001"}, recommendedVulnerabilities(t, f), "nothing changed")

		require.NoError(t, f.DB.Exec("UPDATE dependency_vulns SET last_state_change = now() WHERE cve_id = 'CVE-2026-6002'").Error)
		require.NoError(t, runner.RunVEXRuleRecommendationDaemon(ctx))
		require.Equal(t, []string{"CVE-2026-6001", "CVE-2026-6002"}, recommendedVulnerabilities(t, f), "the vuln was opened")

		linked := vulns["CVE-2026-6003"]
		event := models.NewDetectedInArtifactEvent(linked.ID, dtos.VulnTypeDependencyVuln, "system", linked.Artifacts[0].ID, nil)
		require.NoError(t, f.DB.Create(&event).Error)
		require.NoError(t, runner.RunVEXRuleRecommendationDaemon(ctx))
		require.Equal(t, []string{"CVE-2026-6001", "CVE-2026-6002", "CVE-2026-6003"}, recommendedVulnerabilities(t, f), "the vuln was linked to an artifact")

		require.NoError(t, f.DB.Exec("UPDATE dataset_vex_rules SET updated_at = now() WHERE vulnerability = 'CVE-2026-6004'").Error)
		require.NoError(t, runner.RunVEXRuleRecommendationDaemon(ctx))
		require.Equal(t, []string{"CVE-2026-6001", "CVE-2026-6002", "CVE-2026-6003", "CVE-2026-6004"}, recommendedVulnerabilities(t, f), "the rule changed")
		require.NoError(t, f.DB.Exec("UPDATE dataset_vex_rules SET updated_at = ?", longAgo).Error)

		require.NoError(t, runner.RunVEXRuleRecommendationApplyDaemon(ctx))
		require.Equal(t, []string{"CVE-2026-6001", "CVE-2026-6002", "CVE-2026-6003"}, recommendedVulnerabilities(t, f), "the copy replaces the recommendation")
		var copied models.VEXRule
		require.NoError(t, f.DB.Where("asset_id = ? AND vex_source = 'suse'", asset.ID).First(&copied).Error)
		deleteCtx := echo.New().NewContext(httptest.NewRequest("DELETE", "/", nil), httptest.NewRecorder())
		deleteCtx.SetParamNames("ruleId")
		deleteCtx.SetParamValues(copied.ID)
		shared.SetAsset(deleteCtx, asset)
		require.NoError(t, f.App.VEXRuleController.Delete(deleteCtx))
		require.Equal(t, []string{"CVE-2026-6001", "CVE-2026-6002", "CVE-2026-6003", "CVE-2026-6004", "CVE-2026-6005"}, recommendedVulnerabilities(t, f), "deleting a copy evaluates the vulns of the asset")

		require.NoError(t, f.DB.Exec("UPDATE dependency_vulns SET state = 'fixed' WHERE cve_id = 'CVE-2026-6001'").Error)
		require.NoError(t, runner.RunVEXRuleRecommendationDaemon(ctx))
		require.Equal(t, []string{"CVE-2026-6002", "CVE-2026-6003", "CVE-2026-6004", "CVE-2026-6005"}, recommendedVulnerabilities(t, f), "a closed vuln has no recommendation")

		// a sync has to keep the timestamp of an unchanged rule, otherwise every run evaluates the vulns of all rules
		require.NoError(t, f.DB.Exec("DELETE FROM vex_datasets").Error)
		createDatasetRule(t, f, "rancher", "CVE-2026-7001", new(0.3))
		createDatasetRule(t, f, "rancher", "CVE-2026-7002", new(0.3))
		var rules []models.DatasetVEXRule
		require.NoError(t, f.DB.Order("vulnerability").Find(&rules).Error)
		require.Len(t, rules, 2)
		require.NoError(t, f.DB.Exec("UPDATE dataset_vex_rules SET updated_at = ?", longAgo).Error)

		for i := range rules {
			rules[i].UpdatedAt = time.Time{}
		}
		rules[1].Confidence = new(0.7)
		require.NoError(t, f.DB.Clauses(models.UpsertChangedDatasetVEXRules).Create(&rules).Error)

		var stored []models.DatasetVEXRule
		require.NoError(t, f.DB.Order("vulnerability").Find(&stored).Error)
		require.Len(t, stored, 2)
		assert.WithinDuration(t, longAgo, stored[0].UpdatedAt, time.Second, "an unchanged rule keeps its timestamp")
		assert.WithinDuration(t, time.Now(), stored[1].UpdatedAt, time.Minute)
		assert.InDelta(t, 0.7, *stored[1].Confidence, 1e-6)
	})
}
