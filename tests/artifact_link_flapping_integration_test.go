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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"testing"

	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/events"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestArtifactLinkDoesNotFlapBetweenScanAndDaemon(t *testing.T) {
	WithTestApp(t, "../initdb.sql", func(f *TestFixture) {
		app := echo.New()
		createCVE2025_46569(f.DB)
		org, project, asset, _ := f.CreateOrgProjectAssetAndVersion()

		scan := func(t *testing.T, artifactName, origin string, body io.Reader) {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/vulndb/scan/normalized-sboms", body)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Artifact-Name", artifactName)
			req.Header.Set("X-Asset-Default-Branch", "main")
			req.Header.Set("X-Asset-Ref", "main")
			req.Header.Set("X-Origin", origin)
			ctx := app.NewContext(req, recorder)
			shared.SetAsset(ctx, asset)
			shared.SetProject(ctx, project)
			shared.SetOrg(ctx, org)
			shared.SetSession(ctx, NewUserSession(t, "abc"))
			require.NoError(t, f.App.ScanController.ScanDependencyVulnFromProject(ctx))
			require.Equal(t, 200, recorder.Code)
		}

		linkEvents := func(t *testing.T) []models.VulnEvent {
			var events []models.VulnEvent
			require.NoError(t, f.DB.Joins("JOIN dependency_vulns dv ON dv.id = vuln_events.dependency_vuln_id").
				Where("dv.asset_id = ? AND vuln_events.type IN ?", asset.ID, []dtos.VulnEventType{dtos.EventTypeDetectedInArtifact, dtos.EventTypeFixedInArtifact}).
				Order("vuln_events.created_at ASC").Find(&events).Error)
			return events
		}

		assertDaemonKeepsLinks := func(t *testing.T) {
			before := linkEvents(t)
			for range 3 {
				require.NoError(t, f.CreateDaemonRunner().ScanAllAssets(context.Background()))
			}
			after := linkEvents(t)
			for _, ev := range after[len(before):] {
				t.Logf("daemon wrote %s for artifact %s at %s", ev.Type, ev.ArtifactID, ev.CreatedAt)
			}
			assert.Len(t, after, len(before), "daemon must not change the artifact links the last scan left behind")
		}

		t.Run("vuln removed from one of two artifacts", func(t *testing.T) {
			scan(t, "artifact-amd64", "container", sbomWithVulnerability())
			scan(t, "artifact-arm64", "container", sbomWithVulnerability())
			scan(t, "artifact-amd64", "container", emptySbom())

			events := linkEvents(t)
			require.NotEmpty(t, events)
			assert.Equal(t, dtos.EventTypeFixedInArtifact, events[len(events)-1].Type)
			assertDaemonKeepsLinks(t)
		})

		t.Run("vuln removed from one of two origins of the same artifact", func(t *testing.T) {
			scan(t, "artifact-source", "container", sbomWithVulnerability())
			scan(t, "artifact-source", "source", sbomWithVulnerability())
			before := linkEvents(t)
			scan(t, "artifact-source", "container", emptySbom())

			after := linkEvents(t)
			for _, ev := range after[len(before):] {
				t.Logf("scan wrote %s for artifact %s at %s", ev.Type, ev.ArtifactID, ev.CreatedAt)
			}
			assert.Len(t, after, len(before), "the source sbom still contains the vuln, the link must stay")
			assertDaemonKeepsLinks(t)
		})

		t.Run("component paths below the limit but merkle paths above it", func(t *testing.T) {
			scan(t, "artifact-npm-nested", "container", sbomWithDuplicatedParentNodes(normalizeMaxPathsPlusOne))

			var vulns []models.DependencyVuln
			require.NoError(t, f.DB.Preload("Artifacts").Where("asset_id = ? AND component_purl = ?", asset.ID, "pkg:golang/github.com/open-policy-agent/opa@v0.68.0").Find(&vulns).Error)
			for _, v := range vulns {
				t.Logf("after scan: vuln %s path %v artifacts %d", v.ID, v.VulnerabilityPath, len(v.Artifacts))
			}

			assertDaemonKeepsLinks(t)

			require.NoError(t, f.DB.Preload("Artifacts").Where("asset_id = ? AND component_purl = ?", asset.ID, "pkg:golang/github.com/open-policy-agent/opa@v0.68.0").Find(&vulns).Error)
			for _, v := range vulns {
				t.Logf("after daemon: vuln %s path %v artifacts %d", v.ID, v.VulnerabilityPath, len(v.Artifacts))
			}
		})
	})
}

type pubSubInlineBroker struct {
	*events.InlineBroker
	subscribers map[events.PubSubTopic][]func(context.Context, json.RawMessage)
}

func (b *pubSubInlineBroker) Subscribe(topic events.PubSubTopic, handler func(context.Context, json.RawMessage)) error {
	b.subscribers[topic] = append(b.subscribers[topic], handler)
	return nil
}

func (b *pubSubInlineBroker) Publish(ctx context.Context, topic events.PubSubTopic, _ any) error {
	for _, handler := range b.subscribers[topic] {
		handler(ctx, nil)
	}
	return nil
}

func TestArtifactLinkDoesNotFlapForAliasedCVEs(t *testing.T) {
	broker := &pubSubInlineBroker{InlineBroker: events.NewInlineBroker(), subscribers: map[events.PubSubTopic][]func(context.Context, json.RawMessage){}}
	WithTestAppOptions(t, "../initdb.sql", TestAppOptions{Broker: broker}, func(f *TestFixture) {
		app := echo.New()
		org, project, asset, _ := f.CreateOrgProjectAssetAndVersion()
		const crossSpawn = "pkg:npm/cross-spawn@7.0.6"

		scan := func(t *testing.T, artifactName string) {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/vulndb/scan/normalized-sboms", sbomWithComponent(crossSpawn))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Artifact-Name", artifactName)
			req.Header.Set("X-Asset-Default-Branch", "main")
			req.Header.Set("X-Asset-Ref", "main")
			req.Header.Set("X-Origin", "container")
			ctx := app.NewContext(req, recorder)
			shared.SetAsset(ctx, asset)
			shared.SetProject(ctx, project)
			shared.SetOrg(ctx, org)
			shared.SetSession(ctx, NewUserSession(t, "abc"))
			require.NoError(t, f.App.ScanController.ScanDependencyVulnFromProject(ctx))
			require.Equal(t, 200, recorder.Code)
		}

		logLinks := func(t *testing.T, stage string) []models.VulnEvent {
			var vulns []models.DependencyVuln
			require.NoError(t, f.DB.Preload("Artifacts").Where("asset_id = ?", asset.ID).Order("cve_id").Find(&vulns).Error)
			for _, v := range vulns {
				names := make([]string, 0, len(v.Artifacts))
				for _, a := range v.Artifacts {
					names = append(names, a.ArtifactName)
				}
				t.Logf("%s: %s state=%s artifacts=%v", stage, v.CVEID, v.State, names)
			}
			var events []models.VulnEvent
			require.NoError(t, f.DB.Joins("JOIN dependency_vulns dv ON dv.id = vuln_events.dependency_vuln_id").
				Where("dv.asset_id = ? AND vuln_events.type IN ?", asset.ID, []dtos.VulnEventType{dtos.EventTypeDetectedInArtifact, dtos.EventTypeFixedInArtifact}).
				Order("vuln_events.created_at ASC").Find(&events).Error)
			return events
		}

		ghsa := models.CVE{CVE: "GHSA-m6qr-m48x-3xhh", CVSS: 8.3}
		require.NoError(t, f.DB.Create(&ghsa).Error)
		affected, err := createTestAffectedComponent(crossSpawn, []models.CVE{ghsa})
		require.NoError(t, err)
		require.NoError(t, f.DB.Create(&affected).Error)

		scan(t, "artifact-amd64")
		scan(t, "artifact-arm64")
		logLinks(t, "before alias")

		cve := models.CVE{CVE: "CVE-2026-137198", CVSS: 8.3}
		require.NoError(t, f.DB.Create(&cve).Error)
		require.NoError(t, f.DB.Model(&affected).Association("CVE").Append(&cve))
		require.NoError(t, f.DB.Create(&[]models.CVERelationship{
			{SourceCVE: ghsa.CVE, TargetCVE: cve.CVE, RelationshipType: "alias"},
			{SourceCVE: cve.CVE, TargetCVE: ghsa.CVE, RelationshipType: "alias"},
		}).Error)
		require.NoError(t, f.App.Broker.Publish(context.Background(), events.VulnDBUpdated, nil))
		require.NoError(t, f.CreateDaemonRunner().ScanAllAssets(context.Background()))

		scan(t, "artifact-arm64")
		before := logLinks(t, "after scan")

		for range 3 {
			require.NoError(t, f.CreateDaemonRunner().ScanAllAssets(context.Background()))
		}

		after := logLinks(t, "after daemon")
		for _, ev := range after[len(before):] {
			t.Logf("daemon wrote %s for artifact %s at %s", ev.Type, ev.ArtifactID, ev.CreatedAt)
		}
		assert.Len(t, after, len(before), "daemon must not re-link a vuln the scan dropped in favour of its alias")
	})
}

func sbomWithComponent(purl string) io.Reader {
	content, err := json.Marshal(map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"version":      1,
		"metadata":     map[string]any{"component": map[string]any{"bom-ref": "root", "type": "application", "name": "."}},
		"components":   []map[string]any{{"bom-ref": purl, "type": "library", "name": purl, "purl": purl}},
		"dependencies": []map[string]any{{"ref": "root", "dependsOn": []string{purl}}, {"ref": purl, "dependsOn": []string{}}},
	})
	if err != nil {
		panic(err)
	}
	return bytes.NewReader(content)
}

const normalizeMaxPathsPlusOne = 12

func sbomWithDuplicatedParentNodes(parents int) io.Reader {
	const root = "root"
	const opa = "pkg:golang/github.com/open-policy-agent/opa@v0.68.0"
	const wrapper = "pkg:golang/example.com/wrapper@v1.0.0"

	components := []map[string]any{{"bom-ref": opa, "type": "library", "name": "github.com/open-policy-agent/opa", "version": "v0.68.0", "purl": opa}}
	dependencies := []map[string]any{{"ref": opa, "dependsOn": []string{}}}
	rootDeps := make([]string, 0, parents)
	for i := range parents {
		wrapperRef := fmt.Sprintf("wrapper-%d", i)
		filler := fmt.Sprintf("pkg:golang/example.com/filler-%d@v1.0.0", i)
		components = append(components,
			map[string]any{"bom-ref": wrapperRef, "type": "library", "name": "example.com/wrapper", "version": "v1.0.0", "purl": wrapper},
			map[string]any{"bom-ref": filler, "type": "library", "name": fmt.Sprintf("example.com/filler-%d", i), "version": "v1.0.0", "purl": filler},
		)
		dependencies = append(dependencies,
			map[string]any{"ref": wrapperRef, "dependsOn": []string{opa, filler}},
			map[string]any{"ref": filler, "dependsOn": []string{}},
		)
		rootDeps = append(rootDeps, wrapperRef)
	}
	dependencies = append(dependencies, map[string]any{"ref": root, "dependsOn": rootDeps})

	content, err := json.Marshal(map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"version":      1,
		"metadata":     map[string]any{"component": map[string]any{"bom-ref": root, "type": "application", "name": "."}},
		"components":   components,
		"dependencies": dependencies,
	})
	if err != nil {
		panic(err)
	}
	return bytes.NewReader(content)
}
