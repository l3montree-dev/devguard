// Copyright (C) 2024 Tim Bastin, l3montree GmbH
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

package services

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/integrations/commonint"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/statemachine"
	"github.com/l3montree-dev/devguard/vulndb"
	"github.com/lib/pq"
	"gorm.io/gorm/clause"

	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/database/repositories"

	"github.com/l3montree-dev/devguard/utils"
)

type DependencyVulnService struct {
	dependencyVulnRepository shared.DependencyVulnRepository
	vulnEventRepository      shared.VulnEventRepository
	thirdPartyIntegration    shared.IntegrationAggregate
	assetVersionRepository   shared.AssetVersionRepository
}

var _ shared.DependencyVulnService = (*DependencyVulnService)(nil)

const ticketSyncWindow = 48 * time.Hour

func NewDependencyVulnService(dependencyVulnRepository shared.DependencyVulnRepository, vulnEventRepository shared.VulnEventRepository, thirdPartyIntegration shared.IntegrationAggregate, assetVersionRepository shared.AssetVersionRepository) *DependencyVulnService {
	return &DependencyVulnService{
		dependencyVulnRepository: dependencyVulnRepository,
		vulnEventRepository:      vulnEventRepository,
		thirdPartyIntegration:    thirdPartyIntegration,
		assetVersionRepository:   assetVersionRepository,
	}
}

// sortByHash brings new vulns into the order of their future id, so that parallel scans which detect
// the same vulns insert them in the same order and do not deadlock.
func sortByHash(vulns []models.DependencyVuln) {
	type hashedVuln struct {
		hash uuid.UUID
		vuln models.DependencyVuln
	}
	hashed := utils.Map(vulns, func(v models.DependencyVuln) hashedVuln { return hashedVuln{v.CalculateHash(), v} })
	slices.SortFunc(hashed, func(a, b hashedVuln) int { return bytes.Compare(a.hash[:], b.hash[:]) })
	for i := range hashed {
		vulns[i] = hashed[i].vuln
	}
}

type artifactLink struct {
	ArtifactID       uuid.UUID
	DependencyVulnID uuid.UUID
}

// saveArtifactAssociations bulk-inserts rows into artifact_dependency_vulns.
// SaveBatchBestEffort omits associations, so callers that create new vulns with
// artifacts must call this explicitly.
// Only the links which did not exist before are returned.
func saveArtifactAssociations(tx shared.DB, vulns []models.DependencyVuln) ([]artifactLink, error) {
	rows := make([]artifactLink, 0, len(vulns))
	for _, v := range vulns {
		hash := v.CalculateHash()
		for _, a := range v.Artifacts {
			rows = append(rows, artifactLink{a.ID, hash})
		}
	}
	if len(rows) == 0 {
		return nil, nil
	}

	created := make([]artifactLink, 0, len(rows))
	placeholders := strings.TrimSuffix(strings.Repeat("(?, ?),", len(rows)), ",")
	err := tx.Raw(
		"INSERT INTO artifact_dependency_vulns (artifact_id, dependency_vuln_id) VALUES "+
			placeholders+
			" ON CONFLICT DO NOTHING RETURNING artifact_id, dependency_vuln_id",
		utils.Flat(utils.Map(rows, func(r artifactLink) []any {
			return []any{r.ArtifactID, r.DependencyVulnID}
		}))...,
	).Scan(&created).Error
	return created, err
}

func detectedInArtifactEvents(links []artifactLink, userID string, userAgent *string) []models.VulnEvent {
	return utils.Map(links, func(l artifactLink) models.VulnEvent {
		return models.NewDetectedInArtifactEvent(l.DependencyVulnID, dtos.VulnTypeDependencyVuln, userID, l.ArtifactID, userAgent)
	})
}

func (s *DependencyVulnService) UserFixedDependencyVulns(ctx context.Context, tx shared.DB, userID string, userAgent *string, dependencyVulns []models.DependencyVuln, assetVersion models.AssetVersion, asset models.Asset) error {
	// we are not creating fixed or reopened events, if the user is "system", because this can only happen if there is a problem with the scanner or the database.
	if len(dependencyVulns) == 0 || userID == "system" {
		return nil
	}

	// create a new VulnEvent for each fixed dependencyVuln
	events := make([]models.VulnEvent, len(dependencyVulns))

	for i, dependencyVuln := range dependencyVulns {
		ev := models.NewFixedEvent(dependencyVuln.CalculateHash(), dtos.VulnTypeDependencyVuln, userID, false, userAgent)
		// apply the event on the dependencyVuln
		statemachine.Apply(&dependencyVulns[i], ev)
		events[i] = ev
	}

	err := s.dependencyVulnRepository.SaveBatch(ctx, tx, dependencyVulns)
	if err != nil {
		return err
	}
	return s.vulnEventRepository.SaveBatch(ctx, tx, events)
}

func (s *DependencyVulnService) UserReopenedToOpen(ctx context.Context, tx shared.DB, userID string, userAgent *string, dependencyVulns []models.DependencyVuln) error {
	// we are not creating fixed or reopened events, if the user is "system", because this can only happen if there is a problem with the scanner or the database.
	if len(dependencyVulns) == 0 || userID == "system" {
		return nil
	}

	events := make([]models.VulnEvent, len(dependencyVulns))
	for i := range dependencyVulns {
		ev := models.NewReopenedEvent(dependencyVulns[i].CalculateHash(), dtos.VulnTypeDependencyVuln, userID, "", false, userAgent)
		statemachine.Apply(&dependencyVulns[i], ev)
		events[i] = ev
	}

	err := s.dependencyVulnRepository.SaveBatch(ctx, tx, dependencyVulns)
	if err != nil {
		return err
	}
	return s.vulnEventRepository.SaveBatch(ctx, tx, events)
}

func (s *DependencyVulnService) UserDetectedExistingVulnOnDifferentBranch(ctx context.Context, tx shared.DB, dependencyVulns []statemachine.BranchVulnMatch[*models.DependencyVuln], assetVersion models.AssetVersion, asset models.Asset) error {
	if len(dependencyVulns) == 0 {
		return nil
	}

	vulns := utils.Map(dependencyVulns, func(el statemachine.BranchVulnMatch[*models.DependencyVuln]) models.DependencyVuln {
		return *el.CurrentBranchVuln
	})

	events := utils.Map(dependencyVulns, func(el statemachine.BranchVulnMatch[*models.DependencyVuln]) []models.VulnEvent {
		return el.EventsToCopy
	})

	sortByHash(vulns)

	// gorm would otherwise insert the artifact links itself and saveArtifactAssociations could not tell which ones are new
	err := s.dependencyVulnRepository.SaveBatch(ctx, withoutAssociations(tx), vulns)
	if err != nil {
		return err
	}

	links, err := saveArtifactAssociations(tx, vulns)
	if err != nil {
		return err
	}

	return s.vulnEventRepository.SaveBatch(ctx, tx, append(utils.Flat(events), detectedInArtifactEvents(links, "system", nil)...))
}

func (s *DependencyVulnService) UserDetectedDependencyVulns(ctx context.Context, tx shared.DB, userID string, userAgent *string, dependencyVulns []models.DependencyVuln, assetVersion models.AssetVersion, asset models.Asset) error {
	if len(dependencyVulns) == 0 {
		return nil
	}

	sortByHash(dependencyVulns)

	// create a new VulnEvent for each detected dependencyVuln
	events := make([]models.VulnEvent, len(dependencyVulns))
	e := asset.Environmental

	for i, dependencyVuln := range dependencyVulns {
		depth := max(len(dependencyVuln.VulnerabilityPath), 1)
		riskReport := vulndb.RawRisk(dependencyVuln.CVE, e, depth)
		ev := models.NewDetectedEvent(dependencyVuln.CalculateHash(), dtos.VulnTypeDependencyVuln, userID, false, userAgent)
		dependencyVulns[i].SetRawRiskAssessment(riskReport.Risk)
		dependencyVulns[i].RiskRecalculatedAt = time.Now()
		// apply the event on the dependencyVuln
		statemachine.Apply(&dependencyVulns[i], ev)
		events[i] = ev
	}

	// run the updates in the transaction to keep a valid state
	err := s.dependencyVulnRepository.SaveBatch(ctx, withoutAssociations(tx), dependencyVulns)
	if err != nil {
		return err
	}
	links, err := saveArtifactAssociations(tx, dependencyVulns)
	if err != nil {
		return err
	}
	err = s.vulnEventRepository.SaveBatch(ctx, tx, append(events, detectedInArtifactEvents(links, userID, userAgent)...))
	if err != nil {
		return err
	}

	return nil
}

func (s *DependencyVulnService) UserDetectedDependencyVulnInAnotherArtifact(ctx context.Context, tx shared.DB, vulnerabilities []models.DependencyVuln, artifact models.Artifact) error {
	if len(vulnerabilities) == 0 {
		return nil
	}

	events := make([]models.VulnEvent, 0, len(vulnerabilities))
	for i := range vulnerabilities {
		alreadyAssociated := false
		for _, a := range vulnerabilities[i].Artifacts {
			if a.ID == artifact.ID {
				alreadyAssociated = true
				break
			}
		}
		if !alreadyAssociated {
			vulnerabilities[i].Artifacts = append(vulnerabilities[i].Artifacts, artifact)
			res := tx.Exec("INSERT INTO artifact_dependency_vulns (artifact_id, dependency_vuln_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
				artifact.ID, vulnerabilities[i].CalculateHash())
			if res.Error != nil {
				return res.Error
			}
			// the preloaded artifacts might be stale - only a really inserted row is a new link
			if res.RowsAffected > 0 {
				events = append(events, models.NewDetectedInArtifactEvent(vulnerabilities[i].CalculateHash(), dtos.VulnTypeDependencyVuln, "system", artifact.ID, nil))
			}
		}
	}

	err := s.dependencyVulnRepository.SaveBatch(ctx, tx, vulnerabilities)
	if err != nil {
		return err
	}
	return s.vulnEventRepository.SaveBatch(ctx, tx, events)
}

func (s *DependencyVulnService) UserDidNotDetectDependencyVulnInArtifactAnymore(ctx context.Context, tx shared.DB, vulnerabilities []models.DependencyVuln, artifact models.Artifact) error {
	if len(vulnerabilities) == 0 {
		return nil
	}

	vulnIDs := make([]string, len(vulnerabilities))

	for i := range vulnerabilities {
		filtered := make([]models.Artifact, 0, len(vulnerabilities[i].Artifacts))
		for _, a := range vulnerabilities[i].Artifacts {
			if a.ID != artifact.ID {
				filtered = append(filtered, a)
			}
		}
		vulnerabilities[i].Artifacts = filtered

		vulnIDs[i] = vulnerabilities[i].CalculateHash().String()
	}

	var removedVulnIDs []uuid.UUID
	if err := tx.Raw(`DELETE FROM artifact_dependency_vulns
		WHERE dependency_vuln_id = ANY (?::uuid[])
			AND artifact_id = ?
		RETURNING dependency_vuln_id`,
		pq.Array(vulnIDs), artifact.ID).Scan(&removedVulnIDs).Error; err != nil {
		return err
	}
	err := s.dependencyVulnRepository.SaveBatch(ctx, tx, vulnerabilities)
	if err != nil {
		return err
	}
	events := utils.Map(removedVulnIDs, func(vulnID uuid.UUID) models.VulnEvent {
		return models.NewFixedInArtifactEvent(vulnID, dtos.VulnTypeDependencyVuln, "system", artifact.ID, nil)
	})
	return s.vulnEventRepository.SaveBatch(ctx, tx, events)
}

func withoutAssociations(tx shared.DB) shared.DB {
	return tx.Omit(clause.Associations)
}

func (s *DependencyVulnService) RecalculateRawRiskAssessment(ctx context.Context, tx shared.DB, userID string, dependencyVulns []models.DependencyVuln, justification string, asset models.Asset) ([]models.DependencyVuln, error) {
	if len(dependencyVulns) == 0 {
		return nil, nil
	}

	env := asset.Environmental

	// create a new VulnEvent for each updated dependencyVuln

	events := make([]models.VulnEvent, 0)
	changed := make([]models.DependencyVuln, 0)
	unchangedIDs := make([]string, 0)
	now := time.Now()

	for i, dependencyVuln := range dependencyVulns {
		oldRiskAssessment := dependencyVuln.RiskAssessment
		depth := max(len(dependencyVuln.VulnerabilityPath), 1)
		newRiskAssessment := vulndb.RawRisk(dependencyVuln.CVE, env, depth)
		dependencyVulns[i].RiskRecalculatedAt = now

		if oldRiskAssessment == nil || *oldRiskAssessment != newRiskAssessment.Risk {
			ev := models.NewRawRiskAssessmentUpdatedEvent(dependencyVuln.CalculateHash(), dtos.VulnTypeDependencyVuln, userID, justification)
			dependencyVulns[i].SetRawRiskAssessment(newRiskAssessment.Risk)
			// apply the event on the dependencyVuln
			statemachine.Apply(&dependencyVulns[i], ev)
			events = append(events, ev)
			changed = append(changed, dependencyVulns[i])
		} else {
			unchangedIDs = append(unchangedIDs, dependencyVulns[i].ID.String())
		}
	}

	// rewriting every row of an unchanged vuln just to bump the timestamp produces huge upserts - one array parameter is enough
	save := func(tx shared.DB) error {
		// the unchanged and the changed vulns are updated one after the other
		ids := utils.Map(dependencyVulns, func(v models.DependencyVuln) string { return v.CalculateHash().String() })
		if err := repositories.LockDependencyVulns(ctx, tx, tx.Raw("SELECT unnest(?::uuid[])", pq.Array(ids))); err != nil {
			return err
		}
		if len(unchangedIDs) > 0 {
			if err := tx.Exec("UPDATE dependency_vulns SET risk_recalculated_at = ? WHERE id = ANY(?::uuid[])", now, pq.Array(unchangedIDs)).Error; err != nil {
				return fmt.Errorf("could not update risk recalculation time: %v", err)
			}
		}
		if err := s.dependencyVulnRepository.SaveBatch(ctx, withoutAssociations(tx), changed); err != nil {
			return fmt.Errorf("could not save dependencyVulns: %v", err)
		}
		if err := s.vulnEventRepository.SaveBatch(ctx, tx, events); err != nil {
			return fmt.Errorf("could not save events: %v", err)
		}
		return nil
	}

	// saving the dependencyVulns and the events HAS to be done in the same transaction
	// it is crucial to maintain a consistent audit log of events
	if tx == nil {
		if err := s.dependencyVulnRepository.Transaction(ctx, save); err != nil {
			return nil, fmt.Errorf("could not recalculate raw risk assessment: %v", err)
		}
		return dependencyVulns, nil
	}

	if err := save(tx); err != nil {
		return nil, err
	}
	return dependencyVulns, nil
}

func (s *DependencyVulnService) CreateVulnEventAndApply(ctx context.Context, tx shared.DB, assetID uuid.UUID, userID string, dependencyVuln *models.DependencyVuln, vulnEventType dtos.VulnEventType, justification string, mechanicalJustification dtos.MechanicalJustificationType, assetVersionName string, userAgent *string) (models.VulnEvent, error) {
	if tx == nil {
		var ev models.VulnEvent
		var err error
		// we are not part of a parent transaction - create a new one
		err = s.dependencyVulnRepository.Transaction(ctx, func(d shared.DB) error {
			ev, err = s.createVulnEventAndApply(ctx, d, assetID, userID, dependencyVuln, vulnEventType, justification, mechanicalJustification, userAgent)
			return err
		})
		return ev, err
	}
	return s.createVulnEventAndApply(ctx, tx, assetID, userID, dependencyVuln, vulnEventType, justification, mechanicalJustification, userAgent)
}

func (s *DependencyVulnService) createVulnEventAndApply(ctx context.Context, tx shared.DB, assetID uuid.UUID, userID string, dependencyVuln *models.DependencyVuln, vulnEventType dtos.VulnEventType, justification string, mechanicalJustification dtos.MechanicalJustificationType, userAgent *string) (models.VulnEvent, error) {
	var ev models.VulnEvent
	switch vulnEventType {
	case dtos.EventTypeAccepted:
		ev = models.NewAcceptedEvent(dependencyVuln.CalculateHash(), dtos.VulnTypeDependencyVuln, userID, justification, false, userAgent)
	case dtos.EventTypeFalsePositive:
		ev = models.NewFalsePositiveEvent(dependencyVuln.CalculateHash(), dtos.VulnTypeDependencyVuln, userID, justification, mechanicalJustification, false, userAgent)
	case dtos.EventTypeDetected:
		ev = models.NewDetectedEvent(dependencyVuln.CalculateHash(), dtos.VulnTypeDependencyVuln, userID, false, userAgent)
	case dtos.EventTypeReopened:
		ev = models.NewReopenedEvent(dependencyVuln.CalculateHash(), dtos.VulnTypeDependencyVuln, userID, justification, false, userAgent)
	case dtos.EventTypeComment:
		ev = models.NewCommentEvent(dependencyVuln.CalculateHash(), dtos.VulnTypeDependencyVuln, userID, justification, false, userAgent)
	case dtos.EventTypeFixed:
		ev = models.NewFixedEvent(dependencyVuln.CalculateHash(), dtos.VulnTypeDependencyVuln, userID, false, userAgent)
	}

	// Apply the event to the original vuln
	err := s.dependencyVulnRepository.ApplyAndSave(ctx, tx, dependencyVuln, &ev)
	if err != nil {
		return ev, err
	}

	return ev, nil
}

func (s *DependencyVulnService) SyncAllIssues(ctx context.Context, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, userAgent *string) error {
	// get all dependencyVulns for the assetVersion
	vulnList, err := s.dependencyVulnRepository.GetDependencyVulnsByAssetVersion(ctx, nil, assetVersion.ID, nil)
	if err != nil {
		return fmt.Errorf("could not get dependencyVulns by asset version: %w", err)
	}
	vulnList = utils.Filter(vulnList, func(v models.DependencyVuln) bool {
		return v.NeedsTicketSync(ticketSyncWindow)
	})

	if len(vulnList) == 0 {
		slog.Info("no recently changed dependency vulnerabilities found for asset version", "assetVersionName", assetVersion.Name)
		return nil
	}

	// Check for duplicate vulnerability IDs in the list
	seen := make(map[uuid.UUID]int)
	for _, vuln := range vulnList {
		seen[vuln.ID]++
	}
	for id, count := range seen {
		if count > 1 {
			slog.Warn("duplicate vulnerability detected in vulnList", "vulnID", id, "count", count, "assetVersion", assetVersion.Name)
		}
	}

	return s.SyncIssues(ctx, org, project, asset, assetVersion, vulnList, userAgent)
}

func (s *DependencyVulnService) SyncIssues(ctx context.Context, org models.Org, project models.Project, asset models.Asset, assetVersion models.AssetVersion, vulnList []models.DependencyVuln, userAgent *string) error {
	if os.Getenv("DISABLE_TICKET_SYNC") == "true" {
		slog.Info("ticket sync is disabled via DISABLE_TICKET_SYNC environment variable")
		return nil
	}
	// Deduplicate vulnerabilities by ID to prevent creating multiple tickets
	vulnMap := make(map[uuid.UUID]models.DependencyVuln)
	for _, vuln := range vulnList {
		if _, exists := vulnMap[vuln.ID]; !exists {
			vulnMap[vuln.ID] = vuln
		}
	}

	refs, err := commonint.LoadRefs(ctx, s.assetVersionRepository, asset.ID)
	if err != nil {
		return err
	}

	errgroup := utils.ErrGroup[any](10)
	for _, vulnerability := range vulnMap {
		if vulnerability.TicketID == nil {
			// ask if we should create an issue AFTER checking if a ticket already exists - this way, we keep manually created tickets up to date.
			if !commonint.ShouldCreateThisIssue(asset, &vulnerability, refs) {
				continue
			}
			errgroup.Go(func() (any, error) {
				err := s.createIssue(ctx, vulnerability, asset, assetVersion.Slug, org.Slug, project.Slug, "Risk exceeds predefined threshold", "system", userAgent)
				return nil, err
			})
		} else {
			errgroup.Go(func() (any, error) {
				err := s.updateIssue(ctx, org, project, asset, assetVersion.Slug, vulnerability, &refs, userAgent)
				return nil, err
			})
		}
	}

	_, err = errgroup.WaitAndCollect()
	return err
}

// function to remove duplicate code from the different cases of the createIssuesForVulns function
func (s *DependencyVulnService) createIssue(ctx context.Context, vulnerability models.DependencyVuln, asset models.Asset, assetVersionSlug string, orgSlug string, projectSlug string, justification string, userID string, userAgent *string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	return s.thirdPartyIntegration.CreateIssue(ctx, asset, assetVersionSlug, &vulnerability, projectSlug, orgSlug, justification, userID, userAgent)
}

func (s *DependencyVulnService) updateIssue(ctx context.Context, org models.Org, project models.Project, asset models.Asset, assetVersionSlug string, vulnerability models.DependencyVuln, refs *celrules.Refs, userAgent *string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	err := s.thirdPartyIntegration.UpdateIssue(ctx, org, project, asset, assetVersionSlug, &vulnerability, refs, userAgent)
	if err != nil {
		return err
	}
	return nil
}

// returns 1 vuln for each unique CVE in the asset. The chosen vuln per CVE-ID is determined by compareFunc (if compareFunc = true , newVuln will be the new leader)
func (s *DependencyVulnService) GetAllUniqueCVEsForAsset(ctx context.Context, assetID uuid.UUID, compareFunc func(existingLeader models.DependencyVuln, newVuln models.DependencyVuln) bool) ([]models.DependencyVuln, error) {
	allVulns, err := s.dependencyVulnRepository.GetAllVulnsByAssetID(ctx, nil, assetID)
	if err != nil {
		return nil, err
	}

	// deduplicate slice by CVE-ID and use the compare Func to filter the leader per CVE
	cveIDToOldestVuln := make(map[string]models.DependencyVuln, len(allVulns))
	for _, newVuln := range allVulns {
		currentVulnForCVE, ok := cveIDToOldestVuln[newVuln.CVEID]
		if !ok {
			cveIDToOldestVuln[newVuln.CVEID] = newVuln
		} else {
			if compareFunc(currentVulnForCVE, newVuln) {
				cveIDToOldestVuln[newVuln.CVEID] = newVuln
			}
		}
	}

	// clear old slice contents and fill it with the filtered vulns
	allVulns = allVulns[:0]
	for _, vuln := range cveIDToOldestVuln {
		allVulns = append(allVulns, vuln)
	}
	return allVulns, nil
}
