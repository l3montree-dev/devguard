package services

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/normalize"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// celFor builds a CEL expression that matches a specific CVE ID and path pattern,
// mirroring how transformers build VEXRule.CELExpression for tests.
func celFor(cveID string, pattern []string) string {
	return celrules.ToCELExpression(cveID, celrules.PathPattern(pattern))
}

func TestCreateVulnEventFromVEXRule(t *testing.T) {
	// This tests the internal function createVulnEventFromVEXRule
	assetID := uuid.New()
	testVuln := models.DependencyVuln{
		Vulnerability: models.Vulnerability{
			ID:      uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff"),
			AssetID: assetID,
			State:   dtos.VulnStateOpen,
		},
		CVEID: "CVE-2024-1234",
	}

	cases := []struct {
		name      string
		eventType dtos.VulnEventType
		wantError bool
	}{
		{
			name:      "false positive event",
			eventType: dtos.EventTypeFalsePositive,
		},
		{
			name:      "accepted event",
			eventType: dtos.EventTypeAccepted,
		},
		{
			name:      "comment event",
			eventType: dtos.EventTypeComment,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := &models.VEXRule{
				EventType:     tc.eventType,
				Justification: "test justification",
				CreatedByID:   "test-user",
			}

			// Call the internal function
			event, err := createVulnEventFromVEXRule(testVuln, rule)
			if tc.wantError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, rule.Justification, *event.Justification)
			}
		})
	}
}

func TestIsVulnInTargetState(t *testing.T) {
	// Note: isVulnInTargetState is currently unexported, so we test it indirectly
	// through the ApplyRulesToExistingVulns behavior or write integration tests

	// For now, we can document the expected behavior here
	t.Run("vulnerability state matching", func(t *testing.T) {
		// False positive
		fpVuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{State: dtos.VulnStateFalsePositive},
		}
		fpRule := &models.VEXRule{EventType: dtos.EventTypeFalsePositive}
		// Should skip (already in target state)

		// Fixed
		fixedVuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{State: dtos.VulnStateFixed},
		}
		fixedRule := &models.VEXRule{EventType: dtos.EventTypeFixed}
		// Should skip (already in target state)

		// Accepted
		acceptedVuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{State: dtos.VulnStateAccepted},
		}
		acceptedRule := &models.VEXRule{EventType: dtos.EventTypeAccepted}
		// Should skip (already in target state)

		// Different states should be updated
		openVuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{State: dtos.VulnStateOpen},
		}
		fpRule2 := &models.VEXRule{EventType: dtos.EventTypeFalsePositive}
		// Should update open -> false positive

		assert.NotNil(t, fpVuln)
		assert.NotNil(t, fpRule)
		assert.NotNil(t, fixedVuln)
		assert.NotNil(t, fixedRule)
		assert.NotNil(t, acceptedVuln)
		assert.NotNil(t, acceptedRule)
		assert.NotNil(t, openVuln)
		assert.NotNil(t, fpRule2)
	})
}

// TestIsVexEventAlreadyAppliedPointerComparison demonstrates that shouldApplyVexEvent
// fails to detect duplicates because Justification is *string and == compares pointer addresses.
func TestIsVexEventAlreadyAppliedPointerComparison(t *testing.T) {
	justificationA := "not_affected"
	justificationB := "not_affected" // same value, different pointer

	existingEvent := models.VulnEvent{
		Type:          dtos.EventTypeFalsePositive,
		Justification: &justificationA,
	}

	newEvent := models.VulnEvent{
		Type:          dtos.EventTypeFalsePositive,
		Justification: &justificationB,
	}

	vuln := models.DependencyVuln{
		// the event has to have landed on the vuln as well - an event whose state
		// write was lost is deliberately not treated as applied
		Vulnerability: models.Vulnerability{State: dtos.VulnStateFalsePositive},
		Events:        []models.VulnEvent{existingEvent},
	}

	// This SHOULD return true (same type + same justification string),
	// but returns false because &justificationA != &justificationB.
	assert.False(t, shouldApplyVexEvent(vuln, newEvent),
		"should detect duplicate event with same type and justification value")
}

// TestIsVexEventAlreadyAppliedStateDiverged covers the case where the event row was
// written but the state write that belongs to it was lost. The rule has to be applied
// again, otherwise the vuln stays in the wrong state forever - every later run would
// see the matching last event and skip it.
func TestIsVexEventAlreadyAppliedStateDiverged(t *testing.T) {
	justification := "not_affected"

	appliedEvent := models.VulnEvent{
		Type:          dtos.EventTypeFalsePositive,
		Justification: &justification,
	}

	newEvent := models.VulnEvent{
		Type:          dtos.EventTypeFalsePositive,
		Justification: &justification,
	}

	t.Run("state diverged from the event - not applied", func(t *testing.T) {
		vuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{State: dtos.VulnStateOpen},
			Events:        []models.VulnEvent{appliedEvent},
		}
		assert.True(t, shouldApplyVexEvent(vuln, newEvent))
	})

	t.Run("state matches the event - applied", func(t *testing.T) {
		vuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{State: dtos.VulnStateFalsePositive},
			Events:        []models.VulnEvent{appliedEvent},
		}
		assert.False(t, shouldApplyVexEvent(vuln, newEvent))
	})

	t.Run("does not mutate the vuln it inspects", func(t *testing.T) {
		vuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{State: dtos.VulnStateOpen},
			Events:        []models.VulnEvent{appliedEvent},
		}
		shouldApplyVexEvent(vuln, newEvent)
		assert.Equal(t, dtos.VulnStateOpen, vuln.State)
	})
}

// TestVEXRuleEnabledBasedOnParanoidMode tests that VEX rules are enabled/disabled based on asset ParanoidMode
func TestVEXRuleEnabledBasedOnParanoidMode(t *testing.T) {
	testCases := []struct {
		name            string
		paranoidMode    bool
		expectedEnabled bool
	}{
		{
			name:            "ParanoidMode disabled - rules should be enabled",
			paranoidMode:    false,
			expectedEnabled: true,
		},
		{
			name:            "ParanoidMode enabled - rules should be disabled",
			paranoidMode:    true,
			expectedEnabled: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assetID := uuid.New()
			rules := []models.VEXRule{
				{
					AssetID:       assetID,
					VexSource:     "test",
					CELExpression: new(celFor("CVE-2024-0001", []string{"pkg:npm/lib@1.0.0"})),
				},
			}

			SetVEXRulesEnabledFromParanoidMode(rules, tc.paranoidMode)

			for _, rule := range rules {
				assert.Equal(t, tc.expectedEnabled, rule.Enabled,
					"rule Enabled should be %v when ParanoidMode is %v", tc.expectedEnabled, tc.paranoidMode)
			}
		})
	}
}

// TestApplyRulesToExistingVulnsOnlyAppliesEnabledRules tests that ApplyVEXRulesToVulns only applies enabled rules
func TestApplyRulesToExistingVulnsOnlyAppliesEnabledRules(t *testing.T) {
	assetID := uuid.New()

	// Create an enabled rule
	enabledRule := models.VEXRule{
		ID:            "enabled-rule",
		CELExpression: new(celFor("CVE-2024-1234", []string{"pkg:golang/vulnerable-lib@v1.0"})),
		EventType:     dtos.EventTypeFalsePositive,
		Justification: "Not affected",
		AssetID:       assetID,
		Enabled:       true,
		CreatedByID:   "test-user",
	}

	// Create a disabled rule
	disabledRule := models.VEXRule{
		ID:            "disabled-rule",
		CELExpression: new(celFor("CVE-2024-5678", []string{"pkg:golang/other-lib@v1.0"})),
		EventType:     dtos.EventTypeFalsePositive,
		Justification: "Also not affected",
		AssetID:       assetID,
		Enabled:       false,
		CreatedByID:   "test-user",
	}

	// Create matching vulnerabilities
	vulnForEnabledRule := models.DependencyVuln{
		Vulnerability: models.Vulnerability{
			ID:      uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff"),
			AssetID: assetID,
			State:   dtos.VulnStateOpen,
		},
		CVEID:             "CVE-2024-1234",
		VulnerabilityPath: []string{"pkg:golang/vulnerable-lib@v1.0"},
		ComponentPurl:     "pkg:golang/vulnerable-lib@v1.0",
	}

	vulnForDisabledRule := models.DependencyVuln{
		Vulnerability: models.Vulnerability{
			ID:      uuid.MustParse("ffffffff-ffff-ffff-ffff-fffffffffffe"),
			AssetID: assetID,
			State:   dtos.VulnStateOpen,
		},
		CVEID:             "CVE-2024-5678",
		VulnerabilityPath: []string{"pkg:golang/other-lib@v1.0"},
		ComponentPurl:     "pkg:golang/other-lib@v1.0",
	}

	// Apply both rules (one enabled, one disabled)
	updatedVulns, events, err := ApplyVEXRulesToVulns(context.Background(), []models.VEXRule{enabledRule, disabledRule}, []models.DependencyVuln{vulnForEnabledRule, vulnForDisabledRule}, nil)
	assert.NoError(t, err)

	// Verify only the vuln matching the enabled rule was updated
	assert.Len(t, updatedVulns, 1, "only one vuln should be updated (the one matching the enabled rule)")
	assert.Len(t, events, 1, "only one event should be created (for the enabled rule)")

	// Verify it's the correct vuln
	if len(updatedVulns) > 0 {
		assert.Equal(t, "CVE-2024-1234", updatedVulns[0].CVEID, "the updated vuln should match the enabled rule's CVE")
	}
}

// TestEnablingRuleAppliesItToVulns tests that when a previously disabled rule is enabled, it gets applied
func TestEnablingRuleAppliesItToVulns(t *testing.T) {
	assetID := uuid.New()

	// Start with a disabled rule
	rule := models.VEXRule{
		ID:            "test-rule",
		CELExpression: new(celFor("CVE-2024-1234", []string{"pkg:golang/vulnerable-lib@v1.0"})),
		EventType:     dtos.EventTypeFalsePositive,
		Justification: "Not affected",
		AssetID:       assetID,
		Enabled:       false, // Initially disabled
		CreatedByID:   "test-user",
	}

	// Create a matching vulnerability
	matchingVuln := models.DependencyVuln{
		Vulnerability: models.Vulnerability{
			ID:      uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff"),
			AssetID: assetID,
			State:   dtos.VulnStateOpen,
		},
		CVEID:             "CVE-2024-1234",
		VulnerabilityPath: []string{"pkg:golang/vulnerable-lib@v1.0"},
		ComponentPurl:     "pkg:golang/vulnerable-lib@v1.0",
	}

	// First, try to apply the disabled rule - should not produce any events
	updatedVulns, events, err := ApplyVEXRulesToVulns(context.Background(), []models.VEXRule{rule}, []models.DependencyVuln{matchingVuln}, nil)
	assert.NoError(t, err)
	assert.Empty(t, updatedVulns)
	assert.Empty(t, events)

	// Now enable the rule and apply again - this time events should be produced
	rule.Enabled = true

	updatedVulns, events, err = ApplyVEXRulesToVulns(context.Background(), []models.VEXRule{rule}, []models.DependencyVuln{matchingVuln}, nil)
	assert.NoError(t, err)

	// Verify that events were created when the rule was enabled
	assert.Len(t, updatedVulns, 1, "enabled rule should update the vuln")
	assert.Len(t, events, 1, "enabled rule should create an event")
	if len(events) > 0 {
		assert.Equal(t, dtos.EventTypeFalsePositive, events[0].Type, "event type should match rule's event type")
	}
}

// TestMatchVEXRulesComponentPurlWithAtSign verifies that rules with properly
// unescaped component PURLs (containing @) correctly match vulnerabilities, as CEL and as path pattern rule.
func TestMatchVEXRulesComponentPurlWithAtSign(t *testing.T) {
	celRule := models.VEXRule{
		ID:            "rule-at-sign",
		EventType:     dtos.EventTypeFalsePositive,
		CELExpression: new(celFor("CVE-2024-9999", []string{"pkg:npm/@myorg/myapp@1.0.0", "*", "pkg:npm/@myorg/vulnerable-lib@2.0.0"})),
	}
	pathPatternRule := transformer.ToPathPatternRule(celRule)
	require.True(t, pathPatternRule.IsPathPattern())

	vuln := models.DependencyVuln{
		CVEID: "CVE-2024-9999",
		// Vulnerability paths in the DB use unescaped @ signs
		VulnerabilityPath: []string{"pkg:npm/@myorg/myapp@1.0.0", "pkg:npm/@myorg/vulnerable-lib@2.0.0"},
		ComponentPurl:     "pkg:npm/@myorg/vulnerable-lib@2.0.0",
	}

	for _, rule := range []models.VEXRule{celRule, pathPatternRule} {
		result, err := MatchVEXRules(context.Background(), []models.DependencyVuln{vuln}, []models.VEXRule{rule}, nil)
		assert.NoError(t, err)
		assert.Len(t, result[vuln.ID], 1, "rule should match the vulnerability")
	}
}

// The artifacts are only loaded for a vuln whose match depends on the first element of the pattern being an artifact.
func TestMatchVEXRulesLoadsArtifactsOnlyWhenTheyDecide(t *testing.T) {
	rule := func(pattern ...schemas.PathElement) models.VEXRule {
		return models.VEXRule{ID: fmt.Sprint(pattern), Vulnerability: new("CVE-2024-1"), PathPattern: new(schemas.PathPattern(pattern))}
	}
	vuln := models.DependencyVuln{
		Vulnerability:     models.Vulnerability{ID: uuid.New()},
		CVEID:             "CVE-2024-1",
		AssetVersionName:  "main",
		VulnerabilityPath: []string{"pkg:npm/a@1.0.0", "pkg:npm/lib@1.0.0"},
	}
	artifactPurl := normalize.Purlify("app", "main")

	var loaded []uuid.UUID
	loader := func(_ context.Context, vulnIDs []uuid.UUID) (map[uuid.UUID][]models.Artifact, error) {
		loaded = append(loaded, vulnIDs...)
		return map[uuid.UUID][]models.Artifact{vuln.ID: {{ArtifactName: "app"}}}, nil
	}

	result, err := MatchVEXRules(context.Background(), []models.DependencyVuln{vuln}, []models.VEXRule{rule("*", "pkg:npm/lib@1.0.0")}, loader)
	require.NoError(t, err)
	assert.Len(t, result[vuln.ID], 1)
	assert.Empty(t, loaded, "a pattern starting with a wildcard never needs the artifacts")

	result, err = MatchVEXRules(context.Background(), []models.DependencyVuln{vuln}, []models.VEXRule{rule(schemas.PathElement(artifactPurl), "pkg:npm/a@1.0.0", "pkg:npm/lib@1.0.0")}, loader)
	require.NoError(t, err)
	assert.Len(t, result[vuln.ID], 1, "the artifact anchors the pattern at the root of the path")
	assert.Equal(t, []uuid.UUID{vuln.ID}, loaded)

	result, err = MatchVEXRules(context.Background(), []models.DependencyVuln{vuln}, []models.VEXRule{rule(schemas.PathElement(artifactPurl), "pkg:npm/lib@1.0.0")}, loader)
	require.NoError(t, err)
	assert.Empty(t, result[vuln.ID], "anchored at the root, the pattern skips a path element")
}

// TestApplyVEXRulesToVulnsReopensWhenComponentFixedVersionIsSet verifies that a
// VEX rule whose CEL expression checks vuln.componentFixedVersion != null
// reopens a previously accepted dependency vuln once a fixed version becomes known,
// and leaves it untouched while no fixed version is known. A false positive is never
// reopened - a fixed version does not make vulnerable code reachable.
func TestApplyVEXRulesToVulnsReopensWhenComponentFixedVersionIsSet(t *testing.T) {
	assetID := uuid.New()

	reopenRule := models.VEXRule{
		ID:            "reopen-rule",
		CELExpression: new(celFor("CVE-2024-1234", []string{"pkg:golang/vulnerable-lib@v1.0"}) + " && vuln.componentFixedVersion != null"),
		EventType:     dtos.EventTypeReopened,
		Justification: "fixed version is now known",
		AssetID:       assetID,
		Enabled:       true,
		CreatedByID:   "test-user",
	}

	fixedVersion := "1.0.1"

	t.Run("reopens the vuln when a fixed version is known", func(t *testing.T) {
		vuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				ID:      uuid.New(),
				AssetID: assetID,
				State:   dtos.VulnStateAccepted,
			},
			CVEID:                 "CVE-2024-1234",
			VulnerabilityPath:     []string{"pkg:golang/vulnerable-lib@v1.0"},
			ComponentPurl:         "pkg:golang/vulnerable-lib@v1.0",
			ComponentFixedVersion: &fixedVersion,
		}

		updatedVulns, events, err := ApplyVEXRulesToVulns(context.Background(), []models.VEXRule{reopenRule}, []models.DependencyVuln{vuln}, nil)
		assert.NoError(t, err)

		assert.Len(t, updatedVulns, 1, "the vuln should be updated once a fixed version is known")
		assert.Len(t, events, 1)
		assert.Equal(t, dtos.EventTypeReopened, events[0].Type)
		assert.Equal(t, dtos.VulnStateOpen, updatedVulns[0].State, "reopening should move the vuln back to open")
	})

	t.Run("does not reopen the vuln when no fixed version is known", func(t *testing.T) {
		vuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				ID:      uuid.New(),
				AssetID: assetID,
				State:   dtos.VulnStateAccepted,
			},
			CVEID:                 "CVE-2024-1234",
			VulnerabilityPath:     []string{"pkg:golang/vulnerable-lib@v1.0"},
			ComponentPurl:         "pkg:golang/vulnerable-lib@v1.0",
			ComponentFixedVersion: nil,
		}

		updatedVulns, events, err := ApplyVEXRulesToVulns(context.Background(), []models.VEXRule{reopenRule}, []models.DependencyVuln{vuln}, nil)
		assert.NoError(t, err)
		assert.Empty(t, updatedVulns, "no fixed version means the rule should not match")
		assert.Empty(t, events)
	})

	t.Run("does not reopen a false positive", func(t *testing.T) {
		vuln := models.DependencyVuln{
			Vulnerability: models.Vulnerability{
				ID:      uuid.New(),
				AssetID: assetID,
				State:   dtos.VulnStateFalsePositive,
			},
			CVEID:                 "CVE-2024-1234",
			VulnerabilityPath:     []string{"pkg:golang/vulnerable-lib@v1.0"},
			ComponentPurl:         "pkg:golang/vulnerable-lib@v1.0",
			ComponentFixedVersion: &fixedVersion,
		}

		updatedVulns, events, err := ApplyVEXRulesToVulns(context.Background(), []models.VEXRule{reopenRule}, []models.DependencyVuln{vuln}, nil)
		assert.NoError(t, err)
		assert.Empty(t, updatedVulns)
		assert.Empty(t, events)
	})
}

func TestDiffVEXRulesDiffsPerSource(t *testing.T) {
	assetID := uuid.New()
	rule := func(id, source string) models.VEXRule {
		return models.VEXRule{AssetID: assetID, ID: id, VexSource: source}
	}

	rulesToAdd, rulesToRemove := DiffVEXRules(
		[]models.VEXRule{rule("a2", "source-a"), rule("b2", "source-b")},
		[]models.VEXRule{rule("a1", "source-a"), rule("b1", "source-b"), rule("c1", "source-c")},
	)

	assert.ElementsMatch(t, []models.VEXRule{rule("a2", "source-a"), rule("b2", "source-b")}, rulesToAdd)
	assert.ElementsMatch(t, []models.VEXRule{rule("a1", "source-a"), rule("b1", "source-b")}, rulesToRemove)
}

// two rules matching the same vuln used to override each other, so every scan added an event of each rule again
func TestApplyVEXRulesToVulnsStopsOnceTheVulnIsDecided(t *testing.T) {
	assetID := uuid.New()
	newRule := func(id string, eventType dtos.VulnEventType, justification string) models.VEXRule {
		return models.VEXRule{
			ID:            id,
			CELExpression: new(celFor("CVE-2024-1234", []string{"pkg:golang/lib@v1.0"})),
			EventType:     eventType,
			Justification: justification,
			AssetID:       assetID,
			Enabled:       true,
			CreatedByID:   "user-1",
		}
	}
	newVuln := func(state dtos.VulnState) models.DependencyVuln {
		return models.DependencyVuln{
			Vulnerability:     models.Vulnerability{ID: uuid.New(), AssetID: assetID, State: state},
			CVEID:             "CVE-2024-1234",
			VulnerabilityPath: []string{"pkg:golang/lib@v1.0"},
			ComponentPurl:     "pkg:golang/lib@v1.0",
		}
	}
	// applies the rules like a scan would and stores the result on the vuln, returns every created event
	scan := func(t *testing.T, rules []models.VEXRule, vuln *models.DependencyVuln, times int) []models.VulnEvent {
		var created []models.VulnEvent
		for range times {
			updated, events, err := ApplyVEXRulesToVulns(context.Background(), rules, []models.DependencyVuln{*vuln}, nil)
			assert.NoError(t, err)
			if len(updated) > 0 {
				vuln.State = updated[0].State
			}
			vuln.Events = append(vuln.Events, events...)
			created = append(created, events...)
		}
		return created
	}
	t.Run("two accept rules add no events once the vuln is accepted", func(t *testing.T) {
		vuln := newVuln(dtos.VulnStateOpen)
		rules := []models.VEXRule{
			newRule("first", dtos.EventTypeAccepted, "first justification"),
			newRule("second", dtos.EventTypeAccepted, "second justification"),
		}

		scan(t, rules, &vuln, 1)

		assert.Empty(t, scan(t, rules, &vuln, 3))
		assert.Equal(t, dtos.VulnStateAccepted, vuln.State)
	})

	t.Run("a false positive wins over an accepted risk", func(t *testing.T) {
		vuln := newVuln(dtos.VulnStateOpen)
		rules := []models.VEXRule{
			newRule("accept", dtos.EventTypeAccepted, "accepted"),
			newRule("false-positive", dtos.EventTypeFalsePositive, "not affected"),
		}

		scan(t, rules, &vuln, 1)
		assert.Equal(t, dtos.VulnStateFalsePositive, vuln.State)

		assert.Empty(t, scan(t, rules, &vuln, 3))
		assert.Equal(t, dtos.VulnStateFalsePositive, vuln.State)
	})

	t.Run("an accept rule does not downgrade a false positive", func(t *testing.T) {
		vuln := newVuln(dtos.VulnStateFalsePositive)

		assert.Empty(t, scan(t, []models.VEXRule{newRule("accept", dtos.EventTypeAccepted, "accepted")}, &vuln, 1))
		assert.Equal(t, dtos.VulnStateFalsePositive, vuln.State)
	})

	t.Run("an affected statement only comments the vuln, once", func(t *testing.T) {
		vuln := newVuln(dtos.VulnStateOpen)
		rules := []models.VEXRule{newRule("affected", dtos.EventTypeComment, "upgrade to 1.1")}

		events := scan(t, rules, &vuln, 3)

		assert.Len(t, events, 1)
		assert.Equal(t, dtos.EventTypeComment, events[0].Type)
		assert.Equal(t, dtos.VulnStateOpen, vuln.State)
	})
}

// several rules matching the same vuln were all applied in one transaction with the same timestamp,
// in random map order - only a single event may be created per vuln
func TestApplyVEXRulesToVulnsAppliesASingleEventPerVuln(t *testing.T) {
	assetID := uuid.New()
	newRule := func(id string, eventType dtos.VulnEventType) models.VEXRule {
		return models.VEXRule{
			ID:            id,
			CELExpression: new(celFor("CVE-2024-1234", []string{"pkg:golang/lib@v1.0"})),
			EventType:     eventType,
			Justification: "justification of " + id,
			AssetID:       assetID,
			Enabled:       true,
			CreatedByID:   "user-1",
		}
	}

	testCases := []struct {
		name          string
		state         dtos.VulnState
		rules         []models.VEXRule
		expectedRule  string
		expectedState dtos.VulnState
	}{
		{
			name:          "false positive wins over reopened",
			state:         dtos.VulnStateOpen,
			rules:         []models.VEXRule{newRule("reopen", dtos.EventTypeReopened), newRule("false-positive", dtos.EventTypeFalsePositive)},
			expectedRule:  "false-positive",
			expectedState: dtos.VulnStateFalsePositive,
		},
		{
			name:          "false positive wins over reopened on an accepted vuln",
			state:         dtos.VulnStateAccepted,
			rules:         []models.VEXRule{newRule("reopen", dtos.EventTypeReopened), newRule("false-positive", dtos.EventTypeFalsePositive)},
			expectedRule:  "false-positive",
			expectedState: dtos.VulnStateFalsePositive,
		},
		{
			name:          "false positive wins over accepted",
			state:         dtos.VulnStateOpen,
			rules:         []models.VEXRule{newRule("accept", dtos.EventTypeAccepted), newRule("false-positive", dtos.EventTypeFalsePositive)},
			expectedRule:  "false-positive",
			expectedState: dtos.VulnStateFalsePositive,
		},
		{
			name:          "reopened wins over accepted",
			state:         dtos.VulnStateOpen,
			rules:         []models.VEXRule{newRule("accept", dtos.EventTypeAccepted), newRule("reopen", dtos.EventTypeReopened)},
			expectedRule:  "reopen",
			expectedState: dtos.VulnStateOpen,
		},
		{
			name:  "false positive wins over every other rule",
			state: dtos.VulnStateOpen,
			rules: []models.VEXRule{
				newRule("accept", dtos.EventTypeAccepted),
				newRule("reopen", dtos.EventTypeReopened),
				newRule("false-positive", dtos.EventTypeFalsePositive),
			},
			expectedRule:  "false-positive",
			expectedState: dtos.VulnStateFalsePositive,
		},
		{
			name:          "the smallest rule id wins between rules of the same type",
			state:         dtos.VulnStateOpen,
			rules:         []models.VEXRule{newRule("b", dtos.EventTypeFalsePositive), newRule("c", dtos.EventTypeFalsePositive), newRule("a", dtos.EventTypeFalsePositive)},
			expectedRule:  "a",
			expectedState: dtos.VulnStateFalsePositive,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			vuln := models.DependencyVuln{
				Vulnerability:     models.Vulnerability{ID: uuid.New(), AssetID: assetID, State: tc.state},
				CVEID:             "CVE-2024-1234",
				VulnerabilityPath: []string{"pkg:golang/lib@v1.0"},
				ComponentPurl:     "pkg:golang/lib@v1.0",
			}

			// the rules are iterated in random map order, every run has to pick the same event
			for range 20 {
				updated, events, err := ApplyVEXRulesToVulns(context.Background(), tc.rules, []models.DependencyVuln{vuln}, nil)
				assert.NoError(t, err)
				assert.Len(t, events, 1)
				assert.Len(t, updated, 1)
				assert.Equal(t, tc.expectedRule, *events[0].VexRuleID)
				assert.Equal(t, tc.expectedState, updated[0].State)
			}
		})
	}
}
