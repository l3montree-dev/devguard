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

package celrules

import (
	"context"
	"fmt"

	"crypto/sha256"
	"encoding/hex"

	"github.com/google/cel-go/cel"
	"github.com/l3montree-dev/devguard-central-vex-exchange/normalize"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/utils"
)

// CompiledVEXRule pairs a compiled CEL program with the CVE scope of the rule it
// came from, so EvalCompiledVEXRules can narrow evaluation to just the vulns
// sharing that CVE instead of cross-evaluating every rule against every vuln
// in the batch (a scoped rule's own vuln.cveId == "..." check would reject
// every mismatch anyway - this just skips paying for that Eval call at all).
type CompiledVEXRule struct {
	Program  cel.Program
	CVEScope *string
}

// CompileVEXRules compiles every rule's CEL expression against the real-match
// CelEnv. cel.Env is safe for concurrent Compile/Program calls, so rules are
// compiled in parallel batches.
func CompileVEXRules(ctx context.Context, rules []models.UpstreamVEXRule) (map[string]CompiledVEXRule, error) {
	return compileVEXRulesWithEnv(ctx, rules, VEXCelEnv)
}

// CompileVEXRulesForSoftMatching is CompileVEXRules against SoftMatchCelEnv, for
// crowdsourced-vexing's soft-match phase over vulns without real artifacts.
func CompileVEXRulesForSoftMatching(ctx context.Context, rules []models.UpstreamVEXRule) (map[string]CompiledVEXRule, error) {
	return compileVEXRulesWithEnv(ctx, rules, SoftMatchCelEnv)
}

func compileVEXRulesWithEnv(ctx context.Context, rules []models.UpstreamVEXRule, env func() (*cel.Env, error)) (map[string]CompiledVEXRule, error) {
	celEnv, err := env()
	if err != nil {
		return nil, fmt.Errorf("failed to create CEL environment: %w", err)
	}

	partials, err := utils.ParallelBatches(rules, func(batch []models.UpstreamVEXRule) (map[string]CompiledVEXRule, error) {
		local := make(map[string]CompiledVEXRule, len(batch))
		for _, rule := range batch {
			if rule.CELExpression == "" {
				continue
			}
			prg, err := compile(celEnv, rule.CELExpression)
			if err != nil {
				return nil, err
			}

			local[rule.ID] = CompiledVEXRule{Program: prg, CVEScope: rule.CVEScope}
		}
		return local, nil
	})
	if err != nil {
		return nil, err
	}

	compiled := make(map[string]CompiledVEXRule, len(rules))
	for _, local := range partials {
		for id, cr := range local {
			compiled[id] = cr
		}
	}
	return compiled, nil
}

// returns map keyed by vulnID and value is a list of ruleIDs that match that vuln
func EvalCompiledVEXRules(ctx context.Context, compiled map[string]CompiledVEXRule, vulnMaps []map[string]any) (map[string][]string, error) {
	cveToVulnMap := make(map[string][]map[string]any, len(vulnMaps))
	for _, vulnMap := range vulnMaps {
		vulnCVEID, _ := vulnMap["cveId"].(string)
		if vulnCVEID == "" {
			continue
		}
		cveToVulnMap[vulnCVEID] = append(cveToVulnMap[vulnCVEID], vulnMap)
	}

	type ruleJob struct {
		id      string
		prg     cel.Program
		relVuln []map[string]any
	}

	jobs := make([]ruleJob, 0, len(compiled))
	for ruleID, cr := range compiled {
		relVuln := vulnMaps
		if cr.CVEScope != nil {
			relVuln = cveToVulnMap[*cr.CVEScope]
		}
		jobs = append(jobs, ruleJob{id: ruleID, prg: cr.Program, relVuln: relVuln})
	}

	partials, err := utils.ParallelBatches(jobs, func(batch []ruleJob) (map[string][]string, error) {
		local := make(map[string][]string)
		// each batch runs on a single goroutine, so this activation map can be
		// reused across every Eval call in the batch instead of allocating a
		// fresh one-entry map per evaluation - CEL only reads it during the
		// call, it doesn't retain it afterward.
		activation := map[string]any{"vuln": nil}
		for _, job := range batch {
			for _, vulnMap := range job.relVuln {
				vulnID := vulnMap["id"].(string)
				activation["vuln"] = vulnMap
				result, err := evalBool(job.prg, activation)
				if err != nil {
					return nil, fmt.Errorf("rule %s: %w", job.id, err)
				}
				if result {
					local[vulnID] = append(local[vulnID], job.id)
				}
			}
		}
		return local, nil
	})
	if err != nil {
		return nil, err
	}

	results := make(map[string][]string, len(compiled))
	for _, local := range partials {
		for vulnID, ruleIDs := range local {
			results[vulnID] = append(results[vulnID], ruleIDs...)
		}
	}

	return results, nil
}

func vulnToCELMap(vuln models.DependencyVuln) (map[string]any, error) {
	vulnMap := vuln.ToCELMap()
	vulnMap["artifactPurls"] = vuln.ArtifactPurls()
	return vulnMap, nil
}

func PrepareVulnsForEval(ctx context.Context, vulns []models.DependencyVuln) ([]map[string]any, error) {
	prepared := make([]map[string]any, len(vulns))
	for i, vuln := range vulns {
		vulnMap, err := vulnToCELMap(vuln)
		if err != nil {
			return nil, err
		}
		prepared[i] = vulnMap
	}
	return prepared, nil
}

func PrepareVulnsForEvalMap(ctx context.Context, vulns []models.DependencyVuln) (map[string]map[string]any, error) {
	prepared := make(map[string]map[string]any, len(vulns))
	for _, vuln := range vulns {
		vulnMap, err := vulnToCELMap(vuln)
		if err != nil {
			return nil, err
		}
		prepared[vuln.ID.String()] = vulnMap
	}
	return prepared, nil
}

func IdentityOfRule(rule models.UpstreamVEXRule) (string, error) {
	celEnv, err := VEXCelEnv()
	if err != nil {
		return "", fmt.Errorf("failed to create CEL environment: %w", err)
	}
	if _, issues := celEnv.Compile(rule.CELExpression); issues != nil && issues.Err() != nil {
		return "", fmt.Errorf("failed to compile CEL expression: %w", issues.Err())
	}

	normalized, err := normalize.NormalizeCELExpression(rule.CELExpression)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(string(rule.EventType) + "||" + string(rule.MechanicalJustification) + "||" + normalized.CELExpression))
	return hex.EncodeToString(sum[:]), nil
}
