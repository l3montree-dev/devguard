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
	"fmt"

	"github.com/google/cel-go/cel"
	"gopkg.in/yaml.v3"
)

type TeamRule struct {
	Name string `yaml:"name" validate:"required"`
	Expr string `yaml:"expr" validate:"required"`
}

type CompiledTeamRule struct {
	Rule    TeamRule
	Program cel.Program
}

func compileTeamExpr(expr string) (cel.Program, error) {
	env, err := teamCelEnv()
	if err != nil {
		return nil, fmt.Errorf("failed to create CEL environment: %w", err)
	}
	return compile(env, expr)
}

func CompileTeamRules(rules []TeamRule) ([]CompiledTeamRule, error) {
	var compiledRules []CompiledTeamRule

	for _, rule := range rules {
		if err := ruleValidator.Struct(rule); err != nil {
			return nil, fmt.Errorf("failed to validate rule %s: %w", rule.Name, err)
		}

		prg, err := compileTeamExpr(rule.Expr)
		if err != nil {
			return nil, fmt.Errorf("failed to validate expression for rule %s: %w", rule.Name, err)
		}

		compiledRules = append(compiledRules, CompiledTeamRule{Rule: rule, Program: prg})
	}
	return compiledRules, nil
}

func ParseTeamRules(content string) ([]CompiledTeamRule, error) {
	var cfg struct {
		Rules []TeamRule `yaml:"rules"`
	}

	if err := yaml.Unmarshal([]byte(content), &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse yaml: %w", err)
	}

	compiledRules, err := CompileTeamRules(cfg.Rules)
	if err != nil {
		return nil, fmt.Errorf("failed to compile rules: %w", err)
	}

	return compiledRules, nil
}

func evalTeam(prg cel.Program, idtoken map[string]any) (bool, error) {
	return evalBool(prg, map[string]any{"idtoken": idtoken})
}

func EvaluateTeam(rules []CompiledTeamRule, idtoken map[string]any) (bool, string) {
	for _, rule := range rules {
		evaluation, err := evalTeam(rule.Program, idtoken)
		if err != nil {
			continue
		}
		if evaluation {
			return true, rule.Rule.Name
		}
	}
	return false, ""
}
