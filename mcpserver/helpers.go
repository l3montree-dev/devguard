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

package mcpserver

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/google/uuid"
)

func inputSchema[T any](constrain func(properties map[string]*jsonschema.Schema)) *jsonschema.Schema {
	schema, err := jsonschema.For[T](nil)
	if err != nil {
		// only happens for unsupported go types - a programming error
		panic(fmt.Sprintf("could not infer input schema: %v", err))
	}
	// jsonschema.For forbids unknown properties - LLMs regularly send extra
	// arguments, they are ignored when decoding anyway
	schema.AdditionalProperties = nil
	if constrain != nil {
		constrain(schema.Properties)
	}
	return schema
}

func segment(name, value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("%s must not be empty", name)
	}
	return url.PathEscape(value), nil
}

func orgPath(org string) (string, error) {
	o, err := segment("organization", org)
	if err != nil {
		return "", err
	}
	return "/organizations/" + o, nil
}

func projectPath(org, project string) (string, error) {
	base, err := orgPath(org)
	if err != nil {
		return "", err
	}
	p, err := segment("project", project)
	if err != nil {
		return "", err
	}
	return base + "/projects/" + p, nil
}

func assetPath(org, project, asset string) (string, error) {
	base, err := projectPath(org, project)
	if err != nil {
		return "", err
	}
	a, err := segment("asset", asset)
	if err != nil {
		return "", err
	}
	return base + "/assets/" + a, nil
}

func assetVersionPath(org, project, asset, assetVersion string) (string, error) {
	base, err := assetPath(org, project, asset)
	if err != nil {
		return "", err
	}
	v, err := segment("assetVersion", assetVersion)
	if err != nil {
		return "", err
	}
	return base + "/refs/" + v, nil
}

// vulnPath returns the path of a single vulnerability with a trailing slash.
func vulnPath(org, project, asset, assetVersion, vulnType, vulnID string) (string, error) {
	base, err := assetVersionPath(org, project, asset, assetVersion)
	if err != nil {
		return "", err
	}
	var vulnSegment string
	switch vulnType {
	case vulnTypeDependency:
		vulnSegment = "dependency-vulns"
	case vulnTypeFirstParty:
		vulnSegment = "first-party-vulns"
	default:
		return "", fmt.Errorf("vulnType must be 'dependency' or 'first-party', got %q", vulnType)
	}
	id, err := uuid.Parse(vulnID)
	if err != nil {
		return "", fmt.Errorf("vulnID must be a UUID: %w", err)
	}
	return fmt.Sprintf("%s/%s/%s/", base, vulnSegment, id), nil
}
