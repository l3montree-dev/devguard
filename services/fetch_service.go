package services

import (
	"encoding/json"
	"fmt"

	"github.com/CycloneDX/cyclonedx-go"
	gocsaf "github.com/gocsaf/csaf/v3/csaf"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/transformer"
	"github.com/openvex/go-vex/pkg/vex"
)

// sniffVexFormat detects the VEX document format from top-level JSON keys.
// nosemgrep: service-method-missing-ctx
func sniffVexFormat(body []byte) dtos.ExternalReferenceType {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(body, &probe); err != nil {
		return dtos.ExternalReferenceTypeUnknown
	}
	if _, ok := probe["bomFormat"]; ok {
		return dtos.ExternalReferenceTypeCycloneDX
	}
	if _, ok := probe["document"]; ok {
		return dtos.ExternalReferenceTypeCSAF
	}
	if _, ok := probe["statements"]; ok {
		return dtos.ExternalReferenceTypeOpenVEX
	}
	if _, ok := probe["@context"]; ok {
		return dtos.ExternalReferenceTypeOpenVEX
	}
	return dtos.ExternalReferenceTypeUnknown
}

// vexRulesFromDocument decodes a CSAF or OpenVEX document and converts it into VEX rules.
// nosemgrep: service-method-missing-ctx
func VexRulesFromDocument(body []byte, source string) ([]models.UpstreamVEXRule, dtos.ExternalReferenceType, error) {
	format := sniffVexFormat(body)

	switch format {
	case dtos.ExternalReferenceTypeCSAF:
		var advisory gocsaf.Advisory
		if err := json.Unmarshal(body, &advisory); err != nil {
			return nil, format, fmt.Errorf("could not decode vex file as CSAF advisory: %w", err)
		}
		rules, err := transformer.CSAFVEXToRules(&advisory, source)
		return rules, format, err
	case dtos.ExternalReferenceTypeOpenVEX:
		var doc vex.VEX
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, format, fmt.Errorf("could not decode vex file as OpenVEX document: %w", err)
		}
		rules, err := transformer.OpenVEXToRules(&doc, source)
		return rules, format, err
	case dtos.ExternalReferenceTypeCycloneDX:
		var doc cyclonedx.BOM
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, format, fmt.Errorf("could not decode vex file as CycloneDX BOM: %w", err)
		}
		rules, err := transformer.CycloneDXVEXToRules(&doc, source)
		return rules, format, err
	default:
		return nil, format, fmt.Errorf("unsupported VEX document format")
	}
}
