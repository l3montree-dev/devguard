package services

import (
	"encoding/json"
	"fmt"

	"github.com/l3montree-dev/devguard-central-vex-exchange/convert"
	"github.com/l3montree-dev/devguard-central-vex-exchange/schemas"
	"github.com/l3montree-dev/devguard/dtos"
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

// The exchange converts the documents of the datasets the same way.
// nosemgrep: service-method-missing-ctx
func VEXStatementsFromDocument(body []byte) ([]schemas.VEXStatement, []string, dtos.ExternalReferenceType, error) {
	format := sniffVexFormat(body)
	statements, products, err := convert.Document(body)
	if err != nil {
		return nil, nil, format, fmt.Errorf("could not convert the VEX document: %w", err)
	}
	return statements, products, format, nil
}
