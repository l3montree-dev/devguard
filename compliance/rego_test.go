package compliance

import (
	"os"
	"testing"

	"github.com/l3montree-dev/devguard/utils"
	"github.com/stretchr/testify/assert"
)

func TestEval(t *testing.T) {
	// load the json from testfiles
	b, err := os.ReadFile("testfiles/build-provenance-input.json")
	if err != nil {
		t.Fatal(err)
	}

	input, err := utils.ExtractAttestationPayload(string(b))

	if err != nil {
		t.Fatal(err)
	}

	// read the example-policy.rego file
	policyContent, err := os.ReadFile("testfiles/example-policy.rego")
	if err != nil {
		t.Fatal(err)
	}

	// create a new policy
	policy, err := NewPolicy("", string(policyContent))
	if err != nil {
		t.Fatal(err)
	}

	// evaluate the policy
	res := Eval(*policy, input)
	if res.Compliant == nil || *res.Compliant != true {
		t.Fatal(res)
	}
}

func TestNewPolicy(t *testing.T) {
	t.Run("should parse the metadata", func(t *testing.T) {
		// read the example-policy.rego file
		policyContent, err := os.ReadFile("testfiles/example-policy.rego")
		if err != nil {
			t.Fatal(err)
		}

		// create a new policy
		policy, err := NewPolicy("", string(policyContent))
		if err != nil {
			t.Fatal(err)
		}

		assert.Equal(t, "Build from signed source", policy.Title)
		assert.Equal(t, "This policy checks if the build was done from a signed commit.", policy.Description)
		assert.Equal(t, []string{"iso27001", "A.8 Access Control"}, policy.Tags)
	})
}
