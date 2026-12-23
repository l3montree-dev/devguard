package repositories

import (
	"testing"

	"github.com/l3montree-dev/devguard/normalize"
	"github.com/stretchr/testify/assert"
)

func TestComponentInSemverRange(t *testing.T) {
	v := func(s string) *normalize.Semver {
		return normalize.SemverPtr(&s)
	}

	cases := []struct {
		name       string
		component  string
		introduced *normalize.Semver
		fixed      *normalize.Semver
		want       bool
	}{
		{"inside closed range", "pkg:npm/foo@1.2.4", v("1.2.3"), v("1.2.5"), true},
		{"at introduced", "pkg:npm/foo@1.2.3", v("1.2.3"), v("1.2.5"), true},
		{"at fixed", "pkg:npm/foo@1.2.5", v("1.2.3"), v("1.2.5"), false},
		{"below range", "pkg:npm/foo@1.0.0", v("1.2.3"), v("1.2.5"), false},
		{"open ended", "pkg:npm/foo@9.0.0", v("1.2.3"), nil, true},
		{"only fixed", "pkg:npm/foo@1.0.0", nil, v("1.2.5"), true},
		{"v prefix", "pkg:golang/github.com/foo/bar@v1.2.4", v("1.2.3"), v("1.2.5"), true},
		{"no version", "pkg:npm/foo", v("1.2.3"), nil, false},
		{"non semver version", "pkg:npm/foo@latest", v("1.2.3"), nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, componentInSemverRange(tc.component, tc.introduced, tc.fixed))
		})
	}
}
