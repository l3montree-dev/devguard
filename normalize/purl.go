package normalize

import (
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
)

var pypiNameSeparatorRe = regexp.MustCompile(`[-_.]+`)

func PyPIName(name string) string {
	return strings.ToLower(pypiNameSeparatorRe.ReplaceAllString(name, "-"))
}

type VersionInterpretationType string

const (
	ExactVersionString       VersionInterpretationType = "exact"
	SemanticVersionString    VersionInterpretationType = "semver_range"
	EmptyVersion             VersionInterpretationType = "empty_version"
	EcosystemSpecificVersion VersionInterpretationType = "ecosystem_specific"
)

// PurlMatchContext holds the parsed purl information for matching
type PurlMatchContext struct {
	SearchPurl                  string                    `json:"searchPurl"` // purl without version and qualifiers, used for database matching
	NormalizedVersion           string                    `json:"normalizedVersion"`
	OriginalVersion             string                    `json:"originalVersion"`
	HowToInterpretVersionString VersionInterpretationType `json:"howToInterpretVersionString"`
	Qualifiers                  packageurl.Qualifiers     `json:"qualifiers"`
	Namespace                   string                    `json:"namespace"`
}

// ParsePurlForMatching parses a purl and version into a context for database matching
func ParsePurlForMatching(purl packageurl.PackageURL) *PurlMatchContext {
	purl = applyPackageAliasToPurl(purl)
	qualifier := purl.Qualifiers

	var normalizedVersion string
	var versionInterpretation VersionInterpretationType
	originalVersion := purl.Version
	// Try to normalize the version to semantic versioning format
	if purl.Version == "" {
		versionInterpretation = EmptyVersion
		normalizedVersion = ""
	} else if purl.Type == "deb" || purl.Type == "rpm" || purl.Type == "apk" {
		versionInterpretation = EcosystemSpecificVersion
		normalizedVersion = purl.Version

		// For Debian packages and RPM packages, prepend epoch from qualifier if present
		// e.g., pkg:deb/debian/git@2.47.3-0+deb13u1?epoch=1 -> "1:2.47.3-0+deb13u1"
		if purl.Type == "deb" || purl.Type == "rpm" {
			if epoch := qualifier.Map()["epoch"]; epoch != "" {
				normalizedVersion = epoch + ":" + normalizedVersion
			}
			// If no epoch qualifier is present, don't prepend anything, just use the version as is, maybe the version is already in the correct format with epoch, e.g., "1:2.47.3-0+deb13u1"
			// Ref: https://github.com/l3montree-dev/devguard/issues/3084

		}
	} else {
		maybeSemver, err := ConvertToSemver(purl.Version)
		if err == nil && maybeSemver != "" {
			versionInterpretation = SemanticVersionString
			normalizedVersion = maybeSemver
		} else {
			versionInterpretation = ExactVersionString
			normalizedVersion = purl.Version
		}
	}

	// Create search key (purl without version)
	purl.Version = ""
	purl.Qualifiers = matchingQualifiers(purl)
	searchPurl, err := PURLToString(purl)
	if err != nil {
		slog.Warn("failed to unescape purl for matching", "purl", purl.ToString(), "err", err)
		searchPurl = purl.ToString()
	}

	return &PurlMatchContext{
		SearchPurl:                  searchPurl,
		NormalizedVersion:           normalizedVersion,
		Qualifiers:                  qualifier,
		Namespace:                   purl.Namespace,
		HowToInterpretVersionString: versionInterpretation,
		OriginalVersion:             originalVersion,
	}
}

func ToPurlWithoutVersion(purl packageurl.PackageURL) string {
	purl.Version = ""
	purl.Qualifiers = matchingQualifiers(purl)
	purlString, err := PURLToString(purl)
	if err != nil {
		slog.Warn("failed to unescape purl without version", "purl", purl.ToString(), "err", err)
		return purl.ToString()
	}
	return purlString
}

// matchingQualifiers returns the qualifiers that are part of a purl's identity for
// database matching. For most types that is none. OCI purls are the exception: per the
// purl spec the name is only the last path segment and the image location lives in the
// repository_url qualifier - without it, every "nginx" on any registry would match.
func matchingQualifiers(purl packageurl.PackageURL) packageurl.Qualifiers {
	if purl.Type != packageurl.TypeOCI {
		return nil
	}
	repositoryURL := NormalizeOCIRepositoryURL(purl.Qualifiers.Map()["repository_url"])
	if repositoryURL == "" {
		return nil
	}
	return packageurl.QualifiersFromMap(map[string]string{"repository_url": repositoryURL})
}

// NormalizeOCIRepositoryURL brings an OCI repository_url qualifier into its matching form:
// lowercase, without scheme and trailing slash (e.g. "docker.io/library/nginx").
func NormalizeOCIRepositoryURL(repositoryURL string) string {
	repositoryURL = strings.ToLower(strings.TrimSpace(repositoryURL))
	repositoryURL = strings.TrimPrefix(repositoryURL, "https://")
	repositoryURL = strings.TrimPrefix(repositoryURL, "http://")
	return strings.TrimRight(repositoryURL, "/")
}

// OCIPurlFromImageReference returns the spec-conform purl of a fully qualified image
// reference without tag or digest, e.g. "docker.io/library/nginx" ->
// pkg:oci/nginx?repository_url=docker.io/library/nginx.
func OCIPurlFromImageReference(imageReference string) packageurl.PackageURL {
	repositoryURL := NormalizeOCIRepositoryURL(imageReference)
	name := repositoryURL
	if idx := strings.LastIndex(repositoryURL, "/"); idx != -1 {
		name = repositoryURL[idx+1:]
	}
	return *packageurl.NewPackageURL(packageurl.TypeOCI, "", name, "",
		packageurl.QualifiersFromMap(map[string]string{"repository_url": repositoryURL}), "")
}

// ref: https://github.com/google/osv.dev/blob/a751ceb26522f093edf26c0ad167cfd0967716d9/osv/purl_helpers.py
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// PURL conversion utilities
var PURLEcosystems = map[string]string{
	"Alpine":    "apk",
	"crates.io": "cargo",
	"Debian":    "deb",
	"Go":        "golang",
	"Hackage":   "hackage",
	"Hex":       "hex",
	"Maven":     "maven",
	"npm":       "npm",
	"NuGet":     "nuget",
	"OSS-Fuzz":  "generic",
	"Packagist": "composer",
	"Pub":       "pub",
	"PyPI":      "pypi",
	"RubyGems":  "gem",
}

func Purlify(artifactName string, assetVersionName string) string {
	const (
		defaultType    = "generic"
		defaultName    = "unknown"
		defaultVersion = "0.0.0"
	)

	// Version default
	version := assetVersionName
	if version == "" {
		version = defaultVersion
	}

	// Split qualifiers
	parts := strings.SplitN(artifactName, "?", 2)
	base := parts[0]
	var qualifiers string
	if len(parts) == 2 {
		qualifiers = "?" + parts[1]
	}

	// an @ before the last / belongs to a scoped name like @opencode/docs, not to a version
	if at := strings.LastIndex(base, "@"); at > strings.LastIndex(base, "/") {
		base = base[:at]
	}

	// If not a purl, treat artifactName as the name
	if !strings.HasPrefix(base, "pkg:") {
		name := strings.Trim(base, "/")
		if name == "" {
			name = defaultName
		}
		base = fmt.Sprintf("pkg:%s/%s", defaultType, name)
	}

	// Validate structure after pkg:
	afterScheme := strings.TrimPrefix(base, "pkg:")
	if afterScheme == "" || strings.HasSuffix(afterScheme, "/") {
		base = fmt.Sprintf("pkg:%s/%s", defaultType, defaultName)
	} else if !strings.Contains(afterScheme, "/") {
		// missing type/name separator
		base = fmt.Sprintf("pkg:%s/%s", defaultType, afterScheme)
	}

	return base + "@" + version + qualifiers
}

func PURLToString(purl packageurl.PackageURL) (string, error) {
	return url.PathUnescape(purl.ToString())
}

func AssetName(assetName string) (string, error) {
	// split the asset name
	assetParts := strings.Split(assetName, "/")
	if len(assetParts) == 5 {
		// the user probably provided the full url
		// check if projects and assets is part of the asset parts - if so, remove them
		// <organization>/projects/<project>/assets/<asset>
		if assetParts[1] == "projects" && assetParts[3] == "assets" {
			assetParts = []string{assetParts[0], assetParts[2], assetParts[4]}
		}
	}
	if len(assetParts) != 3 {
		return "", fmt.Errorf("invalid asset name %q: expected format <organization>/<project>/<asset> or <organization>/projects/<project>/assets/<asset> (e.g. my-org/my-project/my-asset)", assetName)
	}

	return fmt.Sprintf("%s/%s/%s", assetParts[0], assetParts[1], assetParts[2]), nil
}

// AssetSlugPath expands a normalized "<organization>/<project>/<asset>" name
// into the web UI path "<organization>/projects/<project>/assets/<asset>".
func AssetSlugPath(assetName string) (string, error) {
	assetParts := strings.Split(assetName, "/")
	if len(assetParts) != 3 {
		return "", fmt.Errorf("invalid asset name: %s", assetName)
	}

	return fmt.Sprintf("%s/projects/%s/assets/%s", assetParts[0], assetParts[1], assetParts[2]), nil
}
