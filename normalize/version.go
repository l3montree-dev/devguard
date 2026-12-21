package normalize

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/blang/semver"
	apk "github.com/knqyf263/go-apk-version"
	deb "github.com/knqyf263/go-deb-version"
	rpm "github.com/knqyf263/go-rpm-version"
)

// versionInvalidCharsRe is compiled once for performance
var versionInvalidCharsRe = regexp.MustCompile(`[^0-9.]`)

const max31BitNumber int = 2_147_483_648

// ConvertToSemver converts various version formats to semantic versioning format.
// It handles:
// - Epoch prefixes (e.g., "2:1.2.3" -> "1.2.3")
// - "v" prefixes (e.g., "v1.2.3" -> "1.2.3")
// - Pre-release identifiers with "-" (e.g., "1.2.3-rc1")
// - Build metadata with "+" (e.g., "1.2.3+build1")
// - Tilde versions "~" (e.g., "1.2.3~rc1" -> "1.2.3-rc1")
// - Missing version segments (e.g., "1.2" -> "1.2.0")
//
// Returns an error if:
// - Version contains invalid characters (only 0-9 and . allowed in version part)
// - Version has more than 3 numeric segments
func ConvertToSemver(originalVersion string) (string, error) {
	if originalVersion == "" {
		return "", nil
	}

	version := originalVersion

	// Remove epoch prefix if present (e.g., "2:1.2.3" -> "1.2.3")
	if idx := strings.Index(version, ":"); idx != -1 {
		version = version[idx+1:]
	}

	// Remove "v" prefix if present
	version = strings.TrimPrefix(version, "v")

	// Process in correct order: version core, pre-release, build metadata
	var buildMetadata string
	var preRelease string

	// Extract build metadata (after "+") first, as per semver spec
	// Build metadata MUST be denoted by appending a plus sign
	if idx := strings.Index(version, "+"); idx != -1 {
		buildMetadata = version[idx+1:]
		version = version[:idx]
	}

	// Handle tilde versions (convert to pre-release)
	// This is common in Debian/RPM versioning
	if idx := strings.Index(version, "~"); idx != -1 {
		preRelease = version[idx+1:]
		version = version[:idx]
	}

	// Extract pre-release (after "-")
	// Pre-release MUST be denoted by appending a hyphen
	if idx := strings.Index(version, "-"); idx != -1 {
		if preRelease != "" {
			preRelease = version[idx+1:] + "-" + preRelease
		} else {
			preRelease = version[idx+1:]
		}
		version = version[:idx]
	}

	// replace any "_" in preRelease with "."
	// this is needed for redhat versions like "31.4.0-1.el5_11"
	preRelease = strings.ReplaceAll(preRelease, "_", ".")

	// Validate that version contains only digits and dots
	if versionInvalidCharsRe.MatchString(version) {
		return "", fmt.Errorf("version contains invalid characters (only 0-9 and . allowed): %s", version)
	}

	// Split version into major.minor.patch segments
	segments := strings.Split(version, ".")

	// Semver allows max 3 segments: major, minor, patch
	if len(segments) > 3 {
		return "", fmt.Errorf("version has more than 3 segments (expected major.minor.patch): %s", version)
	}

	// Remove leading zeros from each segment (e.g., "03" -> "3")
	// This is required by semver specification for numeric identifiers
	for i, segment := range segments {
		if segment != "" && segment != "0" {
			segments[i] = strings.TrimLeft(segment, "0")
			// If segment was all zeros (e.g., "00"), keep single "0"
			if segments[i] == "" {
				segments[i] = "0"
			}
		}

		// check if the numbers of the main components exceed 31 bits, this is due to database limitations
		number, err := strconv.Atoi(segments[i])
		if err != nil {
			return "", fmt.Errorf("%d. semver segment: %s is not numeric", i, segments[i])
		}
		if number >= max31BitNumber {
			return "", fmt.Errorf("bad semver, %d. component %d does not fit 31 bit limit", i, number)
		}

	}

	// Pad missing segments with "0"
	for len(segments) < 3 {
		segments = append(segments, "0")
	}

	// Build final semver string
	semver := strings.Join(segments, ".")
	if preRelease != "" {
		semver += "-" + preRelease
	}
	if buildMetadata != "" {
		semver += "+" + buildMetadata
	}

	// validate using regex
	if !ValidSemverRegex.MatchString(semver) {
		return "", fmt.Errorf("resulting semver is invalid: %s", semver)
	}

	return semver, nil
}

// SemverInRange reports whether version lies in [introduced, fixed); a nil bound is
// unbounded. It returns an error instead of guessing when a version cannot be parsed,
// so callers decide whether an unknown version counts as affected.
func SemverInRange(version string, introduced, fixed *Semver) (bool, error) {
	normalized, err := ConvertToSemver(version)
	if err != nil {
		return false, err
	}
	v, err := semver.ParseTolerant(normalized)
	if err != nil {
		return false, err
	}

	if introduced != nil {
		introducedVersion, err := semver.ParseTolerant(introduced.String())
		if err != nil {
			return false, err
		}
		if v.LT(introducedVersion) {
			return false, nil
		}
	}

	if fixed != nil {
		fixedVersion, err := semver.ParseTolerant(fixed.String())
		if err != nil {
			return false, err
		}
		if v.GTE(fixedVersion) {
			return false, nil
		}
	}

	return true, nil
}

func CheckVersionInRange(exactVersion, introduced, fixed *string, lookingForVersion, affectedComponentType string) (bool, error) {
	switch affectedComponentType {
	case "deb":
		return checkDebVersionInRange(exactVersion, introduced, fixed, lookingForVersion)
	case "rpm":
		return checkRpmVersionInRange(exactVersion, introduced, fixed, lookingForVersion)
	case "apk":
		return checkApkVersionInRange(exactVersion, introduced, fixed, lookingForVersion)
	default:
		return false, fmt.Errorf("unsupported affected component type: %s", affectedComponentType)
	}
}

// checkVersionInRangeWithComparator is a generic helper function that implements the common
// version checking logic. It uses generics to provide type safety and eliminate type assertions.
// V is the version type used by the specific version parsing library (APK, DEB, RPM).
func checkVersionInRangeWithComparator[V any](
	version, introduced, fixed *string,
	lookingForVersion string,
	newVersion func(string) (V, error),
	equal func(a, b V) bool,
	lessThan func(a, b V) bool,
	greaterThan func(a, b V) bool,
) (bool, error) {
	if introduced == nil && fixed == nil && version == nil {
		return true, nil
	}
	targetVer, err := newVersion(lookingForVersion)
	if err != nil {
		return false, err
	}

	if version != nil {
		v, err := newVersion(*version)
		if err != nil {
			return false, err
		}
		if equal(v, targetVer) {
			return true, nil
		}
	}

	less, greater := false, false

	if introduced != nil {
		introVer, err := newVersion(*introduced)
		if err != nil {
			return false, err
		}
		if greaterThan(targetVer, introVer) {
			greater = true
		}
	}

	if fixed != nil {
		fixedVer, err := newVersion(*fixed)
		if err != nil {
			return false, err
		}
		if lessThan(targetVer, fixedVer) {
			less = true
		}
	}

	return (less && greater) || (introduced == nil && less) || (fixed == nil && greater), nil
}

func checkApkVersionInRange(version, introduced, fixed *string, lookingForVersion string) (bool, error) {
	return checkVersionInRangeWithComparator(
		version, introduced, fixed, lookingForVersion,
		apk.NewVersion,
		func(a, b apk.Version) bool { return a.Equal(b) },
		func(a, b apk.Version) bool { return a.LessThan(b) },
		func(a, b apk.Version) bool { return a.GreaterThan(b) },
	)
}

func checkDebVersionInRange(version, introduced, fixed *string, lookingForVersion string) (bool, error) {
	return checkVersionInRangeWithComparator(
		version, introduced, fixed, lookingForVersion,
		deb.NewVersion,
		func(a, b deb.Version) bool { return a.Equal(b) },
		func(a, b deb.Version) bool { return a.LessThan(b) },
		func(a, b deb.Version) bool { return a.GreaterThan(b) },
	)
}

func checkRpmVersionInRange(version, introduced, fixed *string, lookingForVersion string) (bool, error) {
	return checkVersionInRangeWithComparator(
		version, introduced, fixed, lookingForVersion,
		func(v string) (rpm.Version, error) { return rpm.NewVersion(v), nil },
		func(a, b rpm.Version) bool { return a.Equal(b) },
		func(a, b rpm.Version) bool { return a.LessThan(b) },
		func(a, b rpm.Version) bool { return a.GreaterThan(b) },
	)
}

func ArtifactPurl(scanner string, assetName string) string {
	// the user did not set any artifact name - thus we try to set a good one.
	suffix := strings.ReplaceAll(strings.ReplaceAll(assetName, "/projects/", "/"), "/assets/", "/")
	switch scanner {
	case "container-scanning":
		// we are scanning a container image - thus we use the container image as artifact name
		return "pkg:oci/" + suffix
	default:
		// we are scanning an application - we have no idea which ecosystem - thus use generic
		// use the asset name as the name of the artifact
		return "pkg:devguard/" + suffix
	}
}
