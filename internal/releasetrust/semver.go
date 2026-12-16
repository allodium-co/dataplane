package releasetrust

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type SemVer struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
}

var (
	semverCorePattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	semverPreIdent    = regexp.MustCompile(`^(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)$`)
)

func (v SemVer) String() string {
	core := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Prerelease == "" {
		return core
	}
	return core + "-" + v.Prerelease
}

func ParseSemVer(raw string) (SemVer, error) {
	if err := validateSemVerSurface(raw); err != nil {
		return SemVer{}, err
	}
	core, pre, err := splitSemVerPrerelease(raw)
	if err != nil {
		return SemVer{}, err
	}
	major, minor, patch, err := parseSemVerCore(core, raw)
	if err != nil {
		return SemVer{}, err
	}
	return SemVer{
		Major:      major,
		Minor:      minor,
		Patch:      patch,
		Prerelease: pre,
	}, nil
}

func validateSemVerSurface(raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return fmt.Errorf("invalid semantic version %q", raw)
	}
	if strings.ContainsRune(raw, '+') {
		return fmt.Errorf("invalid semantic version %q: build metadata is not allowed", raw)
	}
	return nil
}

func splitSemVerPrerelease(raw string) (string, string, error) {
	core, pre, hasPre := strings.Cut(raw, "-")
	if !hasPre {
		return raw, "", nil
	}
	if pre == "" {
		return "", "", fmt.Errorf("invalid semantic version %q: empty prerelease", raw)
	}
	for part := range strings.SplitSeq(pre, ".") {
		if !semverPreIdent.MatchString(part) {
			return "", "", fmt.Errorf("invalid semantic version %q: invalid prerelease identifier %q", raw, part)
		}
	}
	return core, pre, nil
}

func parseSemVerCore(core, raw string) (int, int, int, error) {
	m := semverCorePattern.FindStringSubmatch(core)
	if m == nil {
		return 0, 0, 0, fmt.Errorf("invalid semantic version %q: expected MAJOR.MINOR.PATCH", raw)
	}
	major, err := parseSemVerPart(m[1], raw)
	if err != nil {
		return 0, 0, 0, err
	}
	minor, err := parseSemVerPart(m[2], raw)
	if err != nil {
		return 0, 0, 0, err
	}
	patch, err := parseSemVerPart(m[3], raw)
	if err != nil {
		return 0, 0, 0, err
	}
	return major, minor, patch, nil
}

func parseSemVerPart(part, raw string) (int, error) {
	n, err := strconv.Atoi(part)
	if err != nil {
		return 0, fmt.Errorf("invalid semantic version %q: %w", raw, err)
	}
	return n, nil
}

func ParseRunningVersion(raw string) (SemVer, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "v")
	return ParseSemVer(trimmed)
}

func CompareSemVer(a, b SemVer) int {
	if c := cmp.Compare(a.Major, b.Major); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Minor, b.Minor); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Patch, b.Patch); c != 0 {
		return c
	}
	return comparePrerelease(a.Prerelease, b.Prerelease)
}

func comparePrerelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	return comparePrereleaseParts(strings.Split(a, "."), strings.Split(b, "."))
}

func comparePrereleaseParts(aParts, bParts []string) int {
	n := min(len(aParts), len(bParts))
	for i := range n {
		if c := comparePrereleaseIdent(aParts[i], bParts[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(aParts), len(bParts))
}

func comparePrereleaseIdent(a, b string) int {
	if a == b {
		return 0
	}
	aNum, aErr := strconv.Atoi(a)
	bNum, bErr := strconv.Atoi(b)
	switch {
	case aErr == nil && bErr == nil:
		return cmp.Compare(aNum, bNum)
	case aErr == nil:
		return -1
	case bErr == nil:
		return 1
	default:
		return cmp.Compare(a, b)
	}
}

func SameMinor(a, b SemVer) bool {
	return a.Major == b.Major && a.Minor == b.Minor
}

func IsPatch(installed, candidate SemVer) bool {
	return SameMinor(installed, candidate) &&
		candidate.Patch > installed.Patch &&
		installed.Prerelease == "" && candidate.Prerelease == ""
}
