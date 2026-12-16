package releasetrust

import (
	"testing"

	"github.com/allodium-co/contract/release"
)

func TestLeadsTo(t *testing.T) {
	t.Parallel()
	next := release.Manifest{
		Version:  "1.3.0",
		Sequence: 10,
		Requires: release.Requirements{UpgradeFromSequence: 5},
		Migrations: []release.Migration{
			{RequiresFromVersion: "1.2.0"}, {RequiresFromVersion: "1.2.4"}, {}, {RequiresFromVersion: "1.1.0"},
		},
	}
	cases := map[string]struct {
		version  string
		sequence int64
		want     bool
	}{
		"exactly what it needs":         {"1.2.4", 5, true},
		"just before it":                {"1.2.9", 9, true},
		"version too low":               {"1.2.3", 9, false},
		"sequence too low":              {"1.2.9", 4, false},
		"published after it":            {"1.2.9", 11, false},
		"a higher version":              {"1.4.0", 9, false},
		"the release itself":            {"1.3.0", 10, false},
		"a version nobody can read":     {"zzz", 9, false},
		"a prerelease of what it needs": {"1.2.4-rc.1", 9, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := LeadsTo(tc.version, tc.sequence, next); got != tc.want {
				t.Errorf("LeadsTo(%s, %d) = %t, want %t", tc.version, tc.sequence, got, tc.want)
			}
		})
	}
}

func TestNeedsEarlierRelease(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		manifest release.Manifest
		want     bool
	}{
		"nothing":  {release.Manifest{Migrations: []release.Migration{{ID: "a"}}}, false},
		"sequence": {release.Manifest{Requires: release.Requirements{UpgradeFromSequence: 1}}, true},
		"version":  {release.Manifest{Migrations: []release.Migration{{RequiresFromVersion: "1.0.0"}}}, true},
	} {
		if got := NeedsEarlierRelease(tc.manifest); got != tc.want {
			t.Errorf("%s: NeedsEarlierRelease = %t, want %t", name, got, tc.want)
		}
	}
}
