package releaseverifier

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

func manifestWithMigrations(version string, classes ...release.MigrationClass) release.Manifest {
	m := testPolicyManifest(version, 10)
	for _, class := range classes {
		m.Migrations = append(m.Migrations, release.Migration{ID: "0001-" + string(class), Component: "agent", Job: "migrate", Class: class})
	}
	return m
}

func TestReleaseNeedsApproval(t *testing.T) {
	t.Parallel()

	bare := testPolicyManifest("1.4.0", 9)
	migrated := manifestWithMigrations("1.4.0", release.MigrationExpand, release.MigrationContract, release.MigrationIrreversible)
	at140 := InstalledRelease{Version: "1.4.0"}
	installs := map[string]Install{
		"fresh":           FreshInstall(),
		"known":           KnownInstall(at140, &bare),
		"known, migrated": KnownInstall(at140, &migrated),
		"known, no list":  KnownInstall(at140, nil),
		"unknown":         UnknownInstall(),
	}
	hasNothingPending := map[string]bool{"fresh": true, "known, migrated": true}

	versionNeedsApproval := func(policy UpdatePolicy, install, version string) bool {
		switch policy {
		case UpdatePolicyManual, UpdatePolicyAuto:
			return false
		case UpdatePolicyPatchAuto:
			return install == "unknown" || install != "fresh" && version != "1.4.1"
		default:
			return true
		}
	}
	pending := map[string]struct {
		classes  []release.MigrationClass
		undoable bool
	}{
		"none":         {nil, true},
		"expand":       {[]release.MigrationClass{release.MigrationExpand}, true},
		"contract":     {[]release.MigrationClass{release.MigrationContract}, false},
		"irreversible": {[]release.MigrationClass{release.MigrationIrreversible}, false},
	}

	for _, policy := range []UpdatePolicy{UpdatePolicyManual, UpdatePolicyApprove, UpdatePolicyPatchAuto, UpdatePolicyAuto, "unknown"} {
		for installName, install := range installs {
			for pendingName, tc := range pending {
				for _, version := range []string{"1.4.1", "1.5.0"} {
					candidate := manifestWithMigrations(version, tc.classes...)
					want := versionNeedsApproval(policy, installName, version) || !tc.undoable && !hasNothingPending[installName]
					if got := ReleaseNeedsApproval(policy, install, candidate); got != want {
						t.Errorf("%s, %s install, %s migration, %s: needs approval = %t, want %t", policy, installName, pendingName, version, got, want)
					}
				}
			}
		}
	}
}

func TestAReleaseOlderThanWhatRunsNeedsApproval(t *testing.T) {
	t.Parallel()
	bare := testPolicyManifest("1.4.0", 9)
	install := KnownInstall(InstalledRelease{Version: "1.4.0"}, nil).besideRunning("1.5.0").withManifest(&bare)
	for version, want := range map[string]bool{"1.4.9": true, "1.5.0": false, "1.5.1": false, "dev": false} {
		if got := ReleaseNeedsApproval(UpdatePolicyAuto, install, release.Manifest{Version: version}); got != want {
			t.Errorf("%s needs approval = %t, want %t", version, got, want)
		}
	}
}

func TestInstallIsPatch(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		install Install
		version string
		want    bool
	}{
		"same minor":         {installedAt("1.4.0"), "1.4.1", true},
		"leading v":          {installedAt("v1.4.0"), "1.4.1", true},
		"next minor":         {installedAt("1.4.0"), "1.5.0", false},
		"fresh":              {FreshInstall(), "1.4.1", false},
		"unknown":            {UnknownInstall(), "1.4.1", false},
		"zero value":         {Install{}, "1.4.1", false},
		"unparsable install": {installedAt("dev"), "1.4.1", false},
		"unparsable release": {installedAt("1.4.0"), "dev", false},
	} {
		if got := tc.install.IsPatch(tc.version); got != tc.want {
			t.Errorf("%s: IsPatch(%q) = %t, want %t", name, tc.version, got, tc.want)
		}
	}
}

func TestInstallSaysWhatIsInstalled(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		install Install
		fresh   bool
		known   string
	}{
		"fresh":   {FreshInstall(), true, ""},
		"unknown": {UnknownInstall(), false, ""},
		"known":   {installedAt("1.4.0"), false, "1.4.0"},
	} {
		rel, known := tc.install.Known()
		if tc.install.Fresh() != tc.fresh || known != (tc.known != "") || rel.Version != tc.known {
			t.Errorf("%s: fresh = %t, known = %+v, %t", name, tc.install.Fresh(), rel, known)
		}
	}
}

func TestOnlyThePinnedVersionInstallsWithoutAKnownRelease(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	digest := release.Digest("sha256:" + strings.Repeat("7", 64))
	approvals := stubApprovalReader{items: []ReleaseApproval{{Spec: ReleaseApprovalSpec{Digest: string(digest), SkipSoak: true}}}}
	candidate := testPolicyManifest("1.4.1", 10)
	for name, tc := range map[string]struct {
		install Install
		pinned  string
		want    []string
	}{
		"unknown":               {UnknownInstall(), "1.4.1", []string{WaitReasonInstalledUnknown}},
		"fresh":                 {FreshInstall(), "1.4.1", nil},
		"fresh without a pin":   {FreshInstall(), "", []string{WaitReasonManualVersion}},
		"fresh pinned to other": {FreshInstall(), "1.4.0", []string{WaitReasonManualVersion}},
	} {
		gate, err := NewU2PolicyGate(U2PolicyGateConfig{ReleaseVersion: tc.pinned, Approvals: approvals})
		if err != nil {
			t.Fatal(err)
		}
		for _, policy := range []UpdatePolicy{UpdatePolicyManual, UpdatePolicyApprove, UpdatePolicyPatchAuto, UpdatePolicyAuto} {
			d := gate.Evaluate(t.Context(), policy, tc.install, candidate, digest, now, now)
			if d.Satisfied() != (tc.want == nil) || !slices.Equal(d.WaitingFor, tc.want) {
				t.Errorf("%s under %s: %+v, want waiting for %v", name, policy, d, tc.want)
			}
		}
	}
}

func TestSoakAndRingDelayFollowTheVersion(t *testing.T) {
	t.Parallel()

	const soak, minorSoak, ringDelay = 10 * time.Hour, 100 * time.Hour, 1000 * time.Hour
	first := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	digest := release.Digest("sha256:" + strings.Repeat("7", 64))
	gate, err := NewU2PolicyGate(U2PolicyGateConfig{Ring: release.RingLate, Soak: mustDurationPtr(soak), MinorSoak: mustDurationPtr(minorSoak)})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		policy    UpdatePolicy
		install   Install
		candidate release.Manifest
		want      time.Duration
	}{
		"patch that installs itself":  {UpdatePolicyPatchAuto, installedAt("1.4.0"), manifestWithMigrations("1.4.1"), soak},
		"patch that needs approval":   {UpdatePolicyApprove, installedAt("1.4.0"), manifestWithMigrations("1.4.1"), soak},
		"patch that cannot be undone": {UpdatePolicyAuto, installedAt("1.4.0"), manifestWithMigrations("1.4.1", release.MigrationIrreversible), soak},
		"minor that needs approval":   {UpdatePolicyPatchAuto, installedAt("1.4.0"), manifestWithMigrations("1.5.0"), soak + ringDelay},
		"minor that installs itself":  {UpdatePolicyAuto, installedAt("1.4.0"), manifestWithMigrations("1.5.0"), minorSoak + ringDelay},
		"minor that cannot be undone": {UpdatePolicyAuto, installedAt("1.4.0"), manifestWithMigrations("1.5.0", release.MigrationContract), soak + ringDelay},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.candidate.Rollout = &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingLate: int(ringDelay / time.Hour)}}
			d := gate.Evaluate(t.Context(), tc.policy, tc.install, tc.candidate, digest, first, first.Add(tc.want-time.Second))
			if d.SoakSatisfied || !d.SoakEndsAt.Equal(first.Add(tc.want)) {
				t.Errorf("a second early: %+v, want the soak to end after %s", d, tc.want)
			}
			if d = gate.Evaluate(t.Context(), tc.policy, tc.install, tc.candidate, digest, first, first.Add(tc.want)); !d.SoakSatisfied {
				t.Errorf("after %s: %+v, want the soak done", tc.want, d)
			}
		})
	}
}
