package releaseapplier

import (
	"net/http"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestAHalfInstalledFirstReleaseIsNotAFreshInstall(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		change releaseOption
		reason string
	}{
		"from version": {withManifest(func(m *release.Manifest) {
			m.Migrations = []release.Migration{{ID: "0001-a", Component: "app", Job: "migrate", Class: release.MigrationExpand, RequiresFromVersion: "1.5.0"}}
		}), ReasonRequiresVersion},
		"from sequence": {withRequirement(func(r *release.Requirements) { r.UpgradeFromSequence = 2 }), ReasonRequirementsUnmet},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, installing("1.0.0"))
			h.publish("1.0.0", 1)
			h.crashDuring("wait-app", http.MethodGet, webPath)
			h.reconfigure(releaseverifier.UpdatePolicyManual, "2.0.0")
			h.publish("2.0.0", 3, tc.change)
			if status := h.wantBlocked(tc.reason); !strings.Contains(status.Message, "the first release 1.0.0 is only half-installed") {
				t.Errorf("message = %q", status.Message)
			}
			h.wantNoPlatformWrites()
		})
	}
}

func TestTheFirstReleaseResumesWhateverItUpgradesFrom(t *testing.T) {
	t.Parallel()
	h := newHarness(t, installing("2.0.0"))
	h.publish("2.0.0", 3, withRequirement(func(r *release.Requirements) { r.UpgradeFromSequence = 2 }))
	h.crashDuring("wait-app", http.MethodGet, webPath)
	h.wantApplied("2.0.0")
}

func TestTheSequenceOfAnotherRootDoesNotMeetARequirement(t *testing.T) {
	t.Parallel()
	h := unknownRootAfter(t, 50)
	h.resetFloorForPinnedRoot()
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.2.0")
	h.publish("1.2.0", 4, withRequirement(func(r *release.Requirements) { r.UpgradeFromSequence = 3 }))
	h.api.forgetWrites()
	if status := h.wantBlocked(ReasonRequirementsUnmet); !strings.Contains(status.Message, "upgrade_from_sequence needs 3, the sequence of the applied release is unknown") {
		t.Errorf("message = %q", status.Message)
	}
	h.wantNoPlatformWrites()
}

func TestAFailedVersionReadIsRetriedInsteadOfRefusingTheRelease(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1, withRequirement(func(r *release.Requirements) { r.Kubernetes = "1.30" }))
	h.api.fail(http.MethodGet, versionPath, http.StatusServiceUnavailable)
	if err := h.tickError(); !strings.Contains(err.Error(), "cluster version") {
		t.Errorf("Tick = %v", err)
	}
	h.api.heal()
	h.wantApplied("1.0.0")
}

func needingSequenceTwo(r *release.Requirements) { r.UpgradeFromSequence = 2 }

func TestWhatRunsDecidesWhatAReleaseMayUpgradeFrom(t *testing.T) {
	t.Parallel()
	emptied := func(h *harness) {
		h.editStatus(func(status *PlatformStatus) { *status = PlatformStatus{Phase: PhaseIdle} })
	}
	claimNewer := func(h *harness) {
		h.editStatus(func(status *PlatformStatus) { status.Applied.Version, status.Applied.Sequence = "1.5.0", 2 })
	}
	runs := func(version string) func(h *harness) {
		return func(h *harness) {
			h.api.put(h.t, statefulSetsPath+"/db", releaseWorkload(version, releaseverifier.OwnerLabelValue))
		}
	}
	runsToo := func(version string) func(h *harness) {
		return func(h *harness) { h.relabelWeb("app-" + version) }
	}
	markOrigin := func(h *harness) {
		origin := h.status().Applied.Digest
		h.api.edit(webPath, func(o map[string]any) {
			child(o, "metadata")["annotations"] = map[string]any{OriginAnnotation: origin}
		})
	}
	hideVersions := func(h *harness) { h.relabelWeb("app") }
	cases := map[string]struct {
		changes []func(h *harness)
		version string
		fresh   bool
		hint    string
	}{
		"nothing recorded, nothing shown":       {[]func(h *harness){emptied, hideVersions}, "", true, ""},
		"nothing recorded, an older one runs":   {[]func(h *harness){emptied}, "1.0.0", false, "set release_version to 1.0.0"},
		"nothing recorded, two run":             {[]func(h *harness){emptied, runs("0.9.0")}, "0.9.0", false, "set release_version to 0.9.0"},
		"recorded and shown":                    {nil, "1.0.0", false, ""},
		"recorded, a newer one runs too":        {[]func(h *harness){runs("1.5.0")}, "1.0.0", false, ""},
		"a newer one recorded than runs":        {[]func(h *harness){claimNewer}, "1.0.0", false, "release 1.0.0 still runs"},
		"a newer one recorded, named as origin": {[]func(h *harness){claimNewer, markOrigin}, "1.0.0", false, "release 1.0.0 still runs"},
		"nothing recorded, newer ones run":      {[]func(h *harness){emptied, hideVersions, runs("2.5.0"), runsToo("2.0.0")}, "", true, ""},
		"a newer one recorded, nothing shown":   {[]func(h *harness){claimNewer, hideVersions}, "1.5.0", false, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.wantApplied("1.0.0")
			for _, change := range tc.changes {
				change(h)
			}
			s := &session{Applier: h.applier, state: PlatformState{Status: h.status()}}
			running, err := s.runningVersions(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			got, hint := s.installToUpgradeFrom(verifiedRelease{manifest: release.Manifest{Version: "2.0.0"}, digest: digestOf("e")}, running)
			if got.Version != tc.version || got.Fresh != tc.fresh || got.Sequence != 0 {
				t.Errorf("install = %+v, want version %q fresh %t", got, tc.version, tc.fresh)
			}
			if (hint == "") != (tc.hint == "") || !strings.Contains(hint, tc.hint) {
				t.Errorf("hint = %q, want %q", hint, tc.hint)
			}
		})
	}
}

func TestAnEmptiedRecordNamesTheWayOut(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.editStatus(func(status *PlatformStatus) { *status = PlatformStatus{Phase: PhaseIdle} })
	h.reconfigure(releaseverifier.UpdatePolicyAuto, "1.2.0")
	h.publish("1.2.0", 3, withRequirement(needingSequenceTwo))
	h.api.forgetWrites()
	if status := h.wantBlocked(ReasonRequirementsUnmet); !strings.HasSuffix(status.Message, "set release_version to 1.0.0 so that it is recorded first") {
		t.Errorf("message = %q", status.Message)
	}
	h.wantNoPlatformWrites()
	h.reconfigure(releaseverifier.UpdatePolicyAuto, "1.0.0")
	h.wantApplied("1.0.0")
}
