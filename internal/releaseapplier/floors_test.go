package releaseapplier

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestFloorFor(t *testing.T) {
	t.Parallel()
	floors := []Floor{
		{RootFingerprint: "root-1", ActiveRootFingerprint: "root-3", Sequence: 4},
		{RootFingerprint: "root-2", ActiveRootFingerprint: "root-3", Sequence: 7},
		{RootFingerprint: "other", ActiveRootFingerprint: "other", Sequence: 99},
	}
	cases := []struct {
		pinned string
		want   int64
		found  bool
	}{
		{"root-1", 4, true},
		{"root-3", 7, true},
		{"unrelated", 0, false},
		{"", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.pinned, func(t *testing.T) {
			t.Parallel()
			if got, found := floorFor(floors, tc.pinned); got.Sequence != tc.want || found != tc.found {
				t.Errorf("floorFor = %d, %t, want %d, %t", got.Sequence, found, tc.want, tc.found)
			}
		})
	}
}

func TestViolatesActiveRootFloor(t *testing.T) {
	t.Parallel()
	floors := []Floor{{RootFingerprint: "root-1", ActiveRootFingerprint: "root-2", Sequence: 5, Digest: "d5"}}
	cases := []struct {
		name           string
		pinned, active string
		sequence       int64
		digest         string
		want           bool
	}{
		{"below", "root-0", "root-2", 4, "d4", true},
		{"same sequence, other digest", "root-0", "root-2", 5, "x", true},
		{"same release", "root-0", "root-2", 5, "d5", false},
		{"above", "root-0", "root-2", 6, "d6", false},
		{"unrelated root", "root-0", "root-9", 1, "d1", false},
		{"own floor is the trust package's to enforce", "root-1", "root-2", 1, "d1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, got := violatesActiveRootFloor(floors, tc.pinned, tc.active, tc.sequence, tc.digest); got != tc.want {
				t.Errorf("violated = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestRaiseFloorMovesTheWholeRootLineage(t *testing.T) {
	t.Parallel()
	floors := []Floor{
		{RootFingerprint: "root-1", ActiveRootFingerprint: "root-2", Sequence: 5, Digest: "d5"},
		{RootFingerprint: "other", ActiveRootFingerprint: "other", Sequence: 9, Digest: "d9"},
	}
	next := Floor{RootFingerprint: "root-2", ActiveRootFingerprint: "root-2", Sequence: 6, Digest: "d6"}
	want := []Floor{
		{RootFingerprint: "root-1", ActiveRootFingerprint: "root-2", Sequence: 6, Digest: "d6"},
		floors[1],
		next,
	}
	got := raiseFloor(floors, next)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("raiseFloor = %+v, want %+v", got, want)
	}
	if again := raiseFloor(got, next); !reflect.DeepEqual(again, want) {
		t.Errorf("raising twice = %+v, want %+v", again, want)
	}
}

func TestLowerSequenceIsARollback(t *testing.T) {
	t.Parallel()
	h := newHarness(t, installing("1.1.0"))
	h.publish("1.1.5", 1)
	h.publish("1.1.0", 2)
	h.wantApplied("1.1.0")
	h.api.drop(releasePath("1.1.0"))
	h.api.forgetWrites()
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.5")
	h.wantBlocked(string(releasetrust.ReasonRollback))
	h.wantNoPlatformWrites()
}

func TestRootChangeKeepsTheFloor(t *testing.T) {
	t.Parallel()
	h := newHarness(t, installing("1.1.0"))
	h.publish("1.1.5", 1)
	h.publish("1.1.0", 2)
	h.wantApplied("1.1.0")
	h.feed.writeRoot(2, releasetrust.LogProofRequired)
	h.applier.driftAttemptedAt = h.clock.Now().Add(-2 * driftInterval)
	rotated := h.tick()
	if floor := rotated.Floors[0]; floor.RootFingerprint != h.applier.pinned || floor.ActiveRootFingerprint == h.applier.pinned {
		t.Fatalf("floor = %+v, want the rotated root recorded", floor)
	}

	h.cfg.PinnedRoot = h.feed.files["metadata/2.root.json"]
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.5")
	h.publish("1.1.5", 1)
	h.api.drop(releasePath("1.1.0"))
	h.api.forgetWrites()
	h.wantBlocked(string(releasetrust.ReasonRollback))
	h.wantNoPlatformWrites()

	h.reconfigure(releaseverifier.UpdatePolicyAuto, "")
	h.publish("1.2.0", 3)
	status := h.wantApplied("1.2.0")
	if len(status.Floors) != 2 || status.Floors[0].Sequence != 3 || status.Floors[1].Sequence != 3 {
		t.Errorf("floors = %+v, want both roots at 3", status.Floors)
	}
}

func TestPinnedAncestorCannotPassTheActiveRootFloor(t *testing.T) {
	t.Parallel()
	h := newHarness(t, installing("1.1.0"))
	h.publish("1.2.0", 1)
	h.feed.writeRoot(2, releasetrust.LogProofRequired)
	ancestor := h.cfg.PinnedRoot
	h.cfg.PinnedRoot = h.feed.files["metadata/2.root.json"]
	h.restart()
	h.publish("1.1.0", 2)
	h.wantApplied("1.1.0")

	h.cfg.PinnedRoot = ancestor
	h.restart()
	h.api.drop(releasePath("1.1.0"))
	h.api.forgetWrites()
	h.wantBlocked(string(releasetrust.ReasonRollback))
	delete(h.feed.targets, "releases/stable/1.1.0.json")
	h.publish("1.2.0", 1)
	h.resetFloorForPinnedRoot()
	if status := h.wantBlocked(string(releasetrust.ReasonRollback)); !strings.Contains(status.Message, "active root") {
		t.Errorf("message = %q", status.Message)
	}
	h.wantNoPlatformWrites()
}

func (h *harness) pinUnrelatedRoot() {
	h.t.Helper()
	h.feed = newSignedFeed(h.t, h.clock.Now(), releasetrust.LogProofRequired)
	h.cfg.PinnedRoot = h.feed.pinnedRoot
	h.restart()
	h.api.drop(releasePath(h.status().Applied.Version))
}

func (h *harness) resetFloorForPinnedRoot() {
	h.t.Helper()
	h.cfg.ResetFloorForRoot = h.applier.pinned
	h.restart()
}

func knownRootWithAReleaseOfAnotherApplied(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, installing("1.0.0"))
	known := h.feed
	h.publish("1.0.0", 2)
	h.wantApplied("1.0.0")
	h.pinUnrelatedRoot()
	h.resetFloorForPinnedRoot()
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.0")
	h.publish("1.1.0", 50)
	h.wantApplied("1.1.0")
	h.feed = known
	h.cfg.PinnedRoot = known.pinnedRoot
	h.cfg.ResetFloorForRoot = ""
	h.restart()
	h.api.drop(releasePath("1.1.0"))
	return h
}

func unknownRootAfter(t *testing.T, sequence int64) *harness {
	t.Helper()
	h := newHarness(t, installing("1.1.0"))
	h.publish("1.1.0", sequence)
	h.wantApplied("1.1.0")
	h.pinUnrelatedRoot()
	return h
}

func TestVersionFloorHoldsUnderEveryRoot(t *testing.T) {
	t.Parallel()
	roots := map[string]func(t *testing.T) *harness{
		"known root": knownRootWithAReleaseOfAnotherApplied,
		"unknown root": func(t *testing.T) *harness {
			return unknownRootAfter(t, 2)
		},
		"unknown root with the reset": func(t *testing.T) *harness {
			h := unknownRootAfter(t, 50)
			h.resetFloorForPinnedRoot()
			return h
		},
	}
	for name, pinRoot := range roots {
		for _, policy := range []releaseverifier.UpdatePolicy{releaseverifier.UpdatePolicyManual, releaseverifier.UpdatePolicyAuto} {
			t.Run(name+" under "+string(policy), func(t *testing.T) {
				t.Parallel()
				h := pinRoot(t)
				h.reconfigure(policy, "1.0.9")
				h.publish("1.0.9", 3)
				h.api.forgetWrites()
				status := h.tick()
				if status.Applied.Version != "1.1.0" {
					t.Fatalf("applied = %+v, want 1.1.0 kept", status.Applied)
				}
				if policy == releaseverifier.UpdatePolicyManual && !strings.Contains(status.Message, "older than running version 1.1.0") {
					t.Errorf("message = %q, want the version named", status.Message)
				}
				if strings.Contains(status.Message, ResetFloorVariable+"=") {
					t.Errorf("message = %q, want no advice to reset a floor the reset does not lift", status.Message)
				}
				h.wantNoPlatformWrites()

				h.reconfigure(policy, "1.1.1")
				h.publish("1.1.1", 4)
				h.wantApplied("1.1.1")
				h.wantWritten(http.MethodPatch+" "+webPath, true)
			})
		}
	}
}

func TestUnrelatedRootStartsItsOwnSequenceOnlyWhenTold(t *testing.T) {
	t.Parallel()
	h := unknownRootAfter(t, 5)
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.1")
	h.publish("1.1.1", 1)
	h.api.forgetWrites()
	setting := ResetFloorVariable + "=" + h.applier.pinned
	if status := h.wantBlocked(string(releasetrust.ReasonRollback)); !strings.HasSuffix(status.Message, setting) {
		t.Errorf("message = %q, want it to end with %s", status.Message, setting)
	}
	h.wantNoPlatformWrites()

	h.resetFloorForPinnedRoot()
	status := h.wantApplied("1.1.1")
	if len(status.Floors) != 2 || status.Floors[0].Sequence != 5 || status.Floors[1].Sequence != 1 {
		t.Errorf("floors = %+v, want one for each root", status.Floors)
	}
	h.wantWritten(http.MethodPatch+" "+webPath, true)
}

func TestUnrelatedRootMaySignTheAppliedVersionAgainOnlyWhenTold(t *testing.T) {
	t.Parallel()
	h := unknownRootAfter(t, 50)
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.0")
	reissued := h.publish("1.1.0", 3, withManifest(func(m *release.Manifest) { m.Disruption = release.DisruptionNone }))
	h.api.forgetWrites()
	if status := h.wantBlocked(string(releasetrust.ReasonRollback)); status.Applied.Digest == reissued {
		t.Fatalf("applied = %+v, want the release of the earlier root kept", status.Applied)
	}
	h.wantNoPlatformWrites()

	h.resetFloorForPinnedRoot()
	h.wantBlocked(ReasonPointOfNoReturn)
	h.wantNoPlatformWrites()

	h.approveAs("1.1.0", reissued)
	if status := h.wantApplied("1.1.0"); status.Applied.Digest != reissued || status.Applied.RootFingerprint != h.applier.pinned {
		t.Errorf("applied = %+v, want the release the new root signed", status.Applied)
	}
}

func TestReturningToAnEarlierRootKeepsItsFloor(t *testing.T) {
	t.Parallel()
	h := newHarness(t, installing("1.1.0"))
	firstFeed := h.feed
	h.publish("1.1.0", 5)
	h.wantApplied("1.1.0")

	h.pinUnrelatedRoot()
	h.resetFloorForPinnedRoot()
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.1")
	h.publish("1.1.1", 1)
	h.wantApplied("1.1.1")

	h.feed = firstFeed
	h.cfg.PinnedRoot = firstFeed.pinnedRoot
	h.restart()
	h.api.drop(releasePath("1.1.1"))
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.2")
	h.publish("1.1.2", 4)
	h.api.forgetWrites()
	h.wantBlocked(string(releasetrust.ReasonRollback))
	h.wantNoPlatformWrites()
}

func TestUnknownRootMustPassTheHighestFloorOfAnyRoot(t *testing.T) {
	t.Parallel()
	h := unknownRootAfter(t, 50)
	h.resetFloorForPinnedRoot()
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.1")
	h.publish("1.1.1", 3)
	h.wantApplied("1.1.1")

	h.pinUnrelatedRoot()
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.2")
	h.publish("1.1.2", 40)
	h.publish("1.2.0", 60)
	h.api.forgetWrites()
	h.wantBlocked(string(releasetrust.ReasonRollback))
	h.wantNoPlatformWrites()

	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.2.0")
	h.wantApplied("1.2.0")
}
