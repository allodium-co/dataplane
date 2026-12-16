package symptom

import (
	"testing"

	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestApplierRefusesAFeedFromBeforeTheHoldItSaw(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	digest := h.offer("1.0.0", 1)
	beforeHold := h.repo.clone()
	h.hold(digest)
	h.wantRefused(string(releasetrust.ReasonHeld))

	h.serve(beforeHold)
	h.wantRefused(string(releasetrust.ReasonRollback))
	h.wantEmptyPlatform()

	h.liftHold(digest)
	h.serve(h.repo)
	h.wantApplied("1.0.0")
}

func TestReleaseVerifierRefusesAFeedFromBeforeTheHoldItSaw(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	digest := h.publish("1.0.0", 1)
	beforeHold := h.repo.clone()
	daemon := h.newVerifier()
	wantRelease := func(phase releaseverifier.Phase, reason releasetrust.Reason) {
		t.Helper()
		got := getReleaseFromEnvtest(t, h.updaterNS, releaseverifier.ReleaseObjectName("1.0.0")).Status
		if got.Phase != phase || got.Verified != (phase == releaseverifier.PhaseAvailable) || got.Reason != string(reason) {
			t.Fatalf("release status = %s/%s verified=%v, want %s/%s", got.Phase, got.Reason, got.Verified, phase, reason)
		}
	}
	h.poll(daemon)
	wantRelease(releaseverifier.PhaseAvailable, "")
	h.hold(digest)
	h.poll(daemon)
	wantRelease(releaseverifier.PhaseRefused, releasetrust.ReasonHeld)

	h.serve(beforeHold)
	h.poll(daemon)
	wantRelease(releaseverifier.PhaseRefused, releasetrust.ReasonHeld)
	if feed := getReleaseFromEnvtest(t, h.updaterNS, "feed-stable").Status; feed.Reason != string(releasetrust.ReasonRollback) {
		t.Fatalf("feed status = %s/%s, want rollback", feed.Phase, feed.Reason)
	}

	h.liftHold(digest)
	h.serve(h.repo)
	h.poll(daemon)
	wantRelease(releaseverifier.PhaseAvailable, "")
}
