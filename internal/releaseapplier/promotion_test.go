package releaseapplier

import (
	"net/http"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/installconfig"
)

func interruptedUpdate(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.publish("1.1.0", 2)
	h.crashDuring("apply-app", http.MethodPatch, webPath)
	return h
}

func TestABegunReleaseIsResumedOnlyWhenTheVerifierPromotedIt(t *testing.T) {
	t.Parallel()
	t.Run("recorded as promoted", func(t *testing.T) {
		t.Parallel()
		h := interruptedUpdate(t)
		h.api.drop(releasePath("1.1.0"))
		h.wantApplied("1.1.0")
	})
	t.Run("never promoted", func(t *testing.T) {
		t.Parallel()
		h := interruptedUpdate(t)
		h.forgetPromotions()
		for range 2 {
			if status := h.wantBlocked(ReasonNotPromoted); !strings.Contains(status.Message, "once the verifier promotes it") {
				t.Errorf("message = %q", status.Message)
			}
		}
		h.wantNoPlatformWrites()
		h.recordPromotion(2, h.status().Operation.Digest)
		h.wantApplied("1.1.0")
	})
	t.Run("promoted under another root", func(t *testing.T) {
		t.Parallel()
		h := interruptedUpdate(t)
		digest := h.status().Operation.Digest
		h.api.edit(allowListPath, func(o map[string]any) {
			child(o, "spec", "verifiedReleases", digest)["pinnedRootFingerprint"] = digestOf("e")
		})
		h.wantBlocked(ReasonNotPromoted)
		h.wantNoPlatformWrites()
	})
	t.Run("a newer promoted release takes its place", func(t *testing.T) {
		t.Parallel()
		h := interruptedUpdate(t)
		h.forgetPromotions()
		h.publish("1.2.0", 3)
		h.wantApplied("1.2.0")
	})
	for name, path := range map[string]string{"allow-list": allowListPath, "running workloads": deploymentsPath} {
		t.Run("unreadable "+name, func(t *testing.T) {
			t.Parallel()
			h := interruptedUpdate(t)
			h.forgetPromotions()
			h.api.fail(http.MethodGet, path, http.StatusServiceUnavailable)
			_ = h.tickError()
			h.wantNoPlatformWrites()
		})
	}
}

func TestTheRunningReleaseIsReappliedWithoutARecordedPromotion(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.forgetPromotions()
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	h.wantApplied("1.0.0")
	h.wantDomain("two.example.com")
}
