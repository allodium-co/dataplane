package releaseverifier

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

func TestExtractHeldDigestNamesTheRefusedReleaseWithOrWithoutVerifiedHold(t *testing.T) {
	digest := release.Digest("sha256:" + strings.Repeat("a", 64))
	cases := []struct {
		name string
		err  error
		want string
	}{
		{name: "not a refusal", err: errors.New("boom"), want: ""},
		{name: "refusal without digest or hold", err: &releasetrust.RefusalError{Reason: releasetrust.ReasonHeld}, want: ""},
		{name: "held without verified hold", err: &releasetrust.RefusalError{Reason: releasetrust.ReasonHeld, Digest: digest}, want: string(digest)},
		{name: "held with verified hold only", err: &releasetrust.RefusalError{Reason: releasetrust.ReasonHeld, Hold: &releasetrust.Hold{Digest: digest}}, want: string(digest)},
		{name: "wrapped held refusal", err: fmt.Errorf("verify: %w", &releasetrust.RefusalError{Reason: releasetrust.ReasonHeld, Digest: digest}), want: string(digest)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractHeldDigest(tc.err); got != tc.want {
				t.Fatalf("extractHeldDigest = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMarkReleaseHeldKeepsPriorHoldWhenNoVerifiedHoldIsKnown(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	prior := &HoldInfo{Digest: "sha256:" + strings.Repeat("a", 64), Reason: "earlier", IssuedAt: "2026-12-13T10:00:00Z", Expires: "2026-12-14T10:00:00Z"}
	fresh := &HoldInfo{Digest: prior.Digest, Reason: "fresh", IssuedAt: "2026-12-13T11:00:00Z", Expires: "2026-12-14T11:00:00Z"}
	cases := []struct {
		name     string
		start    *HoldInfo
		holdInfo *HoldInfo
		want     *HoldInfo
	}{
		{name: "verified hold replaces status hold", start: prior, holdInfo: fresh, want: fresh},
		{name: "unverifiable hold leaves no status hold", start: nil, holdInfo: nil, want: nil},
		{name: "unverifiable hold keeps prior status hold", start: prior, holdInfo: nil, want: prior},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			item := Release{Status: ReleaseStatus{Phase: PhaseAvailable, Verified: true, Hold: tc.start}}
			got := markReleaseHeld(item, tc.holdInfo, "held", now)
			if got.Status.Phase != PhaseRefused || got.Status.Verified || got.Status.Reason != string(releasetrust.ReasonHeld) || got.Status.Hold != tc.want {
				t.Fatalf("status = %+v, want Refused/held with hold %+v", got.Status, tc.want)
			}
			if len(got.Status.Checks) != 1 || got.Status.Checks[0].Name != "hold" || got.Status.LastCheckedAt != now.Format(time.RFC3339) {
				t.Fatalf("checks = %+v lastChecked = %q", got.Status.Checks, got.Status.LastCheckedAt)
			}
		})
	}
}
