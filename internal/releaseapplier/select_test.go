package releaseapplier

import (
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestWaitingForTheNamedReleaseSaysWhyItIsBlocked(t *testing.T) {
	t.Parallel()
	const waiting = "waiting for release 1.0.2 to be verified and promoted"
	const why = "release 1.0.2 blocked: set release_version to 1.0.1 first"
	filter := releaseFilter{channel: release.ChannelStable, policy: releaseverifier.UpdatePolicyManual, releaseVersion: "1.0.2", pinned: "this root"}
	for name, tc := range map[string]struct {
		change func(*releaseverifier.ReleaseStatus)
		want   string
	}{
		"blocked":            {func(*releaseverifier.ReleaseStatus) {}, waiting + ". " + why},
		"available":          {func(s *releaseverifier.ReleaseStatus) { s.Phase = releaseverifier.PhaseAvailable }, waiting},
		"another version":    {func(s *releaseverifier.ReleaseStatus) { s.Version = "1.0.3" }, waiting},
		"another channel":    {func(s *releaseverifier.ReleaseStatus) { s.Channel = "beta" }, waiting},
		"under another root": {func(s *releaseverifier.ReleaseStatus) { s.PinnedRootFingerprint = "that root" }, waiting},
	} {
		status := releaseverifier.ReleaseStatus{
			Phase: releaseverifier.PhaseBlocked, Version: "1.0.2", Channel: "stable", Message: why,
			Digest: string(release.DigestBytes([]byte("1.0.2"))), PinnedRootFingerprint: "this root",
		}
		tc.change(&status)
		sel := filter.choose([]releaseverifier.Release{{Status: status}})
		if got := filter.idleMessage(&AppliedRelease{Version: "1.0.0"}, sel.whyNamedIsBlocked); got != tc.want {
			t.Errorf("%s: message = %q, want %q", name, got, tc.want)
		}
	}
}
