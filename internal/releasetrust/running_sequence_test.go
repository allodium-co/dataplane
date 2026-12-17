package releasetrust

import (
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

func TestTheRunningSequenceIsTheOneTheFeedSigns(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newUnitRepo(t, now)
	stable := repo.publish(unitManifest(release.ChannelStable, "1.0.0", 1), true).Digest()
	beta := repo.publish(unitManifest(release.ChannelBeta, "1.0.0", 2), true).Digest()
	repo.publish(unitManifest(release.ChannelStable, "1.0.6", 6), true)
	for name, tc := range map[string]struct {
		version  string
		recorded int64
		digest   release.Digest
		want     int64
		refresh  int64
	}{
		"as recorded":                {"1.0.0", 1, stable, 1, 1},
		"recorded too high":          {"1.0.0", 5, stable, 1, 1},
		"released on another one":    {"1.0.0", 2, beta, 2, 2},
		"the version of another one": {"1.0.5", 1, stable, 0, 0},
		"a digest nobody signed":     {"1.0.0", 5, release.DigestBytes([]byte("x")), 0, 0},
		"configured, no digest":      {"1.0.0", 3, "", 3, 0},
		"nothing running":            {"", 0, "", 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			req := Request{
				PinnedRoot: repo.pinnedRoot, Channel: release.ChannelStable, Now: func() time.Time { return now },
				RunningVersion: tc.version, RunningSequence: tc.recorded, RunningDigest: tc.digest,
			}
			verified, err := Verify(t.Context(), repo.fsRepo(), req)
			if err != nil || verified.RunningSequence != tc.want {
				t.Errorf("Verify: sequence = %d, %v, want %d", verified.RunningSequence, err, tc.want)
			}
			refreshed, err := Refresh(t.Context(), repo.fsRepo(), req)
			if err != nil || refreshed.RunningSequence != tc.refresh {
				t.Errorf("Refresh: sequence = %d, %v, want %d", refreshed.RunningSequence, err, tc.refresh)
			}
		})
	}
}
