package releasetrust

import (
	"context"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

func TestResultReportsTheSigsumModeOfTheRoot(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		embedded bool
		want     LogProofMode
	}{
		{"root with the extension", true, LogProofRequired},
		{"root without it, caller's fallback in use", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := newUnitRepo(t, now)
			repo.embedSigsum = tc.embedded
			repo.writeRoot(1, now.Add(365*24*time.Hour), repo.rootKeys[:2])
			repo.pinnedRoot = repo.files["metadata/1.root.json"]
			repo.publish(unitManifest(release.ChannelStable, "1.0.0", 1, release.KindFeature), true)
			fallback := repo.sigsum.cfg()
			res, err := Verify(context.Background(), repo.fsRepo(), Request{
				PinnedRoot: repo.pinnedRoot,
				Channel:    release.ChannelStable,
				Sigsum:     &fallback,
				Now:        func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.SigsumMode != tc.want {
				t.Errorf("SigsumMode = %q, want %q", res.SigsumMode, tc.want)
			}
		})
	}
}
