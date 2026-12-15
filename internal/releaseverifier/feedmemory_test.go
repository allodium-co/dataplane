package releaseverifier

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

func TestVerifierRemembersAFeedWhoseReleaseItRefused(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		refused func(m *release.Manifest)
		reason  releasetrust.Reason
	}{
		"unmapped namespace": {func(m *release.Manifest) { m.Components[0].Namespace = "kube-system" }, releasetrust.ReasonUnmappedNamespace},
		"missing chart": {func(m *release.Manifest) {
			m.Components[0].Chart = &release.Chart{Name: "app", Version: m.Version, Digest: release.Digest(testDigest("c"))}
		}, releasetrust.ReasonRepositoryUnavailable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			feed := newTestFeedRepo(t, now)
			feed.publish(sampleManifest("1.0.0", 1, nil), true, feed.targetKeys[:2])
			older := maps.Clone(feed.files)
			next := sampleManifest("1.0.1", 2, nil)
			tc.refused(&next)
			feed.publish(next, true, feed.targetKeys[:2])
			v, err := NewVerifier(Config{
				PinnedRoot: feed.pinnedRoot,
				Channel:    release.ChannelStable,
				Render:     RenderOptions{NamespaceMap: testNamespaceMap()},
				Now:        func() time.Time { return now },
			}, &mutableRepo{feed: feed}, nil, newMemReleaseStore(), nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []releasetrust.Reason{tc.reason, releasetrust.ReasonRollback} {
				rel, err := v.PollOnce(context.Background())
				if err != nil || rel.Status.Reason != string(want) {
					t.Fatalf("poll = %s/%s (%v), want %s", rel.Status.Phase, rel.Status.Reason, err, want)
				}
				if v.state.LastSeenSequence != 0 {
					t.Errorf("last seen sequence = %d, want none from a refused release", v.state.LastSeenSequence)
				}
				feed.files = older
			}
		})
	}
}

func TestInstalledReleaseCheckKeepsTheFeedMetadata(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	installed := sampleManifest("1.0.0", 1, nil)
	digest := feed.publish(installed, true, feed.targetKeys[:2]).Digest()
	older := maps.Clone(feed.files)
	feed.writeHold(digest, "halt")
	v, err := NewVerifier(Config{
		PinnedRoot: feed.pinnedRoot,
		Channel:    release.ChannelStable,
		Render:     RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:        func() time.Time { return now },
	}, &mutableRepo{feed: feed}, nil, newMemReleaseStore(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []releasetrust.Reason{releasetrust.ReasonHeld, releasetrust.ReasonRollback} {
		_, err := v.verifyInstalled(context.Background(), InstalledRelease{Version: "1.0.0", Sequence: 1, Digest: digest})
		if reason, _ := releasetrust.ReasonOf(err); reason != want {
			t.Fatalf("verifyInstalled = %v, want %s", err, want)
		}
		feed.files = older
	}
}
