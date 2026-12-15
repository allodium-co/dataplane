package symptom

import (
	"testing"
	"time"

	"github.com/allodium-co/contract/release"

	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	timestampSequence = int64(1_700_000_000)
	smallSequence     = int64(3)
)

type rootSwitchCluster struct {
	now       time.Time
	updaterNS string
	computeNS string
	saClient  *k8sclient.Client
	chartRaw  []byte
	chart     release.Chart
}

func newRootSwitchCluster(t *testing.T) *rootSwitchCluster {
	t.Helper()
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)
	chartRaw, chart := buildVerifierChartTGZ(t)
	return &rootSwitchCluster{
		now:       time.Now().UTC().Truncate(time.Second),
		updaterNS: updaterNS,
		computeNS: computeNS,
		saClient:  saClient,
		chartRaw:  chartRaw,
		chart:     chart,
	}
}

func (c *rootSwitchCluster) newRootFeed(t *testing.T) *testReleaseRepo {
	t.Helper()
	repo := newTestReleaseRepo(t, c.now)
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = c.chartRaw
	return repo
}

func (c *rootSwitchCluster) feedServingOnly(root *testReleaseRepo, version string, sequence int64) *testReleaseRepo {
	feed := root.clone()
	clear(feed.targets)
	feed.publishRelease(verifierManifest(version, sequence, c.chart), feed.targetKeys[:2], true)
	return feed
}

func (c *rootSwitchCluster) restartVerifierAndPoll(t *testing.T, feed *testReleaseRepo, now time.Time) {
	t.Helper()
	_, hRepo := newLiveFeedServer(t, feed)
	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot: feed.pinnedRoot,
			Channel:    release.ChannelStable,
			Render:     releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(c.computeNS)},
			Now:        func() time.Time { return now },
		},
		hRepo,
		releaseverifier.NewRepoChartSource(hRepo, "charts"),
		releaseverifier.NewK8sReleaseStore(c.saClient, c.updaterNS),
		releaseverifier.NewK8sClusterReader(c.saClient),
		releaseverifier.NewK8sEventRecorder(c.saClient, c.updaterNS, "verifier-0", func() time.Time { return now }),
		releaseverifier.NewMetrics(),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
}

func (c *rootSwitchCluster) assertAvailable(t *testing.T, name string) releaseverifier.ReleaseStatus {
	t.Helper()
	assertReleaseNotFound(t, c.updaterNS, "feed-stable")
	got := getReleaseFromEnvtest(t, c.updaterNS, name).Status
	if got.Phase != releaseverifier.PhaseAvailable || !got.Verified || got.Reason != "" {
		t.Fatalf("%s status = %+v, want Available and verified", name, got)
	}
	return got
}

func (c *rootSwitchCluster) assertRefusedAsRollback(t *testing.T, refusedName string) {
	t.Helper()
	assertReleaseNotFound(t, c.updaterNS, refusedName)
	got := getReleaseFromEnvtest(t, c.updaterNS, "feed-stable").Status
	if got.Phase != releaseverifier.PhaseRefused || got.Verified || got.Reason != string(releasetrust.ReasonRollback) {
		t.Fatalf("feed-stable status = %+v, want Refused/rollback", got)
	}
}

func (c *rootSwitchCluster) dropPinnedRootFingerprint(t *testing.T, name string) {
	t.Helper()
	path := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + c.updaterNS + "/releases/" + name + "/status"
	if err := k8stest.Client(t).Patch(timeout(t, 15*time.Second), path, []byte(`{"status":{"pinnedRootFingerprint":null}}`)); err != nil {
		t.Fatalf("PATCH %s: %v", path, err)
	}
	if got := getReleaseFromEnvtest(t, c.updaterNS, name).Status; got.PinnedRootFingerprint != "" || !got.Verified {
		t.Fatalf("%s status = %+v, want verified without pinnedRootFingerprint", name, got)
	}
}

func TestReleaseVerifierSequenceFloorFollowsThePinnedRoot(t *testing.T) {
	t.Run("switching the pinned root accepts the new root's lower sequences and switching back keeps the old floor", func(t *testing.T) {
		c := newRootSwitchCluster(t)
		rootA, rootB := c.newRootFeed(t), c.newRootFeed(t)
		c.restartVerifierAndPoll(t, c.feedServingOnly(rootA, "1.2.1", timestampSequence), c.now)
		underA := c.assertAvailable(t, "release-1.2.1")

		c.restartVerifierAndPoll(t, c.feedServingOnly(rootB, "1.2.2", smallSequence), c.now)
		underB := c.assertAvailable(t, "release-1.2.2")
		if underA.PinnedRootFingerprint != string(release.DigestBytes(rootA.pinnedRoot)) || underB.PinnedRootFingerprint != string(release.DigestBytes(rootB.pinnedRoot)) {
			t.Fatalf("pinnedRootFingerprint = %q then %q, want the digests of the two pinned roots", underA.PinnedRootFingerprint, underB.PinnedRootFingerprint)
		}

		c.restartVerifierAndPoll(t, c.feedServingOnly(rootA, "1.2.3", timestampSequence+1), c.now)
		c.assertAvailable(t, "release-1.2.3")

		c.restartVerifierAndPoll(t, c.feedServingOnly(rootA, "1.2.4", smallSequence+1), c.now)
		c.assertRefusedAsRollback(t, "release-1.2.4")
	})

	t.Run("a release re-verified under another pinned root starts its soak clock again", func(t *testing.T) {
		c := newRootSwitchCluster(t)
		c.restartVerifierAndPoll(t, c.feedServingOnly(c.newRootFeed(t), "1.2.1", timestampSequence), c.now)
		underA := c.assertAvailable(t, "release-1.2.1")

		switchedAt := c.now.Add(time.Hour)
		c.restartVerifierAndPoll(t, c.feedServingOnly(c.newRootFeed(t), "1.2.1", timestampSequence), switchedAt)
		underB := c.assertAvailable(t, "release-1.2.1")
		if underA.Digest != underB.Digest {
			t.Fatalf("digest = %s then %s, want the same manifest under both roots", underA.Digest, underB.Digest)
		}
		if underB.FirstVerifiedAt != switchedAt.Format(time.RFC3339) {
			t.Fatalf("firstVerifiedAt = %s, want %s (the first verification under the new pinned root)", underB.FirstVerifiedAt, switchedAt.Format(time.RFC3339))
		}
	})

	t.Run("control: a lower sequence under the same pinned root is refused as a rollback", func(t *testing.T) {
		c := newRootSwitchCluster(t)
		rootA := c.newRootFeed(t)
		c.restartVerifierAndPoll(t, c.feedServingOnly(rootA, "1.2.1", timestampSequence), c.now)
		c.assertAvailable(t, "release-1.2.1")

		c.restartVerifierAndPoll(t, c.feedServingOnly(rootA, "1.2.2", smallSequence), c.now)
		c.assertRefusedAsRollback(t, "release-1.2.2")
	})

	t.Run("control: a root rotated by the feed under the same pinned root keeps the floor", func(t *testing.T) {
		c := newRootSwitchCluster(t)
		rootA := c.newRootFeed(t)
		c.restartVerifierAndPoll(t, c.feedServingOnly(rootA, "1.2.1", timestampSequence), c.now)
		beforeRotation := c.assertAvailable(t, "release-1.2.1")

		rootA.writeRoot(2, c.now.Add(365*24*time.Hour), rootA.rootKeys[:2])
		c.restartVerifierAndPoll(t, c.feedServingOnly(rootA, "1.2.1", timestampSequence), c.now)
		afterRotation := c.assertAvailable(t, "release-1.2.1")
		if afterRotation.RootVersion != 2 || afterRotation.RootFingerprint == beforeRotation.RootFingerprint {
			t.Fatalf("status after rotation = %+v, want root version 2 with its own rootFingerprint", afterRotation)
		}
		if afterRotation.PinnedRootFingerprint != beforeRotation.PinnedRootFingerprint {
			t.Fatalf("pinnedRootFingerprint = %s after rotation, want %s", afterRotation.PinnedRootFingerprint, beforeRotation.PinnedRootFingerprint)
		}

		c.restartVerifierAndPoll(t, c.feedServingOnly(rootA, "1.2.2", smallSequence), c.now)
		c.assertRefusedAsRollback(t, "release-1.2.2")
	})

	t.Run("control: a stored release without a recorded pinned root keeps the floor", func(t *testing.T) {
		c := newRootSwitchCluster(t)
		c.restartVerifierAndPoll(t, c.feedServingOnly(c.newRootFeed(t), "1.2.1", timestampSequence), c.now)
		c.assertAvailable(t, "release-1.2.1")
		c.dropPinnedRootFingerprint(t, "release-1.2.1")

		c.restartVerifierAndPoll(t, c.feedServingOnly(c.newRootFeed(t), "1.2.2", smallSequence), c.now)
		c.assertRefusedAsRollback(t, "release-1.2.2")
	})
}
