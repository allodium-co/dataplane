package releaseverifier

import (
	"slices"
	"testing"

	"github.com/allodium-co/contract/release"
)

const coordinatorKey = "tenant-compute__trino-coordinator"

func (f *verifiedFeed) wantImages(step string, images map[string][]string, want ...string) {
	f.t.Helper()
	digests := make([]string, 0, len(want))
	for _, digit := range want {
		digests = append(digests, testDigest(digit))
	}
	if got := images[coordinatorKey]; !slices.Equal(got, digests) {
		f.t.Errorf("%s: images = %v, want %v", step, got, digests)
	}
}

func TestRunningPodsNeverJoinTheList(t *testing.T) {
	t.Parallel()
	f := newVerifiedFeed(t)
	pods := podsRunning(twoMinorTestManifest("1.4.1", 7, 0, "1"))
	withPods := func(cfg *Config) { cfg.Pods = pods }
	f.offer("1.4.2", 8, "a")
	f.poll(withPods)
	f.wantImages("a pod ran before the release", f.list.spec.Verified, "a")

	pods.runCoordinator(testDigest("5"))
	f.poll(withPods)
	f.wantImages("a pod came later", f.list.spec.Verified, "a")
}

func TestImagesThatNoListedReleaseBacksLeave(t *testing.T) {
	t.Parallel()
	f := newVerifiedFeed(t)
	planted := map[string][]string{coordinatorKey: {testDigest("1"), testDigest("a")}}
	f.list = newMemAllowListStore(ImageAllowListSpec{Verified: planted})
	f.offer("1.4.2", 8, "a")
	f.poll()
	f.wantImages("planted beside a release", f.list.spec.Verified, "a")
}

func TestImagesOfARevokedReleaseLeaveUnlessAnotherListedReleaseHasThem(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		running, other string
		left           []string
	}{
		"nothing else has them":  {"1", "b", []string{"b"}},
		"another listed release": {"1", "a", []string{"a"}},
		"a running pod has them": {"a", "b", []string{"b"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newVerifiedFeed(t)
			withPods := func(cfg *Config) { cfg.Pods = podsRunning(twoMinorTestManifest("1.4.1", 7, 0, tc.running)) }
			bad := f.offer("1.4.2", 8, "a")
			f.poll(withPods)
			next := f.offer("1.4.3", 9, tc.other)
			f.poll(withPods)
			f.writeHold(next, "nothing is promoted after the revocation")
			f.revoke(bad, "1.4.2", 8)
			f.poll(withPods)
			f.wantImages("revoked", f.list.spec.Verified, tc.left...)
		})
	}
}

func TestConfirmedReleaseDropsTheImagesOfTheOneItReplaced(t *testing.T) {
	t.Parallel()
	f := newVerifiedFeed(t)
	before := f.offer("1.4.2", 8, "a")
	f.poll()
	after := f.offer("1.4.3", 9, "b")
	recorded := func(workloads WorkloadReader) func(*Config) {
		return func(cfg *Config) {
			cfg.Installed = stubInstalledRelease{installed: InstalledRelease{Version: "1.4.3", Sequence: 9, Digest: release.Digest(after)}, found: true}
			cfg.Workloads = workloads
		}
	}
	f.poll()
	f.wantListed("both promoted", before, after)
	f.poll(recorded(workloadsOf("1.4.2")))
	f.wantListed("recorded, but the one before it runs", before, after)
	f.poll(recorded(workloadsOf("1.4.3")))
	f.wantListed("recorded and running", after)
	f.wantImages("recorded and running", f.list.spec.Verified, "b")
}
