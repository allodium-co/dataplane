package releaseverifier

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
)

const coordinatorKey = "tenant-compute__trino-coordinator"

type pruningAllowListStore struct {
	*memAllowListStore
}

func (s pruningAllowListStore) Update(ctx context.Context, spec ImageAllowListSpec) error {
	spec.Baseline = nil
	return s.memAllowListStore.Update(ctx, spec)
}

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

func TestListWithoutARecordedBaselineNeverTakesNewPodsIn(t *testing.T) {
	t.Parallel()
	f := newVerifiedFeed(t)
	pods := podsRunning(twoMinorTestManifest("1.4.1", 7, 0, "1"))
	onOldCRD := func(cfg *Config) {
		cfg.Pods = pods
		cfg.AllowList = pruningAllowListStore{f.list}
	}
	only := f.offer("1.4.2", 8, "a")
	f.poll(onOldCRD)
	f.wantImages("captured", f.list.spec.Components, "1", "a")
	if f.list.spec.Baseline != nil {
		t.Fatal("control: the store kept the baseline")
	}

	pods.runCoordinator(testDigest("5"))
	for range 3 {
		f.poll(onOldCRD)
		f.wantImages("a stray pod runs", f.list.spec.Components, "1", "a")
	}

	f.revoke(only, "1.4.2", 8)
	for range 2 {
		f.poll(onOldCRD)
		f.wantImages("revoked", f.list.spec.Components, "1")
	}
}

func TestBaselineOfAnOlderListIsRecordedOnce(t *testing.T) {
	t.Parallel()
	f := newVerifiedFeed(t)
	images := func(digits ...string) map[string][]string {
		var digests []string
		for _, digit := range digits {
			digests = append(digests, testDigest(digit))
		}
		return map[string][]string{coordinatorKey: digests}
	}
	f.list = newMemAllowListStore(ImageAllowListSpec{
		BaselineVersion: "1.4.1", Components: images("1", "a"), Verified: images("a"),
		VerifiedReleases: map[string]VerifiedRelease{testDigest("e"): {PinnedRootFingerprint: testDigest("9"), Sequence: 8, Images: images("a")}},
	})
	f.offer("1.4.2", 8, "b")
	f.poll(func(cfg *Config) { cfg.Pods = podsRunning(twoMinorTestManifest("1.4.1", 7, 0, "5")) })
	f.wantImages("baseline", f.list.spec.Baseline, "1")
	f.wantImages("components", f.list.spec.Components, "1", "b")
}

func TestEmptyBaselineIsNotCapturedAgain(t *testing.T) {
	t.Parallel()
	f := newVerifiedFeed(t)
	f.offer("1.4.2", 8, "a")
	pods := podsRunning()
	withPods := func(cfg *Config) { cfg.Pods = pods }
	f.poll(withPods)
	if f.list.spec.Baseline == nil {
		t.Fatal("an install without pods recorded no baseline")
	}
	raw, err := json.Marshal(f.list.spec)
	if err != nil || !strings.Contains(string(raw), `"baseline":{}`) {
		t.Fatalf("spec = %s, %v, want the empty baseline written", raw, err)
	}
	var stored ImageAllowListSpec
	if err := json.Unmarshal(raw, &stored); err != nil || stored.Baseline == nil {
		t.Fatalf("baseline read back = %v, %v, want it recorded and empty", stored.Baseline, err)
	}
	if raw, err = json.Marshal(ImageAllowListSpec{}); err != nil || string(raw) != "{}" {
		t.Fatalf("a list without a baseline = %s, %v", raw, err)
	}

	pods.runCoordinator(testDigest("5"))
	f.poll(withPods)
	f.wantImages("a pod came later", f.list.spec.Components, "a")
}

func TestImagesOfARevokedReleaseLeaveUnlessSomethingElseHasThem(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		running, other string
		left           []string
	}{
		"nothing else has them":     {"1", "b", []string{"1", "b"}},
		"another listed release":    {"1", "a", []string{"1", "a"}},
		"a running pod when stored": {"a", "b", []string{"a", "b"}},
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
			f.wantImages("revoked", f.list.spec.Components, tc.left...)
		})
	}
}

func TestEqualAllowListSpecSeesTheBaseline(t *testing.T) {
	t.Parallel()
	with := func(baseline map[string][]string) ImageAllowListSpec { return ImageAllowListSpec{Baseline: baseline} }
	images := map[string][]string{coordinatorKey: {testDigest("1")}}
	if !equalAllowListSpec(with(images), with(maps.Clone(images))) || !equalAllowListSpec(with(nil), with(nil)) {
		t.Error("the same baselines compare unequal")
	}
	empty := map[string][]string{}
	for name, pair := range map[string][2]map[string][]string{"not recorded and empty": {nil, empty}, "empty and not": {empty, images}} {
		if equalAllowListSpec(with(pair[0]), with(pair[1])) {
			t.Errorf("%s: compares equal", name)
		}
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
	f.wantImages("recorded and running", f.list.spec.Components, "b")
}
