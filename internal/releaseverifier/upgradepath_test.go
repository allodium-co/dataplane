package releaseverifier

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type feedEntry struct {
	manifest release.Manifest
	refusal  error
}

type fakeFeed struct {
	entries  map[string]feedEntry
	verified []string
}

func fakeDigest(version string) release.Digest {
	return release.DigestBytes([]byte(version))
}

func fakeTarget(m release.Manifest) release.Target {
	return release.Target{
		Hashes: map[string]string{release.HashSHA256: fakeDigest(m.Version).Hex()},
		Custom: release.TargetCustom{Version: m.Version, Sequence: m.Sequence},
	}
}

func fakeCandidate(m release.Manifest) releasetrust.Candidate {
	return releasetrust.Candidate{Manifest: m, Target: fakeTarget(m), Digest: fakeDigest(m.Version)}
}

func (f *fakeFeed) Releases() []release.Target {
	var targets []release.Target
	for _, entry := range f.entries {
		targets = append(targets, fakeTarget(entry.manifest))
	}
	slices.SortFunc(targets, func(a, b release.Target) int { return int(b.Custom.Sequence - a.Custom.Sequence) })
	return targets
}

func (f *fakeFeed) Verify(_ context.Context, target release.Target) (releasetrust.Candidate, error) {
	f.verified = append(f.verified, target.Custom.Version)
	entry := f.entries[target.Custom.Version]
	if entry.refusal != nil {
		return releasetrust.Candidate{}, entry.refusal
	}
	return fakeCandidate(entry.manifest), nil
}

type unreadableKubeVersion struct{}

func (unreadableKubeVersion) KubeVersion(context.Context) (string, error) {
	return "", errors.New("the API server is gone")
}

type manifestChange func(*feedEntry)

func patchRelease(patch int64, changes ...manifestChange) feedEntry {
	entry := feedEntry{manifest: sampleManifest(fmt.Sprintf("1.0.%d", patch), patch+1, nil)}
	for _, change := range changes {
		change(&entry)
	}
	return entry
}

func needing(version string) manifestChange {
	return func(e *feedEntry) {
		e.manifest.Migrations = []release.Migration{{ID: "0001-a", RequiresFromVersion: version}}
	}
}

func needingNewerCRDs(e *feedEntry) { e.manifest.Requires.CRDRevision = 99 }

func needingKubernetes(e *feedEntry) { e.manifest.Requires.Kubernetes = "1.30" }

func refusedBy(err error) manifestChange {
	return func(e *feedEntry) { e.refusal = err }
}

var (
	signedHold     = &releasetrust.RefusalError{Reason: releasetrust.ReasonHeld, StatedBySignedData: true}
	unverifiedHold = &releasetrust.RefusalError{Reason: releasetrust.ReasonHeld, Hold: &releasetrust.Hold{}}
)

func installedAt100() RunningInstall {
	return RunningInstall{Updater: 2, Version: "1.0.0", Sequence: 1, ConfigSchema: 1}
}

func searchOver(kube KubeVersionReader, offered []release.Manifest, entries ...feedEntry) (*fakeFeed, *pathSearch) {
	feed := &fakeFeed{entries: make(map[string]feedEntry)}
	for _, entry := range entries {
		feed.entries[entry.manifest.Version] = entry
	}
	var res releasetrust.Result
	for _, manifest := range offered {
		res.Candidates = append(res.Candidates, fakeCandidate(manifest))
	}
	return feed, newPathSearch(feed, res, installedAt100(), kube)
}

func versionsOf(candidates []releasetrust.Candidate) []string {
	var versions []string
	for _, cand := range candidates {
		versions = append(versions, cand.Manifest.Version)
	}
	return versions
}

func TestUpgradePath(t *testing.T) {
	t.Parallel()
	const noPath = "no release on this feed that leads to it can be installed now"
	cases := map[string]struct {
		next    feedEntry
		feed    []feedEntry
		kube    KubeVersionReader
		want    []string
		hint    string
		refused []string
	}{
		"the newest that can run now": {
			next: patchRelease(4, needing("1.0.1")), feed: []feedEntry{patchRelease(1), patchRelease(2), patchRelease(3)},
			want: []string{"1.0.3"}, hint: "release 1.0.3 is offered first",
		},
		"one that can run now before a newer step": {
			next: patchRelease(4, needing("1.0.1")), feed: []feedEntry{patchRelease(1), patchRelease(2), patchRelease(3, needing("1.0.2"))},
			want: []string{"1.0.2"}, hint: "release 1.0.2 is offered first",
		},
		"a chain": {
			next: patchRelease(3, needing("1.0.2")), feed: []feedEntry{patchRelease(1), patchRelease(2, needing("1.0.1"))},
			want: []string{"1.0.1", "1.0.2"}, hint: "release 1.0.1 is offered first",
		},
		"the next newest step when the newest leads nowhere": {
			next: patchRelease(5, needing("1.0.2")),
			feed: []feedEntry{patchRelease(1), patchRelease(2, needing("1.0.1")), patchRelease(3, needingNewerCRDs), patchRelease(4, needing("1.0.3"))},
			want: []string{"1.0.1", "1.0.2"}, hint: "release 1.0.1 is offered first",
		},
		"past a held release": {
			next: patchRelease(3, needing("1.0.1")), feed: []feedEntry{patchRelease(1), patchRelease(2, refusedBy(signedHold))},
			want: []string{"1.0.1"}, hint: "release 1.0.1 is offered first", refused: []string{"1.0.2"},
		},
		"ended by a hold the feed server can fake": {
			next: patchRelease(3, needing("1.0.1")), feed: []feedEntry{patchRelease(1), patchRelease(2, refusedBy(unverifiedHold))},
			hint: noPath + " (1.0.2: held)", refused: []string{"1.0.2"},
		},
		"ended below the newest step": {
			next: patchRelease(5, needing("1.0.3")),
			feed: []feedEntry{patchRelease(1), patchRelease(2, refusedBy(unverifiedHold)), patchRelease(3, needing("1.0.1")), patchRelease(4, needing("1.0.2"))},
			hint: noPath + " (1.0.4: requires_from_version; 1.0.3: requires_from_version; 1.0.2: held)", refused: []string{"1.0.2"},
		},
		"a step that needs something else too": {
			next: patchRelease(3, needing("1.0.2")), feed: []feedEntry{patchRelease(1), patchRelease(2, needing("1.0.1"), needingNewerCRDs)},
			hint: noPath + " (1.0.2: crd_revision, requires_from_version)",
		},
		"at most three reasons": {
			next: patchRelease(5, needing("1.0.1")),
			feed: []feedEntry{patchRelease(1, needingNewerCRDs), patchRelease(2, needingNewerCRDs), patchRelease(3, needingNewerCRDs), patchRelease(4, needingNewerCRDs)},
			hint: noPath + " (1.0.4: crd_revision; 1.0.3: crd_revision; 1.0.2: crd_revision)",
		},
		"nothing leads there": {
			next: patchRelease(3, needing("1.0.2")), feed: []feedEntry{patchRelease(1)}, hint: noPath,
		},
		"a Kubernetes version read for a step": {
			next: patchRelease(2, needing("1.0.1")), feed: []feedEntry{patchRelease(1, needingKubernetes)}, kube: staticKubeVersion("v1.33.2"),
			want: []string{"1.0.1"}, hint: "release 1.0.1 is offered first",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			next := tc.next.manifest
			feed, search := searchOver(tc.kube, []release.Manifest{next}, append(tc.feed, tc.next)...)
			paths, err := search.pathsTo(t.Context(), []releasetrust.Candidate{fakeCandidate(next), fakeCandidate(next)})
			if err != nil {
				t.Fatal(err)
			}
			path := paths[fakeDigest(next.Version)]
			if got := versionsOf(path.steps); !slices.Equal(got, tc.want) {
				t.Errorf("steps = %v, want %v", got, tc.want)
			}
			if got := path.hint(UpdatePolicyAuto); got != tc.hint {
				t.Errorf("hint = %q, want %q", got, tc.hint)
			}
			var refused []string
			for _, refusal := range search.refusals {
				refused = append(refused, refusal.Target.Custom.Version)
			}
			if !slices.Equal(refused, tc.refused) {
				t.Errorf("refused = %v, want %v", refused, tc.refused)
			}
			slices.Sort(feed.verified)
			if once := slices.Compact(slices.Clone(feed.verified)); len(once) != len(feed.verified) || slices.Contains(once, next.Version) {
				t.Errorf("verified %v, want every release at most once and the offered one not again", feed.verified)
			}
		})
	}
}

func TestUpgradePathKnowsWhatThePollAlreadyVerified(t *testing.T) {
	t.Parallel()
	held, next := patchRelease(2).manifest, patchRelease(3, needing("1.0.1")).manifest
	feed := &fakeFeed{entries: map[string]feedEntry{"1.0.1": patchRelease(1), "1.0.2": patchRelease(2)}}
	search := newPathSearch(feed, releasetrust.Result{
		Candidates: []releasetrust.Candidate{fakeCandidate(next)},
		Refusals:   []releasetrust.CandidateRefusal{{Target: fakeTarget(held), Err: signedHold}},
	}, installedAt100(), nil)
	path, err := search.pathTo(t.Context(), fakeCandidate(next))
	if err != nil || !slices.Equal(versionsOf(path.steps), []string{"1.0.1"}) {
		t.Fatalf("path = %v, %v, want 1.0.1", versionsOf(path.steps), err)
	}
	if len(search.refusals) != 0 || !slices.Equal(feed.verified, []string{"1.0.1"}) {
		t.Errorf("refusals = %v verified = %v, want the known refusal neither repeated nor verified again", search.refusals, feed.verified)
	}
}

func TestUpgradePathThroughManyDeadEndsStaysCheap(t *testing.T) {
	t.Parallel()
	const releases = 60
	entries := []feedEntry{patchRelease(1, needingNewerCRDs)}
	for patch := int64(2); patch <= releases; patch++ {
		entries = append(entries, patchRelease(patch, needing("1.0.1")))
	}
	next := patchRelease(releases+1, needing("1.0.1")).manifest
	feed, search := searchOver(nil, []release.Manifest{next}, entries...)
	path, err := search.pathTo(t.Context(), fakeCandidate(next))
	if err != nil || path.settled() {
		t.Fatalf("path = %+v, %v, want none", path, err)
	}
	if len(feed.verified) != releases {
		t.Errorf("verified %d releases, want each of the %d once", len(feed.verified), releases)
	}
}

func TestUpgradePathFailsWhenTheAnswerIsUnknown(t *testing.T) {
	t.Parallel()
	unavailable := &releasetrust.RefusalError{Reason: releasetrust.ReasonRepositoryUnavailable}
	for name, tc := range map[string]struct {
		first  manifestChange
		kube   KubeVersionReader
		reason releasetrust.Reason
	}{
		"the feed does not answer":       {refusedBy(unavailable), nil, releasetrust.ReasonRepositoryUnavailable},
		"an error without a reason":      {refusedBy(errors.New("boom")), nil, releasetrust.ReasonRepositoryUnavailable},
		"the API server does not answer": {needingKubernetes, unreadableKubeVersion{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			middle, next := patchRelease(2, needing("1.0.1")), patchRelease(3, needing("1.0.2")).manifest
			_, search := searchOver(tc.kube, []release.Manifest{next}, patchRelease(1, tc.first), middle)
			_, err := search.pathsTo(t.Context(), []releasetrust.Candidate{fakeCandidate(next)})
			if reason, _ := releasetrust.ReasonOf(err); err == nil || reason != tc.reason {
				t.Errorf("err = %v, want reason %q", err, tc.reason)
			}
			if len(search.refusals) != 0 {
				t.Errorf("refusals = %v, want none from an unanswered question", search.refusals)
			}
		})
	}
}

func TestStepsAreOfferedOnceAndNameTheFirst(t *testing.T) {
	t.Parallel()
	step := func(patch int64) releasetrust.Candidate { return fakeCandidate(patchRelease(patch).manifest) }
	base := []releasetrust.Candidate{step(3), step(4)}
	paths := map[release.Digest]upgradePath{
		step(3).Digest: {steps: []releasetrust.Candidate{step(1), step(2)}},
		step(4).Digest: {steps: []releasetrust.Candidate{step(1), step(2), step(3)}},
	}
	if got := versionsOf(stepsBeside(base, paths)); !slices.Equal(got, []string{"1.0.1", "1.0.2"}) {
		t.Errorf("added = %v, want 1.0.1 and 1.0.2 once", got)
	}
	hints := hintsFor(paths, UpdatePolicyManual)
	for patch, want := range map[int64]string{1: "", 2: "set release_version to 1.0.1 first", 3: "set release_version to 1.0.1 first", 4: "set release_version to 1.0.1 first"} {
		if got := hints[step(patch).Digest]; got != want {
			t.Errorf("hint for 1.0.%d = %q, want %q", patch, got, want)
		}
	}
}

func TestPollOffersOnlyWhatMayLeadToANeededRelease(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	const blocked = "release-1.0.2"
	replaced := func(store *memReleaseStore, digest release.Digest) {
		rel := storedRelease("1.0.1", 2, PhaseReplaced)
		rel.Status.Digest = string(digest)
		store.items[rel.Metadata.Name] = rel
	}
	cases := map[string]struct {
		installed installedReader
		stored    func(store *memReleaseStore, digest release.Digest)
		change    func(m *release.Manifest)
		kube      KubeVersionReader
		phase     Phase
		hint      string
		feed      releasetrust.Reason
		fails     bool
	}{
		"offered":                       {installed: at100(1), phase: PhaseAvailable, hint: "release 1.0.1 is offered first"},
		"installed release unreadable":  {installed: installedReader{err: errors.New("HTTP 500")}},
		"nothing installed":             {},
		"applied sequence unknown":      {installed: at100(0), phase: PhaseAvailable, hint: "release 1.0.1 is offered first"},
		"already replaced":              {installed: at100(0), stored: replaced, phase: PhaseReplaced, hint: "no release on this feed"},
		"in a namespace not mapped":     {installed: at100(1), change: func(m *release.Manifest) { m.Components[0].Namespace = "kube-system" }, phase: PhaseRefused, hint: "no release on this feed"},
		"with a chart not on the feed":  {installed: at100(1), change: withMissingChart, phase: PhaseRefused, hint: "no release on this feed"},
		"Kubernetes version unreadable": {installed: at100(1), change: func(m *release.Manifest) { m.Requires.Kubernetes = "1.30" }, kube: unreadableKubeVersion{}, fails: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			feed, store := newTestFeedRepo(t, now), newMemReleaseStore()
			first := sampleManifest("1.0.1", 2, nil)
			if tc.change != nil {
				tc.change(&first)
			}
			digest := feed.publish(first, true, feed.targetKeys[:2]).Digest()
			next := sampleManifest("1.0.2", 3, nil)
			next.Requires.UpgradeFromSequence = 2
			feed.publish(next, true, feed.targetKeys[:2])
			if tc.stored != nil {
				tc.stored(store, digest)
			}
			v, err := NewVerifier(Config{
				PinnedRoot:   feed.pinnedRoot,
				Channel:      release.ChannelStable,
				UpdatePolicy: UpdatePolicyAuto,
				Installed:    tc.installed,
				Workloads:    workloadsOf("1.0.0"),
				KubeVersion:  tc.kube,
				Render:       RenderOptions{NamespaceMap: testNamespaceMap()},
				Now:          func() time.Time { return now },
			}, feed.fsRepo(), nil, store, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.PollOnce(t.Context()); (err != nil) != tc.fails {
				t.Fatalf("PollOnce = %v, want an error %t", err, tc.fails)
			}
			if got := store.items["release-1.0.1"].Status.Phase; got != tc.phase {
				t.Errorf("1.0.1 is %q, want %q", got, tc.phase)
			}
			if got := store.items[blocked].Status.Message; !strings.Contains(got, tc.hint) {
				t.Errorf("message = %q, want it to say %q", got, tc.hint)
			}
			if got := store.items[FeedStatusObjectName("stable")].Status.Reason; !tc.fails && got != string(tc.feed) {
				t.Errorf("feed reason = %q, want %q", got, tc.feed)
			}
		})
	}
}

type installedReader struct {
	applied InstalledRelease
	err     error
}

func (r installedReader) InstalledRelease(context.Context) (InstalledRelease, bool, error) {
	return r.applied, r.applied.Version != "", r.err
}

func at100(sequence int64) installedReader {
	return installedReader{applied: InstalledRelease{Version: "1.0.0", Sequence: sequence}}
}

func withMissingChart(m *release.Manifest) {
	m.Components[0].Chart = &release.Chart{Name: "app", Version: m.Version, Digest: release.Digest(testDigest("c"))}
}
