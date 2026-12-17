package releaseverifier

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

func TestInstalledReleaseIsResolvedFromTheStatusFirst(t *testing.T) {
	t.Parallel()
	pinnedRoot := []byte("root")
	digest := release.Digest(testDigest("a"))
	applied := InstalledRelease{Version: "1.2.7", Sequence: 12, Digest: digest, RootFingerprint: pinnedRootFingerprint(pinnedRoot)}
	underAnotherRoot := applied
	underAnotherRoot.RootFingerprint = testDigest("b")
	forbidden := stubInstalledRelease{err: ErrInstalledReleaseForbidden}
	for name, tc := range map[string]struct {
		readers []InstalledReleaseReader
		running string
		fresh   bool
		want    *InstalledRelease
	}{
		"applied wins over configured":     {[]InstalledReleaseReader{stubInstalledRelease{installed: applied, found: true}}, "1.2.5", false, &applied},
		"applied under another root":       {[]InstalledReleaseReader{stubInstalledRelease{installed: underAnotherRoot, found: true}}, "1.2.5", false, &InstalledRelease{Version: "1.2.7", Digest: digest}},
		"applied without a version":        {[]InstalledReleaseReader{stubInstalledRelease{found: true}}, "1.2.5", false, nil},
		"no status, configured":            {[]InstalledReleaseReader{stubInstalledRelease{}}, "1.2.5", false, &InstalledRelease{Version: "1.2.5"}},
		"no status":                        {[]InstalledReleaseReader{stubInstalledRelease{}}, "", true, nil},
		"forbidden, configured":            {[]InstalledReleaseReader{forbidden}, "1.2.5", false, &InstalledRelease{Version: "1.2.5"}},
		"forbidden":                        {[]InstalledReleaseReader{forbidden}, "", false, nil},
		"forbidden after a status":         {[]InstalledReleaseReader{stubInstalledRelease{installed: applied, found: true}, forbidden}, "1.2.5", false, nil},
		"status gone after it was read":    {[]InstalledReleaseReader{stubInstalledRelease{installed: applied, found: true}, stubInstalledRelease{}}, "1.2.5", false, nil},
		"unreadable, configured":           {[]InstalledReleaseReader{stubInstalledRelease{err: errors.New("HTTP 500")}}, "1.2.5", false, nil},
		"readable again after a failure":   {[]InstalledReleaseReader{stubInstalledRelease{err: errors.New("HTTP 500")}, stubInstalledRelease{installed: applied, found: true}}, "", false, &applied},
		"no reader, configured":            {[]InstalledReleaseReader{nil}, "1.2.5", false, &InstalledRelease{Version: "1.2.5"}},
		"no reader and nothing configured": {[]InstalledReleaseReader{nil}, "", false, nil},
	} {
		v := &Verifier{cfg: Config{RunningVersion: tc.running, PinnedRoot: pinnedRoot, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Workloads: workloadsOf("1.2.7")}, metrics: NewMetrics()}
		for _, reader := range tc.readers {
			v.cfg.Installed = reader
			v.resolveInstall(t.Context())
		}
		got, known := v.install.Known()
		if v.install.Fresh() != tc.fresh || known != (tc.want != nil) || known && got != *tc.want {
			t.Errorf("%s: fresh = %t, installed = %+v, want fresh = %t, %+v", name, v.install.Fresh(), got, tc.fresh, tc.want)
		}
	}
}

func TestUnreadableApprovalsYieldNoExtraCandidates(t *testing.T) {
	t.Parallel()
	root := []byte("root")
	fingerprint := pinnedRootFingerprint(root)
	approvals := []ReleaseApproval{
		{Spec: ReleaseApprovalSpec{Digest: testDigest("a"), PinnedRootFingerprint: fingerprint}},
		{Spec: ReleaseApprovalSpec{Digest: testDigest("b"), PinnedRootFingerprint: testDigest("c")}},
		{Spec: ReleaseApprovalSpec{PinnedRootFingerprint: fingerprint}},
	}
	for name, tc := range map[string]struct {
		reader ReleaseApprovalReader
		want   []release.Digest
	}{
		"none configured": {nil, nil},
		"unreadable":      {stubApprovalReader{err: errors.New("HTTP 500")}, nil},
		"readable":        {stubApprovalReader{items: approvals}, []release.Digest{release.Digest(testDigest("a"))}},
	} {
		v := &Verifier{cfg: Config{Approvals: tc.reader, PinnedRoot: root}}
		if got := v.approvedDigests(t.Context()); !slices.Equal(got, tc.want) {
			t.Errorf("%s: approved digests = %v, want %v", name, got, tc.want)
		}
	}
}

func storedRelease(version string, sequence int64, phase Phase) Release {
	return Release{
		Metadata: ObjectMeta{Name: ReleaseObjectName(version)},
		Spec:     ReleaseSpec{Channel: "stable", Version: version, Sequence: sequence},
		Status: ReleaseStatus{
			Phase: phase, Verified: true, Version: version, Sequence: sequence, Digest: testDigest("a"), Message: "before",
			Gate: &PolicyGateStatus{Promoted: true, WaitingFor: []string{WaitReasonSoak}},
		},
	}
}

func TestMarkReplacedTouchesOnlyEarlierReleasesOfTheChannel(t *testing.T) {
	t.Parallel()
	candidates := func(versions ...string) releasetrust.Result {
		res := releasetrust.Result{RunningSequence: 12}
		for _, version := range versions {
			res.Candidates = append(res.Candidates, releasetrust.Candidate{Manifest: release.Manifest{Version: version}})
		}
		return res
	}
	otherChannel := storedRelease("1.3.1", 11, PhaseAvailable)
	otherChannel.Spec.Channel = "beta"
	otherRoot := storedRelease("1.3.1", 11, PhaseAvailable)
	otherRoot.Status.PinnedRootFingerprint = testDigest("f")
	for name, tc := range map[string]struct {
		stored   Release
		res      releasetrust.Result
		replaced bool
		by       string
	}{
		"later version, nothing newer":  {storedRelease("1.3.1", 11, PhaseAvailable), candidates("1.2.8"), true, ""},
		"later version, newer minors":   {storedRelease("1.3.1", 11, PhaseBlocked), candidates("1.2.8", "1.4.0", "1.3.2"), true, "1.4.0"},
		"earlier version":               {storedRelease("1.2.6", 11, PhaseAvailable), candidates("1.3.2"), true, "1.2.7"},
		"the installed release":         {storedRelease("1.2.7", 12, PhaseAvailable), candidates(), false, ""},
		"a later release":               {storedRelease("1.3.2", 13, PhaseAvailable), candidates(), false, ""},
		"a refused release":             {storedRelease("1.3.1", 11, PhaseRefused), candidates(), false, ""},
		"another channel":               {otherChannel, candidates(), false, ""},
		"verified under another root":   {otherRoot, candidates(), false, ""},
		"installed sequence is unknown": {storedRelease("1.3.1", 11, PhaseAvailable), releasetrust.Result{}, false, ""},
	} {
		store := newMemReleaseStore()
		if _, err := store.Upsert(t.Context(), tc.stored); err != nil {
			t.Fatal(err)
		}
		v := &Verifier{cfg: Config{Channel: release.ChannelStable}, store: store, install: installedAt("1.2.7")}
		if err := v.markReplaced(t.Context(), tc.res); err != nil {
			t.Fatal(err)
		}
		got, _, _ := store.Get(t.Context(), tc.stored.Metadata.Name)
		if (got.Status.Phase == PhaseReplaced) != tc.replaced || got.Status.ReplacedBy != tc.by || got.Status.Gate.Promoted == tc.replaced || !got.Status.Verified {
			t.Errorf("%s: status = %+v, want replaced = %t by %q", name, got.Status, tc.replaced, tc.by)
		}
		store.upsertErr = errors.New("written again")
		if err := v.markReplaced(t.Context(), tc.res); err != nil {
			t.Errorf("%s: an unchanged release is written again: %v", name, err)
		}
	}
}

func TestReplacedReleaseSurvivesRefusedPolls(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	digest := feed.publish(twoMinorTestManifest("1.2.7", 12, 0, "a"), true, feed.targetKeys[:2]).Digest()
	feed.writeHold(feed.publish(twoMinorTestManifest("1.2.8", 13, 0, "b"), true, feed.targetKeys[:2]).Digest(), "halt")
	store := newMemReleaseStore()
	settled := storedRelease("1.4.0", 10, PhaseReplaced)
	settled.Status.ReplacedBy = "1.4.1"
	for _, rel := range []Release{storedRelease("1.3.1", 11, PhaseAvailable), settled} {
		if _, err := store.Upsert(t.Context(), rel); err != nil {
			t.Fatal(err)
		}
	}
	v, err := NewVerifier(Config{
		PinnedRoot: feed.pinnedRoot,
		Channel:    release.ChannelStable,
		Installed:  stubInstalledRelease{installed: InstalledRelease{Version: "1.2.7", Sequence: 12, Digest: digest}, found: true},
		Workloads:  workloadsOf("1.2.7"),
		Render:     RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:        func() time.Time { return now },
	}, feed.fsRepo(), nil, store, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := v.PollOnce(context.Background())
	if err != nil || rel.Status.Phase != PhaseRefused {
		t.Fatalf("PollOnce = %+v, %v, want the held release refused", rel.Status, err)
	}
	for name, by := range map[string]string{"release-1.3.1": "", "release-1.4.0": "1.4.1"} {
		got, _, _ := store.Get(t.Context(), name)
		if got.Status.Phase != PhaseReplaced || got.Status.ReplacedBy != by {
			t.Errorf("%s: status = %+v, want Replaced by %q", name, got.Status, by)
		}
	}
}

func TestReplacedReleaseCannotBeApproved(t *testing.T) {
	t.Parallel()
	for by, want := range map[string]string{"1.3.2": "replaced by 1.3.2", "": "no later release yet"} {
		rel := storedRelease("1.3.1", 11, PhaseReplaced)
		rel.Status.ReplacedBy = by
		if err := validateVerifiedRelease(rel, "1.3.1"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("replaced by %q: %v, want a refusal saying %q", by, err, want)
		}
	}
}
