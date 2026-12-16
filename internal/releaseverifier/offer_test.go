package releaseverifier

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

func TestChartRefusalClassificationForRepoAndDirSources(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	oversized := filepath.Join(dir, "big-1.0.0.tgz")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte("a"), maxChartBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	dirSrc := NewDirChartSource(dir)
	missingDirSrc := NewDirChartSource(filepath.Join(dir, "absent-dir"))

	repo := releasetrust.NewFSRepository(fstest.MapFS{
		"charts/big-1.0.0.tgz": &fstest.MapFile{Data: bytes.Repeat([]byte("a"), maxChartBytes+1)},
	})
	repoSrc := NewRepoChartSource(repo, "charts")

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	deadlineCtx, stopDeadline := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stopDeadline()

	_, dirCanceled := dirSrc.FetchChart(canceledCtx, release.Chart{Name: "app", Version: "1.0.0"})
	_, dirDeadline := dirSrc.FetchChart(deadlineCtx, release.Chart{Name: "app", Version: "1.0.0"})
	_, dirMissingFile := dirSrc.FetchChart(t.Context(), release.Chart{Name: "missing", Version: "1.0.0"})
	_, dirOversized := dirSrc.FetchChart(t.Context(), release.Chart{Name: "big", Version: "1.0.0"})
	_, dirMissingDir := missingDirSrc.FetchChart(t.Context(), release.Chart{Name: "app", Version: "1.0.0"})
	_, dirBadName := dirSrc.FetchChart(t.Context(), release.Chart{Name: "../bad", Version: "1.0.0"})
	_, repoMissingFile := repoSrc.FetchChart(t.Context(), release.Chart{Name: "missing", Version: "1.0.0"})
	_, repoOversized := repoSrc.FetchChart(t.Context(), release.Chart{Name: "big", Version: "1.0.0"})
	_, repoBadName := repoSrc.FetchChart(t.Context(), release.Chart{Name: "../bad", Version: "1.0.0"})
	_, repoCanceled := repoSrc.FetchChart(canceledCtx, release.Chart{Name: "app", Version: "1.0.0"})

	cases := map[string]struct {
		err        error
		wantReason releasetrust.Reason
		wantCheck  string
		wantFetch  bool
	}{
		"dir canceled":          {dirCanceled, releasetrust.ReasonRepositoryUnavailable, "tuf_trust", false},
		"dir deadline exceeded": {dirDeadline, releasetrust.ReasonRepositoryUnavailable, "tuf_trust", false},
		"dir missing file":      {dirMissingFile, releasetrust.ReasonMissingChart, "chart_digests", true},
		"dir oversized":         {dirOversized, releasetrust.ReasonInvalidChart, "chart_digests", true},
		"dir missing dir":       {dirMissingDir, releasetrust.ReasonRepositoryUnavailable, "tuf_trust", true},
		"dir invalid name":      {dirBadName, releasetrust.ReasonInvalidManifest, "tuf_trust", true},
		"repo missing file":     {repoMissingFile, releasetrust.ReasonMissingChart, "chart_digests", true},
		"repo oversized":        {repoOversized, releasetrust.ReasonInvalidChart, "chart_digests", true},
		"repo invalid name":     {repoBadName, releasetrust.ReasonInvalidManifest, "tuf_trust", true},
		"repo canceled":         {repoCanceled, releasetrust.ReasonRepositoryUnavailable, "tuf_trust", true},
		"digest mismatch":       {ErrChartDigestMismatch, releasetrust.ReasonInvalidChart, "chart_digests", false},
		"unmapped namespace":    {ErrUnmappedNamespace, releasetrust.ReasonUnmappedNamespace, "namespaces", false},
		"render error":          {errors.New("template failure"), releasetrust.ReasonInvalidManifest, "tuf_trust", false},
		"raw not exist":         {fs.ErrNotExist, releasetrust.ReasonMissingChart, "chart_digests", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tc.wantFetch && !errors.Is(tc.err, ErrChartFetch) {
				t.Errorf("err = %v, want errors.Is(ErrChartFetch)", tc.err)
			}
			wrapped := wrapChartRefusal(tc.err)
			if reason, ok := releasetrust.ReasonOf(wrapped); !ok || reason != tc.wantReason {
				t.Errorf("reason = (%q, %v), want %q", reason, ok, tc.wantReason)
			}
			checks := buildRefusalChecks(tc.wantReason, "detail")
			if len(checks) != 1 || checks[0].Name != tc.wantCheck {
				t.Errorf("checks = %+v, want check %q", checks, tc.wantCheck)
			}
		})
	}
}

func TestWithdrawStalePromotionsRulesAndErrorHandling(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	m126 := sampleManifest("1.2.6", 11, nil)
	d126 := feed.publish(m126, true, feed.targetKeys[:2]).Digest()
	d127 := release.Digest(testDigest("a"))
	pinned := pinnedRootFingerprint(feed.pinnedRoot)

	promotedRelease := func(version string, seq int64, digest, channel, rootFP string, promoted bool) Release {
		return Release{
			Metadata: ObjectMeta{Name: ReleaseObjectName(version)},
			Spec:     ReleaseSpec{Channel: channel, Version: version, Sequence: seq, Digest: digest},
			Status: ReleaseStatus{
				Phase:                 PhaseAvailable,
				Verified:              true,
				Version:               version,
				Sequence:              seq,
				Channel:               channel,
				Digest:                digest,
				FirstVerifiedAt:       "2026-12-10T00:00:00Z",
				PinnedRootFingerprint: rootFP,
				Gate:                  &PolicyGateStatus{Promoted: promoted, WaitingFor: []string{"old"}},
			},
		}
	}

	store := newMemReleaseStore()
	store.items["release-1.2.7"] = promotedRelease("1.2.7", 0, string(d127), "stable", pinned, true)
	store.items["release-1.2.6"] = promotedRelease("1.2.6", 11, string(d126), "stable", pinned, true)
	store.items["release-1.2.5"] = promotedRelease("1.2.5", 10, testDigest("c"), "stable", pinned, false)
	store.items["release-2.0.0"] = promotedRelease("2.0.0", 20, testDigest("d"), "beta", pinned, true)
	store.items["release-3.0.0"] = promotedRelease("3.0.0", 30, testDigest("e"), "stable", testDigest("9"), true)

	v, err := NewVerifier(Config{
		PinnedRoot: feed.pinnedRoot,
		Channel:    release.ChannelStable,
		Installed:  installedReader{applied: InstalledRelease{Version: "1.2.7", Digest: d127}},
		Workloads:  workloadsOf("1.2.7"),
		Render:     RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:        func() time.Time { return now },
	}, feed.fsRepo(), nil, store, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.PollOnce(t.Context()); err != nil {
		t.Fatalf("PollOnce up to date: %v", err)
	}

	if !store.items["release-1.2.7"].Status.Gate.Promoted {
		t.Error("installed release-1.2.7 must keep its promotion")
	}
	r126 := store.items["release-1.2.6"].Status
	if r126.Phase != PhaseAvailable || r126.Gate.Promoted || len(r126.Gate.WaitingFor) != 0 || r126.FirstVerifiedAt != "2026-12-10T00:00:00Z" || !strings.Contains(r126.Message, "no longer offered") {
		t.Errorf("release-1.2.6 = %+v, want Available, unpromoted, WaitingFor cleared, FirstVerifiedAt kept", r126)
	}
	if !store.items["release-2.0.0"].Status.Gate.Promoted {
		t.Error("other-channel release-2.0.0 must stay promoted")
	}
	if !store.items["release-3.0.0"].Status.Gate.Promoted {
		t.Error("other-root release-3.0.0 must stay promoted")
	}

	t.Run("installed match falls back to version when digest unknown", func(t *testing.T) {
		t.Parallel()
		s := newMemReleaseStore()
		s.items["release-1.2.5"] = promotedRelease("1.2.5", 10, testDigest("x"), "stable", pinned, true)
		v2, err := NewVerifier(Config{
			PinnedRoot:     feed.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.2.5",
			Render:         RenderOptions{NamespaceMap: testNamespaceMap()},
			Now:            func() time.Time { return now },
		}, feed.fsRepo(), nil, s, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		v2.resolveInstall(t.Context())
		if err := v2.withdrawStalePromotions(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		if !s.items["release-1.2.5"].Status.Gate.Promoted {
			t.Error("installed release matched by version must stay promoted")
		}
	})

	t.Run("error withdrawing stale promotion aborts before writing offers or refusals", func(t *testing.T) {
		t.Parallel()
		failFeed := newTestFeedRepo(t, now)
		failFeed.publish(sampleManifest("1.2.5", 10, nil), true, failFeed.targetKeys[:2])
		failFeed.publish(sampleManifest("1.2.7", 12, nil), true, failFeed.targetKeys[:2])
		s := newMemReleaseStore()
		s.items["release-1.2.6"] = promotedRelease("1.2.6", 11, testDigest("b"), "stable", pinnedRootFingerprint(failFeed.pinnedRoot), true)
		s.failOnName = "release-1.2.6"
		s.upsertErr = errors.New("write denied")
		vFail, err := NewVerifier(Config{
			PinnedRoot:     failFeed.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.2.5",
			Render:         RenderOptions{NamespaceMap: testNamespaceMap()},
			Now:            func() time.Time { return now },
		}, failFeed.fsRepo(), nil, s, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vFail.PollOnce(t.Context()); err == nil {
			t.Fatal("expected PollOnce error when withdrawing stale promotion fails")
		}
		if _, exists := s.items["release-1.2.7"]; exists {
			t.Error("release-1.2.7 must not be written when withdrawing stale promotion fails")
		}
	})
}

func TestChartFaultOnNonNewestPatchBlocksOlderPatchesInStepSearch(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	feed.publish(sampleManifest("1.2.5", 10, nil), true, feed.targetKeys[:2])
	feed.publish(sampleManifest("1.2.6", 11, nil), true, feed.targetKeys[:2])
	m130 := sampleManifest("1.3.0", 12, nil)
	m130.Requires.UpgradeFromSequence = 11
	feed.publish(m130, true, feed.targetKeys[:2])
	m127 := sampleManifest("1.2.7", 13, nil)
	withMissingChart(&m127)
	feed.publish(m127, true, feed.targetKeys[:2])
	t128 := feed.publish(sampleManifest("1.2.8", 14, nil), true, feed.targetKeys[:2])
	feed.writeHold(t128.Digest(), "pause 1.2.8")

	store := newMemReleaseStore()
	v, err := NewVerifier(Config{
		PinnedRoot:   feed.pinnedRoot,
		Channel:      release.ChannelStable,
		UpdatePolicy: UpdatePolicyAuto,
		Installed:    installedReader{applied: InstalledRelease{Version: "1.2.5", Sequence: 10}},
		Workloads:    workloadsOf("1.2.5"),
		Render:       RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:          func() time.Time { return now },
	}, feed.fsRepo(), nil, store, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, exists := store.items["release-1.2.6"]; exists {
		t.Errorf("1.2.6 must not be offered when 1.2.7 failed chart stage: %+v", store.items["release-1.2.6"].Status)
	}
	if got := store.items["release-1.2.7"].Status; got.Phase != PhaseRefused || got.Reason != string(releasetrust.ReasonMissingChart) {
		t.Errorf("1.2.7 = %+v, want Refused/missing_chart", got)
	}
	if got := store.items["release-1.3.0"].Status; got.Phase != PhaseBlocked || !strings.Contains(got.Message, "no release on this feed") {
		t.Errorf("1.3.0 = %+v, want Blocked with no-release hint", got)
	}
}

func TestPatchWalkEndedAfterFaultKeepsHighestPatchVersion(t *testing.T) {
	t.Parallel()
	v := &Verifier{install: KnownInstall(InstalledRelease{Version: "1.2.5", Sequence: 10}, nil)}
	cases := map[string]struct {
		current string
		failed  string
		want    string
	}{
		"non-patch leaves current":        {current: "1.2.7", failed: "1.3.0", want: "1.2.7"},
		"first patch sets ended version":  {current: "", failed: "1.2.6", want: "1.2.6"},
		"older patch keeps newer current": {current: "1.2.7", failed: "1.2.6", want: "1.2.7"},
		"newer patch advances current":    {current: "1.2.6", failed: "1.2.7", want: "1.2.7"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := v.patchWalkEndedAfterFault(tc.current, tc.failed); got != tc.want {
				t.Errorf("patchWalkEndedAfterFault(%q, %q) = %q, want %q", tc.current, tc.failed, got, tc.want)
			}
		})
	}
}

func TestStepChainRendersNoChartTwiceAndCountsRefusalsOnce(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	t.Run("chain renders each offered chart once and skips unoffered step behind faulty step", func(t *testing.T) {
		t.Parallel()
		feed := newTestFeedRepo(t, now)
		raw101, chart101 := buildTestChartArchive(t, "app", "1.0.1", standardChartFiles("app", "1.0.1"))
		raw103, chart103 := buildTestChartArchive(t, "app", "1.0.3", standardChartFiles("app", "1.0.3"))
		_, chart102 := buildTestChartArchive(t, "app", "1.0.2", standardChartFiles("app", "1.0.2"))
		feed.files["charts/app-1.0.1.tgz"] = raw101
		feed.files["charts/app-1.0.3.tgz"] = raw103

		feed.publish(sampleManifest("1.0.0", 1, nil), true, feed.targetKeys[:2])
		feed.publish(sampleManifest("1.0.1", 2, &chart101), true, feed.targetKeys[:2])
		m102 := sampleManifest("1.0.2", 3, &chart102)
		m102.Requires.UpgradeFromSequence = 2
		feed.publish(m102, true, feed.targetKeys[:2])
		m103 := sampleManifest("1.0.3", 4, &chart103)
		m103.Requires.UpgradeFromSequence = 3
		feed.publish(m103, true, feed.targetKeys[:2])

		var fetched []string
		src := &recordingChartSource{inner: NewRepoChartSource(feed.fsRepo(), defaultChartPrefix), fetched: &fetched}
		store := newMemReleaseStore()
		v, err := NewVerifier(Config{
			PinnedRoot:   feed.pinnedRoot,
			Channel:      release.ChannelStable,
			UpdatePolicy: UpdatePolicyAuto,
			Installed:    at100(1),
			Workloads:    workloadsOf("1.0.0"),
			Render:       RenderOptions{NamespaceMap: testNamespaceMap()},
			Now:          func() time.Time { return now },
		}, feed.fsRepo(), src, store, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.PollOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(fetched, "app-1.0.1") {
			t.Errorf("fetched = %v, want unoffered 1.0.1 never rendered", fetched)
		}
		if count := countStrings(fetched, "app-1.0.3"); count != 1 {
			t.Errorf("fetched app-1.0.3 %d times (%v), want 1", count, fetched)
		}
	})

	t.Run("feed refusal with candidate refusals counts each refusal once in metrics and events", func(t *testing.T) {
		t.Parallel()
		feed := newTestFeedRepo(t, now)
		m100 := sampleManifest("1.0.0", 1, nil)
		withMissingChart(&m100)
		feed.publish(m100, true, feed.targetKeys[:2])

		store := newMemReleaseStore()
		events := &memEventRecorder{}
		metrics := NewMetrics()
		v, err := NewVerifier(Config{
			PinnedRoot: feed.pinnedRoot,
			Channel:    release.ChannelStable,
			Render:     RenderOptions{NamespaceMap: testNamespaceMap()},
			Now:        func() time.Time { return now },
		}, feed.fsRepo(), nil, store, nil, events, metrics)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.PollOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(events.events) != 1 || events.events[0].releaseName != "release-1.0.0" {
			t.Errorf("events = %+v, want single ReleaseRefused event for release-1.0.0", events.events)
		}
		body := scrapeMetricsBody(t, metrics, v.Ready)
		if !strings.Contains(body, `allodium_release_verifier_verification_failures_total{reason="missing_chart"} 1`) {
			t.Errorf("metrics should count missing_chart once:\n%s", body)
		}
	})
}

type recordingChartSource struct {
	inner   ChartSource
	fetched *[]string
}

func (r *recordingChartSource) FetchChart(ctx context.Context, chart release.Chart) ([]byte, error) {
	*r.fetched = append(*r.fetched, chart.Name+"-"+chart.Version)
	return r.inner.FetchChart(ctx, chart)
}

func countStrings(items []string, target string) int {
	n := 0
	for _, item := range items {
		if item == target {
			n++
		}
	}
	return n
}
