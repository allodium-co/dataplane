package releaseverifier

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
)

const pollTestFeed = "feed-stable"

type pollHarness struct {
	t      *testing.T
	now    time.Time
	feed   *mutableRepo
	ic     *memInstallConfigReader
	store  *memReleaseStore
	events *memEventRecorder
	v      *Verifier
}

func newPollHarness(t *testing.T) *pollHarness {
	t.Helper()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	feed.publish(sampleManifest("1.0.0", 1, nil), true, feed.targetKeys[:2])
	h := &pollHarness{
		t:      t,
		now:    now,
		feed:   &mutableRepo{feed: feed},
		ic:     &memInstallConfigReader{cfg: sampleInstallConfig()},
		store:  newMemReleaseStore(),
		events: &memEventRecorder{},
	}
	h.restart()
	return h
}

func (h *pollHarness) restart() {
	h.t.Helper()
	v, err := NewVerifier(Config{
		PinnedRoot:    h.feed.feed.pinnedRoot,
		Channel:       release.ChannelStable,
		Render:        RenderOptions{NamespaceMap: testNamespaceMap()},
		InstallConfig: h.ic,
		Now:           func() time.Time { return h.now },
	}, h.feed, nil, h.store, nil, h.events, nil)
	if err != nil {
		h.t.Fatalf("NewVerifier: %v", err)
	}
	h.v = v
}

func (h *pollHarness) pollAfter(step time.Duration) (string, error) {
	h.now = h.now.Add(step)
	_, err := h.v.PollOnce(context.Background())
	return h.now.Format(time.RFC3339), err
}

func (h *pollHarness) mustPollAfter(step time.Duration) string {
	h.t.Helper()
	at, err := h.pollAfter(step)
	if err != nil {
		h.t.Fatalf("PollOnce: %v", err)
	}
	return at
}

func (h *pollHarness) assertStaleFeed(want Condition, lastSuccessAt string) {
	h.t.Helper()
	rel, found, _ := h.store.Get(context.Background(), pollTestFeed)
	if !found {
		h.t.Fatalf("%s not recorded", pollTestFeed)
	}
	if rel.Status.Phase != PhaseStale || rel.Status.LastSuccessAt != lastSuccessAt {
		h.t.Errorf("feed phase=%s lastSuccessAt=%q, want Stale %q", rel.Status.Phase, rel.Status.LastSuccessAt, lastSuccessAt)
	}
	if len(rel.Status.Conditions) != 1 || rel.Status.Conditions[0] != want {
		h.t.Errorf("conditions = %+v, want [%+v]", rel.Status.Conditions, want)
	}
}

func assertFeedStaleMetric(t *testing.T, v *Verifier, want string) {
	t.Helper()
	rec := httptest.NewRecorder()
	v.Metrics().Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if line := "allodium_release_verifier_feed_stale " + want + "\n"; !strings.Contains(rec.Body.String(), line) {
		t.Errorf("metrics lack %q", line)
	}
}

func failedPoll(message, since string) Condition {
	return Condition{Type: ConditionPollSucceeded, Status: ConditionFalse, Reason: ReasonPollFailed, Message: message, LastTransitionTime: since}
}

func TestPollFailureLifecycleOnFeedObject(t *testing.T) {
	t.Parallel()
	h := newPollHarness(t)
	firstGood := h.mustPollAfter(0)

	h.ic.set(installconfig.Config{}, errors.New("broken one"))
	failedSince, err := h.pollAfter(5 * time.Minute)
	if err == nil {
		t.Fatal("PollOnce with unreadable install-config must fail")
	}
	h.assertStaleFeed(failedPoll("read install config: broken one", failedSince), firstGood)
	feed, _, _ := h.store.Get(context.Background(), pollTestFeed)
	if !feed.Status.Stale || feed.Status.Verified || len(feed.Status.Checks) != 0 || feed.Status.Reason != ReasonPollFailed {
		t.Errorf("feed status = %+v, want stale poll_failed without a trust check verdict", feed.Status)
	}
	last := h.events.events[len(h.events.events)-1]
	if last != (recordedEvent{"Warning", "PollFailed", pollTestFeed, "read install config: broken one"}) {
		t.Errorf("last event = %+v, want Warning/PollFailed on %s", last, pollTestFeed)
	}

	assertFeedStaleMetric(t, h.v, "1")

	h.ic.set(installconfig.Config{}, errors.New("broken two"))
	if _, err := h.pollAfter(5 * time.Minute); err == nil {
		t.Fatal("second failing poll must fail")
	}
	h.assertStaleFeed(failedPoll("read install config: broken two", failedSince), firstGood)

	h.ic.set(sampleInstallConfig(), nil)
	clearedAt := h.mustPollAfter(5 * time.Minute)
	h.store.assertFeedCleared(t, clearedAt)
	assertFeedStaleMetric(t, h.v, "0")

	lastGood := h.mustPollAfter(5 * time.Minute)
	h.store.assertFeedCleared(t, clearedAt)

	h.restart()
	h.ic.set(installconfig.Config{}, errors.New("broken again"))
	failedAgainSince, err := h.pollAfter(5 * time.Minute)
	if err == nil {
		t.Fatal("poll must fail")
	}
	h.assertStaleFeed(failedPoll("read install config: broken again", failedAgainSince), lastGood)
}

func TestFailedClearKeepsThePollAndIsRetried(t *testing.T) {
	t.Parallel()
	for name, refuse := range map[string]func(*memReleaseStore){
		"read refused":  func(s *memReleaseStore) { s.getErr = errors.New("store down") },
		"write refused": func(s *memReleaseStore) { s.upsertErr, s.failOnName = errors.New("store down"), pollTestFeed },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newPollHarness(t)
			h.ic.set(installconfig.Config{}, errors.New("broken"))
			failedSince, err := h.pollAfter(0)
			if err == nil {
				t.Fatal("poll must fail")
			}
			h.ic.set(sampleInstallConfig(), nil)
			refuse(h.store)
			h.mustPollAfter(5 * time.Minute)
			h.store.getErr, h.store.upsertErr = nil, nil
			h.assertStaleFeed(failedPoll("read install config: broken", failedSince), "")

			h.store.assertFeedCleared(t, h.mustPollAfter(5*time.Minute))
		})
	}
}

func TestRefusedPollCountsAsCompleted(t *testing.T) {
	t.Parallel()
	h := newPollHarness(t)
	h.ic.set(installconfig.Config{}, errors.New("broken"))
	if _, err := h.pollAfter(0); err == nil {
		t.Fatal("poll must fail")
	}
	h.assertStaleFeed(failedPoll("read install config: broken", h.now.Format(time.RFC3339)), "")

	h.ic.set(sampleInstallConfig(), nil)
	refusedSince := h.mustPollAfter(48 * time.Hour)
	completed := Condition{Type: ConditionPollSucceeded, Status: ConditionTrue, Reason: ReasonPollCompleted, LastTransitionTime: refusedSince}
	h.assertStaleFeed(completed, refusedSince)

	stillRefused := h.mustPollAfter(time.Hour)
	h.assertStaleFeed(completed, stillRefused)
	feed, _, _ := h.store.Get(context.Background(), pollTestFeed)
	if feed.Status.Reason == ReasonPollFailed || len(feed.Status.Checks) == 0 {
		t.Errorf("refusal lost its reason or checks: %+v", feed.Status)
	}
}

func TestPollFailureAfterRestartRecallsLastSuccess(t *testing.T) {
	t.Parallel()
	h := newPollHarness(t)
	lastGood := h.mustPollAfter(0)
	h.ic.set(installconfig.Config{}, errors.New("broken"))

	h.restart()
	failedSince, err := h.pollAfter(time.Hour)
	if err == nil {
		t.Fatal("poll must fail")
	}
	h.assertStaleFeed(failedPoll("read install config: broken", failedSince), lastGood)

	h.restart()
	if _, err := h.pollAfter(time.Hour); err == nil {
		t.Fatal("poll must fail")
	}
	h.assertStaleFeed(failedPoll("read install config: broken", failedSince), lastGood)
}

func TestPollFailureRecordingKeepsOriginalError(t *testing.T) {
	t.Parallel()
	for name, breakStore := range map[string]func(*memReleaseStore){
		"list fails":   func(s *memReleaseStore) { s.listErr = errors.New("store down") },
		"upsert fails": func(s *memReleaseStore) { s.upsertErr = errors.New("store down") },
		"only feed fails": func(s *memReleaseStore) {
			s.upsertErr, s.failOnName = errors.New("feed refused"), pollTestFeed
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newPollHarness(t)
			breakStore(h.store)
			cause := errors.New("broken")
			h.ic.set(installconfig.Config{}, cause)
			_, err := h.pollAfter(0)
			if h.store.listErr == nil && !errors.Is(err, cause) {
				t.Errorf("err = %v, want the install-config error", err)
			}
			if h.store.listErr != nil && !errors.Is(err, h.store.listErr) {
				t.Errorf("err = %v, want the store error", err)
			}
			if len(h.events.events) != 1 {
				t.Errorf("events = %+v, want one PollFailed", h.events.events)
			}
		})
	}
}

func TestPollFailureWithoutStoreOrEvents(t *testing.T) {
	t.Parallel()
	h := newPollHarness(t)
	h.ic.set(installconfig.Config{}, errors.New("broken"))
	h.v.store, h.v.events = nil, nil
	if _, err := h.pollAfter(0); err == nil {
		t.Fatal("poll must fail")
	}
}

type blockingInstallConfigReader struct {
	started func()
}

func (r blockingInstallConfigReader) ReadFacts(ctx context.Context) (installconfig.Facts, error) {
	r.started()
	<-ctx.Done()
	return installconfig.Facts{}, ctx.Err()
}

func TestInterruptedPollIsRecordedOnlyWhenItRanOutOfTime(t *testing.T) {
	t.Parallel()

	cancelled := newPollHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancelled.v.cfg.InstallConfig = blockingInstallConfigReader{started: cancel}
	if _, err := cancelled.v.PollOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if _, found, _ := cancelled.store.Get(context.Background(), pollTestFeed); found || len(cancelled.events.events) != 0 {
		t.Error("a cancelled poll must not be recorded as a failure")
	}

	expired := newPollHarness(t)
	expired.v.cfg.InstallConfig = blockingInstallConfigReader{started: func() {}}
	ctx, cancel = context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := expired.v.PollOnce(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if _, found, _ := expired.store.Get(context.Background(), pollTestFeed); !found {
		t.Error("a poll that ran out of time must be recorded")
	}
}

func TestPodOnlyPollClearsRecordedFailure(t *testing.T) {
	t.Parallel()
	store := newMemReleaseStore()
	pods := &memPodReader{err: errors.New("pods unreadable")}
	v, err := NewVerifier(Config{
		RunningVersion:     "1.0.0",
		PlatformNamespaces: []string{"tenant-compute"},
		Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
		AllowList:          newMemAllowListStore(ImageAllowListSpec{}),
		Pods:               pods,
	}, nil, nil, store, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.PollOnce(context.Background()); err == nil {
		t.Fatal("poll must fail while pods are unreadable")
	}
	if _, found, _ := store.Get(context.Background(), pollTestFeed); !found {
		t.Fatal("failure not recorded")
	}
	assertFeedStaleMetric(t, v, "1")
	pods.err = nil
	if _, err := v.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if feed, _, _ := store.Get(context.Background(), pollTestFeed); feed.Status.Phase != PhaseReplaced || feed.Status.Reason != "" || len(feed.Status.Conditions) != 0 {
		t.Errorf("recovered pod-only poll left the failure on the feed object: %+v", feed.Status)
	}
	assertFeedStaleMetric(t, v, "0")
}

func TestStoredLastSuccess(t *testing.T) {
	t.Parallel()
	const older, newer, newest = "2026-12-13T10:00:00Z", "2026-12-13T11:00:00Z", "2026-12-13T12:00:00Z"
	checked := func(name, channel, at string) Release {
		return Release{Metadata: ObjectMeta{Name: name}, Spec: ReleaseSpec{Channel: channel}, Status: ReleaseStatus{LastCheckedAt: at}}
	}
	failedFeed := checked(pollTestFeed, "stable", newest)
	failedFeed.Status.Conditions = []Condition{failedPoll("x", newest)}
	failedFeed.Status.LastSuccessAt = older
	clearedFeed := (&Verifier{cfg: Config{Channel: release.ChannelStable}}).buildClearedFeedRelease(time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC))

	for name, tc := range map[string]struct {
		items []Release
		want  string
	}{
		"nothing stored":            {nil, ""},
		"newest release wins":       {[]Release{checked("release-1.0.0", "stable", newer), checked("release-0.9.0", "stable", older)}, newer},
		"other channel ignored":     {[]Release{checked("release-1.0.0", "stable", older), checked("release-2.0.0", "canary", newest)}, older},
		"current object ignored":    {[]Release{checked("release-1.0.0", "stable", older), checked(CurrentReleaseObjectName, "stable", newest)}, older},
		"feed without condition":    {[]Release{checked(pollTestFeed, "stable", newest), checked("release-1.0.0", "stable", older)}, older},
		"unparsable time ignored":   {[]Release{checked("release-1.0.0", "stable", "soon")}, ""},
		"cleared feed ignored":      {[]Release{clearedFeed, checked("release-1.0.0", "stable", newer)}, newer},
		"recorded feed status wins": {[]Release{checked("release-1.0.0", "stable", newer), failedFeed}, older},
	} {
		if got := storedLastSuccess(tc.items, string(release.ChannelStable)); got != tc.want {
			t.Errorf("%s: storedLastSuccess = %q, want %q", name, got, tc.want)
		}
	}
}
