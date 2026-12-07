package rulebundle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/rulestore"
)

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newCacheAt(src Source, clock *fakeClock, log *slog.Logger) *Cache {
	return NewCache(CacheConfig{Source: src, Catalog: testCatalog, SaltKey: testSaltKey, Now: clock.now, Log: log})
}

// However many requests arrive, only the refresher reads the store: once
// at start and once per tick.
func TestCacheReadsTheStoreOncePerPoll(t *testing.T) {
	t.Run("requests never read it", func(t *testing.T) {
		src := &fakeSource{recs: euFilter}
		c := NewCache(CacheConfig{Source: src, Catalog: testCatalog, SaltKey: testSaltKey, Poll: time.Hour})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go c.Run(ctx)
		waitForBundle(t, c)
		h := NewHandler(HandlerConfig{Cache: c, Auth: acceptAll{}})
		var wg sync.WaitGroup
		for range 500 {
			wg.Go(func() {
				if rec := get(t, h, http.MethodGet, Path, nil); rec.Code != http.StatusOK {
					t.Errorf("status = %d", rec.Code)
				}
			})
		}
		wg.Wait()
		if n := src.reads(); n != 1 {
			t.Fatalf("store read %d times for 500 requests, want once", n)
		}
	})
	t.Run("one read per tick", func(t *testing.T) {
		src := &fakeSource{recs: euFilter}
		const poll = 20 * time.Millisecond
		c := NewCache(CacheConfig{Source: src, Catalog: testCatalog, SaltKey: testSaltKey, Poll: poll})
		ctx, cancel := context.WithCancel(t.Context())
		start := time.Now()
		stopped := make(chan struct{})
		go func() { c.Run(ctx); close(stopped) }()
		for src.reads() < 4 {
			time.Sleep(time.Millisecond)
		}
		cancel()
		<-stopped
		if limit := int(time.Since(start)/poll) + 1; src.reads() > limit {
			t.Fatalf("store read %d times in %s, want at most %d", src.reads(), time.Since(start), limit)
		}
	})
}

// A store failure keeps the last good bundle served, counts every failure
// and logs at most once a minute, naming the error and nothing it read.
func TestCacheKeepsTheLastGoodBundleOnAStoreFailure(t *testing.T) {
	var logs bytes.Buffer
	clock := &fakeClock{t: testIssued}
	src := &fakeSource{recs: euFilter}
	c := newCacheAt(src, clock, slog.New(slog.NewTextHandler(&logs, nil)))
	c.refresh(t.Context())
	good, _ := c.current()

	src.set(nil, errors.New("rulestore: list catalog: connection refused"))
	for range 3 {
		clock.advance(DefaultPoll)
		c.refresh(t.Context())
	}
	if cur, _ := c.current(); cur != good {
		t.Fatal("a store failure replaced the bundle")
	}
	if c.Failures() != 3 {
		t.Fatalf("failures = %d, want 3", c.Failures())
	}
	if n := strings.Count(logs.String(), "connection refused"); n != 1 {
		t.Fatalf("%d failure logs within a minute, want 1: %s", n, logs.String())
	}
	clock.advance(time.Minute)
	c.refresh(t.Context())
	if n := strings.Count(logs.String(), "connection refused"); n != 2 {
		t.Fatalf("%d failure logs after a minute, want 2: %s", n, logs.String())
	}
	assertNothingSensitive(t, logs.String())

	// Past the reissue interval, a failure still does not vouch for the old
	// rules any longer: valid_until stays where the last good read put it.
	clock.advance(DefaultReissue)
	c.refresh(t.Context())
	if cur, _ := c.current(); cur != good {
		t.Fatal("a failed read reissued the bundle")
	}
}

// Before the first good read nothing is served, and a failure leaves it so.
func TestCacheHasNoBundleUntilAGoodRead(t *testing.T) {
	src := &fakeSource{err: errors.New("connection refused")}
	c := newCacheAt(src, &fakeClock{t: testIssued}, slog.New(slog.DiscardHandler))
	c.refresh(t.Context())
	h := NewHandler(HandlerConfig{Cache: c, Auth: acceptAll{}})
	if rec := get(t, h, http.MethodGet, Path, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	src.set(euFilter, nil)
	c.refresh(t.Context())
	if rec := get(t, h, http.MethodGet, Path, nil); rec.Code != http.StatusOK {
		t.Fatalf("status after a good read = %d, want 200", rec.Code)
	}
}

// docOf reads the document out of the cache's current bundle.
func docOf(t *testing.T, c *Cache) Document {
	t.Helper()
	cur, _ := c.current()
	_, files := readArchive(t, cur.body)
	var data map[string]Document
	if err := json.Unmarshal(files["/data.json"], &data); err != nil {
		t.Fatal(err)
	}
	return data["rules"]
}

// Every Reissue the bundle is issued afresh with a later valid_until, and
// so a new revision, even when no rule changed; in between, an unchanged
// read rebuilds nothing.
func TestCacheReissues(t *testing.T) {
	clock := &fakeClock{t: testIssued}
	c := newCacheAt(&fakeSource{recs: euFilter}, clock, slog.New(slog.DiscardHandler))
	c.refresh(t.Context())
	first, _ := c.current()
	if got := docOf(t, c).ValidUntil; got != testIssued.Add(DefaultValidity).UnixNano() {
		t.Fatalf("valid_until = %d, want issue time + 60 s", got)
	}

	clock.advance(DefaultReissue - time.Second)
	c.refresh(t.Context())
	if cur, _ := c.current(); cur != first {
		t.Fatal("an unchanged read before the reissue built a new bundle")
	}

	clock.advance(time.Second)
	c.refresh(t.Context())
	second, _ := c.current()
	if second == first || second.revision == first.revision {
		t.Fatal("the reissue kept the revision")
	}
	if got, want := docOf(t, c).ValidUntil, testIssued.Add(DefaultReissue+DefaultValidity).UnixNano(); got != want {
		t.Fatalf("reissued valid_until = %d, want %d", got, want)
	}
}

// A changed rule is published on the next read; a read that differs only in
// what the policy does not see publishes nothing.
func TestCacheRebuildsOnlyOnChange(t *testing.T) {
	clock := &fakeClock{t: testIssued}
	src := &fakeSource{recs: euFilter}
	c := newCacheAt(src, clock, slog.New(slog.DiscardHandler))
	c.refresh(t.Context())
	first, changed := c.current()

	restamped := euFilter[0]
	restamped.Version, restamped.UpdatedBy, restamped.UpdatedAt = 9, "bob", testIssued
	src.set([]rulestore.Record{restamped}, nil)
	clock.advance(DefaultPoll)
	c.refresh(t.Context())
	if cur, _ := c.current(); cur != first {
		t.Fatal("a new version stamp built a new bundle")
	}

	spaced := euFilter[0]
	spaced.Body = json.RawMessage(" " + string(spaced.Body) + " ")
	src.set([]rulestore.Record{spaced}, nil)
	clock.advance(DefaultPoll)
	c.refresh(t.Context())
	if cur, _ := c.current(); cur != first {
		t.Fatal("a body that reads the same built a new bundle")
	}
	select {
	case <-changed:
		t.Fatal("waiters woken without a new bundle")
	default:
	}

	src.set(nil, nil)
	clock.advance(DefaultPoll)
	c.refresh(t.Context())
	if cur, _ := c.current(); cur == first || len(docOf(t, c).Tables) != 0 {
		t.Fatal("a deleted rule was not published")
	}
	select {
	case <-changed:
	default:
		t.Fatal("waiters not woken by a new bundle")
	}
}

// Run stops with its context, and a read cut short by the stop is not
// counted as the store failing.
func TestCacheRunStopsWithItsContext(t *testing.T) {
	src := &blockingSource{started: make(chan struct{})}
	c := NewCache(CacheConfig{Source: src, Catalog: testCatalog, SaltKey: testSaltKey})
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() { c.Run(ctx); close(stopped) }()
	<-src.started
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	if c.Failures() != 0 {
		t.Fatalf("failures = %d, want none for a read cut short by the stop", c.Failures())
	}
}

// blockingSource blocks every read until its context ends.
type blockingSource struct {
	once    sync.Once
	started chan struct{}
}

func (b *blockingSource) ListCatalog(ctx context.Context, _ string) ([]rulestore.Record, error) {
	b.once.Do(func() { close(b.started) })
	<-ctx.Done()
	return nil, ctx.Err()
}

// A read that outlasts the query timeout is a failure, and the next tick
// reads again.
func TestCacheBoundsEachRead(t *testing.T) {
	src := &blockingSource{started: make(chan struct{})}
	c := NewCache(CacheConfig{Source: src, Catalog: testCatalog, SaltKey: testSaltKey, QueryTimeout: 10 * time.Millisecond, Log: slog.New(slog.DiscardHandler)})
	c.refresh(t.Context())
	if c.Failures() != 1 || c.has() {
		t.Fatalf("failures = %d, bundle %v; want one failure and no bundle", c.Failures(), c.has())
	}
}

// Record sets that differ in anything the bundle reads fingerprint apart,
// including when fields would run together.
func TestFingerprint(t *testing.T) {
	base := rulestore.Record{ID: "1", Key: rulestore.Key{Catalog: "c", Namespace: []string{"a", "b"}, Table: "t"}, Kind: "row_filter", Body: json.RawMessage(`{}`)}
	variants := map[string]func(r *rulestore.Record){
		"id":               func(r *rulestore.Record) { r.ID = "2" },
		"catalog":          func(r *rulestore.Record) { r.Catalog = "d" },
		"namespace joined": func(r *rulestore.Record) { r.Namespace = []string{"ab"} },
		"namespace split":  func(r *rulestore.Record) { r.Namespace = []string{"a", "", "b"} },
		"table":            func(r *rulestore.Record) { r.Table = "u" },
		"kind":             func(r *rulestore.Record) { r.Kind = "column_mask" },
		"body":             func(r *rulestore.Record) { r.Body = json.RawMessage(`{"a":1}`) },
		"run together":     func(r *rulestore.Record) { r.Namespace, r.Table = []string{"a"}, "bt" },
	}
	want := fingerprint([]rulestore.Record{base})
	for name, edit := range variants {
		r := base
		r.Namespace = append([]string(nil), base.Namespace...)
		edit(&r)
		if fingerprint([]rulestore.Record{r}) == want {
			t.Errorf("%s: same fingerprint", name)
		}
	}
	other := base
	other.ID = "0"
	if fingerprint([]rulestore.Record{base, other}) != fingerprint([]rulestore.Record{other, base}) {
		t.Error("the store's row order moved the fingerprint")
	}
}
