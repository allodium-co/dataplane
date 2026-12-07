package rulebundle

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/rulestore"
)

// fakeSource returns recs, or err, and counts the reads and the catalogs
// asked for. It is safe for the refresher and a test to share.
type fakeSource struct {
	mu    sync.Mutex
	recs  []rulestore.Record
	err   error
	asked []string
}

func (f *fakeSource) ListCatalog(_ context.Context, catalog string) ([]rulestore.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, catalog)
	return f.recs, f.err
}

func (f *fakeSource) set(recs []rulestore.Record, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recs, f.err = recs, err
}

func (f *fakeSource) reads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

var _ Source = (*rulestore.Store)(nil)

// acceptAll lets every request through, for tests about what is served.
type acceptAll struct{}

func (acceptAll) Authenticate(context.Context, string) error { return nil }

// fakeAuth accepts "Bearer good", cannot tell for "Bearer down", and
// refuses everything else.
type fakeAuth struct{}

func (fakeAuth) Authenticate(_ context.Context, authorization string) error {
	switch authorization {
	case "Bearer good":
		return nil
	case "Bearer down":
		return ErrAuthUnavailable
	}
	return ErrUnauthenticated
}

var testIssued = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func fixedNow() time.Time { return testIssued }

func get(t *testing.T, h http.Handler, method, target string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	return getCtx(t.Context(), h, method, target, header)
}

func getCtx(ctx context.Context, h http.Handler, method, target string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, method, target, http.NoBody)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

var sensitive = []string{"s3cret-salt-key", "region = 'EU'", "eu-sales"}

var euFilter = []rulestore.Record{
	record("1", []string{"sales"}, "orders", filterBody(`["sales"]`, "orders", `"all_readers":false,"groups":["eu-sales"]`, "region = 'EU'")),
}

// builtCache is a Cache over src that has read it once, at testIssued.
func builtCache(t *testing.T, src Source) *Cache {
	t.Helper()
	c := NewCache(CacheConfig{Source: src, Catalog: testCatalog, SaltKey: testSaltKey, Now: fixedNow, Log: slog.New(slog.DiscardHandler)})
	c.refresh(t.Context())
	if cur, _ := c.current(); cur == nil {
		t.Fatal("the cache built no bundle")
	}
	return c
}

func TestHandler(t *testing.T) {
	src := &fakeSource{recs: euFilter}
	c := builtCache(t, src)
	revision := Build(euFilter, testSaltKey, testIssued.Add(DefaultValidity)).Revision
	auth := "Bearer good"

	tests := []struct {
		name     string
		method   string
		target   string
		header   map[string]string
		want     int
		wantBody bool
	}{
		{name: "the bundle", method: http.MethodGet, target: Path, header: map[string]string{"Authorization": auth}, want: http.StatusOK, wantBody: true},
		{name: "a query is ignored", method: http.MethodGet, target: Path + "?catalog=other", header: map[string]string{"Authorization": auth}, want: http.StatusOK, wantBody: true},
		{
			name: "the revision the caller holds", method: http.MethodGet, target: Path,
			header: map[string]string{"Authorization": auth, "If-None-Match": `"` + revision + `"`}, want: http.StatusNotModified,
		},
		{
			name: "the revision among others, weakly", method: http.MethodGet, target: Path,
			header: map[string]string{"Authorization": auth, "If-None-Match": `"old", W/"` + revision + `"`}, want: http.StatusNotModified,
		},
		{
			name: "an older revision", method: http.MethodGet, target: Path,
			header: map[string]string{"Authorization": auth, "If-None-Match": `"old"`}, want: http.StatusOK, wantBody: true,
		},
		{name: "no credentials", method: http.MethodGet, target: Path, want: http.StatusUnauthorized},
		{name: "a refused token", method: http.MethodGet, target: Path, header: map[string]string{"Authorization": "Bearer bad"}, want: http.StatusUnauthorized},
		{name: "authentication unavailable", method: http.MethodGet, target: Path, header: map[string]string{"Authorization": "Bearer down"}, want: http.StatusServiceUnavailable},
		{name: "POST", method: http.MethodPost, target: Path, header: map[string]string{"Authorization": auth}, want: http.StatusMethodNotAllowed},
		{name: "HEAD", method: http.MethodHead, target: Path, header: map[string]string{"Authorization": auth}, want: http.StatusMethodNotAllowed},
		{name: "another path", method: http.MethodGet, target: Path + "/rules", header: map[string]string{"Authorization": auth}, want: http.StatusNotFound},
		{name: "the root", method: http.MethodGet, target: "/", header: map[string]string{"Authorization": auth}, want: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			h := NewHandler(HandlerConfig{Cache: c, Auth: fakeAuth{}, Log: slog.New(slog.NewTextHandler(&logs, nil))})
			rec := get(t, h, tc.method, tc.target, tc.header)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.want, rec.Body)
			}
			if tc.want == http.StatusOK || tc.want == http.StatusNotModified {
				assertBundleHeaders(t, rec, revision)
			}
			if tc.wantBody {
				assertBundle(t, rec, revision)
			} else if strings.Contains(rec.Body.String(), "eu-sales") {
				t.Fatalf("a %d carries the rules: %s", rec.Code, rec.Body)
			}
			if tc.want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("401 without a bearer challenge: %v", rec.Header())
			}
			assertNothingSensitive(t, logs.String())
		})
	}
	src.mu.Lock()
	defer src.mu.Unlock()
	if len(src.asked) != 1 || src.asked[0] != testCatalog {
		t.Fatalf("store asked %q, want the configured catalog once, by the refresher alone", src.asked)
	}
}

func assertBundleHeaders(t *testing.T, rec *httptest.ResponseRecorder, revision string) {
	t.Helper()
	if got := rec.Header().Get("ETag"); got != `"`+revision+`"` {
		t.Fatalf("ETag = %q, want the quoted revision", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
}

func assertBundle(t *testing.T, rec *httptest.ResponseRecorder, revision string) {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != "application/vnd.openpolicyagent.bundles" {
		t.Fatalf("Content-Type = %q, without which OPA turns long polling off", got)
	}
	_, files := readArchive(t, rec.Body.Bytes())
	var data struct {
		Rules Document `json:"rules"`
	}
	if err := json.Unmarshal(files["/data.json"], &data); err != nil {
		t.Fatal(err)
	}
	if data.Rules.Revision != revision || data.Rules.SaltKey != testSaltKey || data.Rules.ValidUntil != testIssued.Add(DefaultValidity).UnixNano() {
		t.Fatalf("bundle data = %s", files["/data.json"])
	}
	if f := data.Rules.Tables["sales"]["orders"].Filters; len(f) != 1 || f[0].Groups[0] != "eu-sales" {
		t.Fatalf("bundle tables = %+v", data.Rules.Tables)
	}
}

func assertNothingSensitive(t *testing.T, logs string) {
	t.Helper()
	for _, s := range sensitive {
		if strings.Contains(logs, s) {
			t.Fatalf("logs carry %q: %s", s, logs)
		}
	}
}

// Without a rule store every request is refused, never answered with an
// empty bundle: that would tell the warehouses no table has rules.
func TestHandlerWithoutAStore(t *testing.T) {
	h := NewHandler(HandlerConfig{Auth: acceptAll{}})
	for _, header := range []map[string]string{nil, {"Prefer": "wait=30", "If-None-Match": `"x"`}} {
		rec := get(t, h, http.MethodGet, Path, header)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("ETag") != "" {
			t.Fatalf("status = %d, ETag %q; want 503 without one", rec.Code, rec.Header().Get("ETag"))
		}
	}
	if rec := get(t, NewHandler(HandlerConfig{Auth: fakeAuth{}}), http.MethodGet, Path, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("an unauthenticated request = %d, want 401 before anything else", rec.Code)
	}
}

// Before the refresher's first good read, requests are refused, and they
// never read the store themselves.
func TestHandlerBeforeTheFirstBuild(t *testing.T) {
	src := &fakeSource{recs: euFilter}
	c := NewCache(CacheConfig{Source: src, Catalog: testCatalog, SaltKey: testSaltKey})
	h := NewHandler(HandlerConfig{Cache: c, Auth: acceptAll{}})
	if rec := get(t, h, http.MethodGet, Path, nil); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("ETag") != "" {
		t.Fatalf("status = %d, ETag %q; want 503 without one", rec.Code, rec.Header().Get("ETag"))
	}
	if src.reads() != 0 {
		t.Fatal("a request read the store")
	}
}

// longPoll is a held request's outcome.
type longPoll struct {
	rec  *httptest.ResponseRecorder
	took time.Duration
}

// startPoll sends a long poll for etag in the background.
func startPoll(ctx context.Context, h http.Handler, etag, prefer string) <-chan longPoll {
	done := make(chan longPoll, 1)
	go func() {
		start := time.Now()
		rec := getCtx(ctx, h, http.MethodGet, Path, map[string]string{"If-None-Match": etag, "Prefer": prefer})
		done <- longPoll{rec: rec, took: time.Since(start)}
	}()
	return done
}

// waitForWaiters waits until h holds n long polls.
func waitForWaiters(t *testing.T, h http.Handler, n int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for h.(*handler).waiters.Load() != n {
		if time.Now().After(deadline) {
			t.Fatalf("waiters = %d, want %d", h.(*handler).waiters.Load(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

func awaitPoll(t *testing.T, done <-chan longPoll) longPoll {
	t.Helper()
	select {
	case p := <-done:
		return p
	case <-time.After(10 * time.Second):
		t.Fatal("the long poll was never answered")
		return longPoll{}
	}
}

func TestLongPoll(t *testing.T) {
	const prefer = "modes=snapshot,delta;wait=30"

	t.Run("a changed revision is answered at once", func(t *testing.T) {
		c := builtCache(t, &fakeSource{recs: euFilter})
		h := NewHandler(HandlerConfig{Cache: c, Auth: acceptAll{}})
		p := awaitPoll(t, startPoll(t.Context(), h, `"old"`, prefer))
		if p.rec.Code != http.StatusOK || p.took > 2*time.Second {
			t.Fatalf("status = %d after %s, want 200 at once", p.rec.Code, p.took)
		}
		assertBundle(t, p.rec, Build(euFilter, testSaltKey, testIssued.Add(DefaultValidity)).Revision)
	})

	t.Run("held until a new bundle, then that bundle", func(t *testing.T) {
		src := &fakeSource{}
		c := builtCache(t, src)
		h := NewHandler(HandlerConfig{Cache: c, Auth: acceptAll{}})
		old, _ := c.current()
		done := startPoll(t.Context(), h, old.etag, prefer)
		waitForWaiters(t, h, 1)
		src.set(euFilter, nil)
		c.refresh(t.Context())
		p := awaitPoll(t, done)
		if p.rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 with the new bundle", p.rec.Code)
		}
		assertBundle(t, p.rec, Build(euFilter, testSaltKey, testIssued.Add(DefaultValidity)).Revision)
		if h.(*handler).waiters.Load() != 0 {
			t.Fatal("the answered poll still counts as waiting")
		}
	})

	t.Run("held for the wait, then 304", func(t *testing.T) {
		c := builtCache(t, &fakeSource{recs: euFilter})
		h := NewHandler(HandlerConfig{Cache: c, Auth: acceptAll{}})
		cur, _ := c.current()
		p := awaitPoll(t, startPoll(t.Context(), h, cur.etag, "modes=snapshot;wait=1"))
		if p.rec.Code != http.StatusNotModified || p.took < time.Second {
			t.Fatalf("status = %d after %s, want 304 after the 1 s wait", p.rec.Code, p.took)
		}
		if p.rec.Body.Len() != 0 || p.rec.Header().Get("ETag") != cur.etag {
			t.Fatalf("304 with body %q, ETag %q", p.rec.Body, p.rec.Header().Get("ETag"))
		}
	})

	t.Run("a request that ends is let go", func(t *testing.T) {
		c := builtCache(t, &fakeSource{recs: euFilter})
		h := NewHandler(HandlerConfig{Cache: c, Auth: acceptAll{}})
		cur, _ := c.current()
		ctx, cancel := context.WithCancel(t.Context())
		done := startPoll(ctx, h, cur.etag, prefer)
		waitForWaiters(t, h, 1)
		cancel()
		if p := awaitPoll(t, done); p.took > 10*time.Second {
			t.Fatalf("held %s after the request ended", p.took)
		}
		waitForWaiters(t, h, 0)
	})

	t.Run("the refresher stopping lets every poll go", func(t *testing.T) {
		src := &fakeSource{recs: euFilter}
		c := NewCache(CacheConfig{Source: src, Catalog: testCatalog, SaltKey: testSaltKey, Poll: time.Hour, Now: fixedNow})
		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() { c.Run(ctx); close(stopped) }()
		waitForBundle(t, c)
		h := NewHandler(HandlerConfig{Cache: c, Auth: acceptAll{}})
		cur, _ := c.current()
		done := startPoll(t.Context(), h, cur.etag, prefer)
		waitForWaiters(t, h, 1)
		cancel()
		<-stopped
		if p := awaitPoll(t, done); p.rec.Code != http.StatusNotModified {
			t.Fatalf("status = %d, want 304", p.rec.Code)
		}
	})

	t.Run("past the waiter cap, answered at once without long polling", func(t *testing.T) {
		c := builtCache(t, &fakeSource{recs: euFilter})
		h := NewHandler(HandlerConfig{Cache: c, Auth: acceptAll{}, MaxWaiters: 2})
		cur, _ := c.current()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		held := []<-chan longPoll{startPoll(ctx, h, cur.etag, prefer), startPoll(ctx, h, cur.etag, prefer)}
		waitForWaiters(t, h, 2)
		p := awaitPoll(t, startPoll(t.Context(), h, cur.etag, prefer))
		// A 200 without the long-polling content type, so OPA falls back to
		// its polling delay instead of asking again at once.
		if p.rec.Code != http.StatusOK || p.took > 2*time.Second {
			t.Fatalf("status = %d after %s, want 200 at once", p.rec.Code, p.took)
		}
		if ct := p.rec.Header().Get("Content-Type"); ct != "application/gzip" {
			t.Fatalf("Content-Type = %q, want application/gzip", ct)
		}
		if p.rec.Body.Len() == 0 || p.rec.Header().Get("ETag") != cur.etag {
			t.Fatalf("body %d bytes, ETag %q, want the current bundle %q", p.rec.Body.Len(), p.rec.Header().Get("ETag"), cur.etag)
		}
		waitForWaiters(t, h, 2)
		cancel()
		for _, d := range held {
			awaitPoll(t, d)
		}
	})

	t.Run("without a wait, answered at once", func(t *testing.T) {
		c := builtCache(t, &fakeSource{recs: euFilter})
		h := NewHandler(HandlerConfig{Cache: c, Auth: acceptAll{}})
		cur, _ := c.current()
		for _, prefer := range []string{"", "modes=snapshot", "wait=0", "wait=soon"} {
			p := awaitPoll(t, startPoll(t.Context(), h, cur.etag, prefer))
			if p.rec.Code != http.StatusNotModified || p.took > 2*time.Second {
				t.Fatalf("Prefer %q: status = %d after %s, want 304 at once", prefer, p.rec.Code, p.took)
			}
		}
	})
}

func waitForBundle(t *testing.T, c *Cache) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !c.has() {
		if time.Now().After(deadline) {
			t.Fatal("the refresher built no bundle")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPreferredWait(t *testing.T) {
	tests := map[string]time.Duration{
		"":                             0,
		"modes=snapshot":               0,
		"modes=snapshot,delta;wait=30": 30 * time.Second,
		"modes=snapshot;wait=5":        5 * time.Second,
		"wait=30, modes=snapshot":      30 * time.Second,
		" WAIT = 7 ":                   7 * time.Second,
		"wait=60":                      MaxWait,
		"wait=61":                      MaxWait,
		"wait=99999999999999999":       MaxWait,
		"wait=999999999999999999999":   0,
		"wait=0":                       0,
		"wait=-5":                      0,
		"wait=1.5":                     0,
		"wait=":                        0,
		"respond-async":                0,
	}
	for prefer, want := range tests {
		if got := preferredWait(prefer); got != want {
			t.Errorf("preferredWait(%q) = %s, want %s", prefer, got, want)
		}
	}
}
