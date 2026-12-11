package jwks

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// fakeClock is a settable clock shared by the source and the test.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func jwkJSON(t *testing.T, key any, kid, use string) string {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKey{Key: key, KeyID: kid, Use: use})
	if err != nil {
		t.Fatalf("marshal jwk %s: %v", kid, err)
	}
	return string(b)
}

type testKeys struct {
	ec, rsa, ed, ecPrivate, oct, enc string
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKeys{
		ec:        jwkJSON(t, &ec.PublicKey, "ec", "sig"),
		rsa:       jwkJSON(t, &rk.PublicKey, "rsa", ""),
		ed:        jwkJSON(t, edPub, "ed", "sig"),
		ecPrivate: jwkJSON(t, ec, "ec-private", "sig"),
		oct:       jwkJSON(t, []byte("0123456789abcdef0123456789abcdef"), "oct", "sig"),
		enc:       jwkJSON(t, &ec.PublicKey, "ec-enc", "enc"),
	}
}

func kids(set jose.JSONWebKeySet) string {
	out := make([]string, len(set.Keys))
	for i, k := range set.Keys {
		out[i] = k.KeyID
	}
	return strings.Join(out, ",")
}

func TestParse(t *testing.T) {
	k := newTestKeys(t)
	tests := []struct {
		name     string
		raw      string
		wantKids string
		wantErr  string
	}{
		{name: "document", raw: `{"keys":[` + k.ec + `,` + k.rsa + `]}`, wantKids: "ec,rsa"},
		{name: "bare array", raw: "  [" + k.ec + "]\n", wantKids: "ec"},
		{name: "ed25519", raw: `[` + k.ed + `]`, wantKids: "ed"},
		{
			name:     "drops private, symmetric, encryption and unknown keys",
			raw:      `{"keys":[` + k.ecPrivate + `,` + k.oct + `,` + k.enc + `,{"kty":"XYZ","kid":"odd"},` + k.rsa + `]}`,
			wantKids: "rsa",
		},
		{name: "nothing usable", raw: `{"keys":[` + k.oct + `]}`, wantErr: "no public asymmetric"},
		{name: "empty document", raw: `{"keys":[]}`, wantErr: "no public asymmetric"},
		{name: "invalid document", raw: `{"keys":`, wantErr: "invalid key set document"},
		{name: "invalid array", raw: `[{`, wantErr: "invalid key array"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			set, err := Parse([]byte(tc.raw))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got := kids(set); got != tc.wantKids {
				t.Fatalf("kids = %q, want %q", got, tc.wantKids)
			}
		})
	}
}

func TestStatic(t *testing.T) {
	k := newTestKeys(t)
	s, err := NewStatic(`[` + k.ec + `]`)
	if err != nil {
		t.Fatalf("NewStatic: %v", err)
	}
	s.Start(t.Context()) // no-op for a pinned set
	if !s.Ready() {
		t.Fatal("static source must be ready")
	}
	set, err := s.KeySet(t.Context())
	if err != nil || kids(set) != "ec" {
		t.Fatalf("KeySet = %q, %v", kids(set), err)
	}
	if set, err := s.RefreshKeySet(t.Context()); err != nil || kids(set) != "ec" {
		t.Fatalf("RefreshKeySet = %q, %v; want the pinned set", kids(set), err)
	}
	if _, err := NewStatic(`[]`); err == nil {
		t.Fatal("NewStatic with no keys must fail")
	}
}

func TestNewLiveRejects(t *testing.T) {
	tests := []struct {
		name   string
		uri    string
		client *http.Client
	}{
		{name: "http scheme", uri: "http://idp.example/jwks", client: http.DefaultClient},
		{name: "relative", uri: "/jwks", client: http.DefaultClient},
		{name: "no host", uri: "https:///jwks", client: http.DefaultClient},
		{name: "unparseable", uri: "https://%zz", client: http.DefaultClient},
		{name: "nil client", uri: "https://idp.example/jwks"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewLive(tc.uri, tc.client, nil); err == nil {
				t.Fatal("NewLive must fail")
			}
		})
	}
	s, err := NewLive("https://idp.example/jwks", http.DefaultClient, nil)
	if err != nil || s.now == nil {
		t.Fatalf("NewLive defaults: %v", err)
	}
}

// idp is a TLS key-set endpoint whose response the test controls.
type idp struct {
	srv      *httptest.Server
	hits     atomic.Int32
	inFlight atomic.Int32
	maxSeen  atomic.Int32
	mu       sync.Mutex
	status   int
	body     string
	delay    time.Duration
}

func newIDP(t *testing.T, body string) *idp {
	t.Helper()
	p := &idp{status: http.StatusOK, body: body}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *idp) serve(w http.ResponseWriter, _ *http.Request) {
	p.hits.Add(1)
	n := p.inFlight.Add(1)
	defer p.inFlight.Add(-1)
	for {
		m := p.maxSeen.Load()
		if n <= m || p.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	p.mu.Lock()
	status, body, delay := p.status, p.body, p.delay
	p.mu.Unlock()
	time.Sleep(delay)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func (p *idp) set(status int, body string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status, p.body = status, body
}

func newLive(t *testing.T, p *idp, clock *fakeClock) *Source {
	t.Helper()
	s, err := NewLive(p.srv.URL+"/jwks", p.srv.Client(), clock.Now)
	if err != nil {
		t.Fatalf("NewLive: %v", err)
	}
	return s
}

func TestLiveCachesForTTL(t *testing.T) {
	k := newTestKeys(t)
	p := newIDP(t, `{"keys":[`+k.ec+`]}`)
	clock := newClock()
	s := newLive(t, p, clock)

	if s.Ready() {
		t.Fatal("not ready before the first fetch")
	}
	for range 3 {
		if set, err := s.KeySet(t.Context()); err != nil || kids(set) != "ec" {
			t.Fatalf("KeySet = %q, %v", kids(set), err)
		}
	}
	if got := p.hits.Load(); got != 1 {
		t.Fatalf("fetches within TTL = %d, want 1", got)
	}
	if !s.Ready() {
		t.Fatal("ready after a good fetch")
	}

	p.set(http.StatusOK, `[`+k.rsa+`]`)
	clock.Advance(cacheTTL)
	if set, err := s.KeySet(t.Context()); err != nil || kids(set) != "rsa" {
		t.Fatalf("after TTL KeySet = %q, %v; want the rotated set", kids(set), err)
	}
	if got := p.hits.Load(); got != 2 {
		t.Fatalf("fetches after TTL = %d, want 2", got)
	}
}

func TestLiveServesStaleThenFailsClosed(t *testing.T) {
	k := newTestKeys(t)
	p := newIDP(t, `{"keys":[`+k.ec+`]}`)
	clock := newClock()
	s := newLive(t, p, clock)
	if _, err := s.KeySet(t.Context()); err != nil {
		t.Fatalf("first fetch: %v", err)
	}

	p.set(http.StatusInternalServerError, "down")
	clock.Advance(cacheTTL)
	if set, err := s.KeySet(t.Context()); err != nil || kids(set) != "ec" {
		t.Fatalf("stale KeySet = %q, %v; want last good set", kids(set), err)
	}
	// Within the retry interval the failed fetch is not repeated.
	clock.Advance(retryInterval / 2)
	if _, err := s.KeySet(t.Context()); err != nil {
		t.Fatalf("stale KeySet in backoff: %v", err)
	}
	if got := p.hits.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2 (no retry inside the backoff)", got)
	}
	if !s.Ready() {
		t.Fatal("still ready while the stale set is usable")
	}

	clock.Advance(maxStale)
	if _, err := s.KeySet(t.Context()); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("past max stale err = %v, want the fetch error", err)
	}
	if s.Ready() {
		t.Fatal("not ready once the set is past max stale")
	}
	// Inside the backoff with nothing usable: an error without a fetch.
	if _, err := s.KeySet(t.Context()); err == nil || !strings.Contains(err.Error(), "failed recently") {
		t.Fatalf("backoff err = %v", err)
	}

	p.set(http.StatusOK, `[`+k.rsa+`]`)
	clock.Advance(retryInterval)
	if set, err := s.KeySet(t.Context()); err != nil || kids(set) != "rsa" {
		t.Fatalf("recovered KeySet = %q, %v", kids(set), err)
	}
}

func TestLiveRejectsBadResponses(t *testing.T) {
	k := newTestKeys(t)
	tests := []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{name: "non-200", status: http.StatusNotFound, body: "", wantErr: "HTTP 404"},
		{name: "too large", status: http.StatusOK, body: `{"keys":[` + k.ec + `],"pad":"` + strings.Repeat("x", maxBodyBytes) + `"}`, wantErr: "exceeds"},
		{name: "no usable keys", status: http.StatusOK, body: `{"keys":[` + k.oct + `]}`, wantErr: "no public asymmetric"},
		{name: "not json", status: http.StatusOK, body: "<html>", wantErr: "invalid key set document"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newIDP(t, tc.body)
			p.set(tc.status, tc.body)
			s := newLive(t, p, newClock())
			if _, err := s.KeySet(t.Context()); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestLiveUnreachable(t *testing.T) {
	p := newIDP(t, "")
	s := newLive(t, p, newClock())
	p.srv.Close()
	if _, err := s.KeySet(t.Context()); err == nil || !strings.Contains(err.Error(), "fetch") {
		t.Fatalf("err = %v, want a fetch error", err)
	}
}

func TestLiveFetchesOneAtATime(t *testing.T) {
	k := newTestKeys(t)
	p := newIDP(t, `[`+k.ec+`]`)
	p.delay = 50 * time.Millisecond
	clock := newClock()
	s := newLive(t, p, clock)

	run := func() {
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if _, err := s.KeySet(t.Context()); err != nil {
					t.Errorf("KeySet: %v", err)
				}
			})
		}
		wg.Wait()
	}
	run() // nothing cached: everyone waits on the one fetch
	clock.Advance(cacheTTL)
	run() // stale: one caller fetches, the rest get the previous set

	if got := p.maxSeen.Load(); got != 1 {
		t.Fatalf("max concurrent fetches = %d, want 1", got)
	}
	if got := p.hits.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}
}

func TestLiveForcedRefreshIsRateLimited(t *testing.T) {
	k := newTestKeys(t)
	p := newIDP(t, `[`+k.ec+`]`)
	clock := newClock()
	s := newLive(t, p, clock)
	if _, err := s.KeySet(t.Context()); err != nil {
		t.Fatalf("first fetch: %v", err)
	}

	step := func(advance time.Duration, wantKids string, wantHits int32) {
		t.Helper()
		clock.Advance(advance)
		set, err := s.RefreshKeySet(t.Context())
		if err != nil || kids(set) != wantKids {
			t.Fatalf("RefreshKeySet = %q, %v; want %q", kids(set), err, wantKids)
		}
		if got := p.hits.Load(); got != wantHits {
			t.Fatalf("fetches = %d, want %d", got, wantHits)
		}
	}

	// The issuer rotates in a key while the cached set is still fresh.
	p.set(http.StatusOK, `[`+k.ec+`,`+k.rsa+`]`)
	step(time.Second, "ec,rsa", 2)
	// Inside the window: the current set, no fetch.
	p.set(http.StatusOK, `[`+k.ed+`]`)
	step(forcedRefreshInterval-2*time.Second, "ec,rsa", 2)
	// The window has passed: fetches again.
	step(2*time.Second, "ed", 3)
	// KeySet is unaffected: the set a forced fetch got is fresh.
	if set, err := s.KeySet(t.Context()); err != nil || kids(set) != "ed" || p.hits.Load() != 3 {
		t.Fatalf("KeySet = %q, %v after %d fetches", kids(set), err, p.hits.Load())
	}
}

func TestLiveForcedRefreshRespectsBackoff(t *testing.T) {
	k := newTestKeys(t)
	p := newIDP(t, `[`+k.ec+`]`)
	clock := newClock()
	s := newLive(t, p, clock)
	if _, err := s.KeySet(t.Context()); err != nil {
		t.Fatalf("first fetch: %v", err)
	}

	p.set(http.StatusInternalServerError, "down")
	clock.Advance(time.Second)
	// A failed forced fetch still serves the usable cached set, so the
	// caller denies for the signature, not for an outage.
	if set, err := s.RefreshKeySet(t.Context()); err != nil || kids(set) != "ec" {
		t.Fatalf("failed forced fetch = %q, %v; want the cached set", kids(set), err)
	}
	if got := p.hits.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}

	// Well past the forced window, a TTL refetch fails and starts a backoff.
	clock.Advance(cacheTTL)
	if _, err := s.KeySet(t.Context()); err != nil {
		t.Fatalf("stale KeySet: %v", err)
	}
	if got := p.hits.Load(); got != 3 {
		t.Fatalf("fetches = %d, want 3", got)
	}
	// Inside the backoff a forced refresh does not fetch.
	clock.Advance(retryInterval / 2)
	if set, err := s.RefreshKeySet(t.Context()); err != nil || kids(set) != "ec" {
		t.Fatalf("RefreshKeySet in backoff = %q, %v", kids(set), err)
	}
	if got := p.hits.Load(); got != 3 {
		t.Fatalf("fetches in backoff = %d, want 3", got)
	}

	// After the backoff the forced fetch runs and picks up the new key.
	p.set(http.StatusOK, `[`+k.rsa+`]`)
	clock.Advance(retryInterval)
	if set, err := s.RefreshKeySet(t.Context()); err != nil || kids(set) != "rsa" {
		t.Fatalf("RefreshKeySet after backoff = %q, %v", kids(set), err)
	}
	if got := p.hits.Load(); got != 4 {
		t.Fatalf("fetches after backoff = %d, want 4", got)
	}
}

func TestLiveForcedRefreshFailsClosedWithoutUsableSet(t *testing.T) {
	p := newIDP(t, "down")
	p.set(http.StatusInternalServerError, "down")
	s := newLive(t, p, newClock())
	if _, err := s.RefreshKeySet(t.Context()); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("err = %v, want the fetch error", err)
	}
}

func TestLiveForcedRefreshFetchesOneAtATime(t *testing.T) {
	k := newTestKeys(t)
	p := newIDP(t, `[`+k.ec+`]`)
	p.delay = 50 * time.Millisecond
	clock := newClock()
	s := newLive(t, p, clock)

	run := func() {
		var wg sync.WaitGroup
		for i := range 20 {
			wg.Go(func() {
				get := s.RefreshKeySet
				if i%2 == 0 {
					get = s.KeySet
				}
				if _, err := get(t.Context()); err != nil {
					t.Errorf("key set: %v", err)
				}
			})
		}
		wg.Wait()
	}
	run() // nothing cached: one fetch, the rest wait on it and reuse it
	clock.Advance(forcedRefreshInterval)
	run() // fresh but past the window: one forced fetch, the rest get the cached set

	if got := p.maxSeen.Load(); got != 1 {
		t.Fatalf("max concurrent fetches = %d, want 1", got)
	}
	if got := p.hits.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}
}

func TestLiveCallerCancellationDoesNotFailFetch(t *testing.T) {
	k := newTestKeys(t)
	p := newIDP(t, `[`+k.ec+`]`)
	s := newLive(t, p, newClock())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.KeySet(ctx); err != nil {
		t.Fatalf("KeySet with a cancelled caller: %v", err)
	}
}

func TestStartFetchesInBackground(t *testing.T) {
	k := newTestKeys(t)
	p := newIDP(t, `[`+k.ec+`]`)
	s := newLive(t, p, newClock())
	s.poll = time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for !s.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("source never became ready")
		}
		time.Sleep(time.Millisecond)
	}
}

func writeCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.crt")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNewHTTPClient(t *testing.T) {
	k := newTestKeys(t)
	p := newIDP(t, `[`+k.ec+`]`)

	caPEM, err := os.ReadFile(writeCA(t, p.srv))
	if err != nil {
		t.Fatal(err)
	}
	withCA, err := NewHTTPClient(caPEM)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	s, err := NewLive(p.srv.URL, withCA, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.KeySet(t.Context()); err != nil {
		t.Fatalf("fetch trusting the bundle: %v", err)
	}

	// Without the bundle only the system roots are trusted, which do not
	// include the test server's self-signed certificate.
	system, err := NewHTTPClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err = NewLive(p.srv.URL, system, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.KeySet(t.Context()); err == nil {
		t.Fatal("fetch must fail against an untrusted certificate")
	}

	if _, err := NewHTTPClient([]byte("not a certificate")); err == nil {
		t.Fatal("a bundle without PEM certificates must be rejected")
	}
}

func TestKeySetChangeLogsWarnAndIncrementsMetrics(t *testing.T) {
	k := newTestKeys(t)
	p := newIDP(t, `{"keys":[`+k.ec+`]}`)
	clk := newClock()
	s, err := NewLive(p.srv.URL, p.srv.Client(), clk.Now)
	if err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(orig) })

	if _, err := s.KeySet(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.KeySetChanges() != 0 {
		t.Fatalf("initial fetch counted as change: %d", s.KeySetChanges())
	}
	if logs.Len() != 0 {
		t.Fatalf("initial fetch logged warn: %s", logs.String())
	}

	clk.Advance(cacheTTL + time.Second)
	if _, err := s.KeySet(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.KeySetChanges() != 0 || logs.Len() != 0 {
		t.Fatalf("unchanged refetch logged or counted: count=%d logs=%s", s.KeySetChanges(), logs.String())
	}

	p.set(http.StatusOK, `{"keys":[`+k.ec+`,`+k.rsa+`]}`)
	clk.Advance(cacheTTL + time.Second)
	if _, err := s.KeySet(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.KeySetChanges() != 1 {
		t.Fatalf("KeySetChanges = %d, want 1", s.KeySetChanges())
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "added_kids=[rsa]") {
		t.Fatalf("expected WARN log naming added kid rsa, got: %s", logs.String())
	}

	logs.Reset()
	p.set(http.StatusOK, `{"keys":[`+k.rsa+`]}`)
	clk.Advance(cacheTTL + time.Second)
	if _, err := s.KeySet(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.KeySetChanges() != 2 {
		t.Fatalf("KeySetChanges = %d, want 2", s.KeySetChanges())
	}
	if !strings.Contains(logs.String(), "removed_kids=[ec]") {
		t.Fatalf("expected WARN log naming removed kid ec, got: %s", logs.String())
	}

	var prom bytes.Buffer
	s.WriteMetrics(&prom, "allodium_authz_jwks")
	got := prom.String()
	for _, want := range []string{
		"allodium_authz_jwks_keyset_changes_total 2\n",
		"allodium_authz_jwks_keys 1\n",
		"allodium_authz_jwks_last_change_timestamp_seconds ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("metrics missing %q:\n%s", want, got)
		}
	}
}
