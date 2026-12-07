package netcanary

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// listening is a local TCP listener that accepts and closes every
// connection, and counts them.
type listening struct {
	ln net.Listener

	mu sync.Mutex
	n  int
}

func newListening(t *testing.T) *listening {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &listening{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.mu.Lock()
			l.n++
			l.mu.Unlock()
			_ = c.Close()
		}
	}()
	return l
}

func (l *listening) addr() string { return l.ln.Addr().String() }

// closedAddr is a local address nothing listens on: a dial is refused.
func closedAddr(t *testing.T) string {
	t.Helper()
	l := newListening(t)
	addr := l.addr()
	_ = l.ln.Close()
	return addr
}

// fakeResolver answers addrs, or err.
type fakeResolver struct {
	addrs []string
	err   error
}

func (r fakeResolver) LookupHost(context.Context, string) ([]string, error) { return r.addrs, r.err }

// recordingDial fails every dial with err, or hangs until its context ends
// when err is nil, and records the addresses dialled.
type recordingDial struct {
	err error

	mu    sync.Mutex
	addrs []string
}

func (d *recordingDial) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	if d.err != nil {
		return nil, d.err
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (d *recordingDial) dialled() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func newTestProber(t *testing.T, cfg ProberConfig) *Prober {
	t.Helper()
	if cfg.Log == nil {
		cfg.Log = discard()
	}
	p, err := NewProber(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProbe(t *testing.T) {
	refused := errors.New("connect: connection refused")
	tests := []struct {
		name     string
		cfg      func(t *testing.T) (ProberConfig, *recordingDial)
		want     Result
		attempts int // dials made, when a recordingDial is used
	}{
		{name: "a listening target is reached", want: Reached, cfg: func(t *testing.T) (ProberConfig, *recordingDial) {
			return ProberConfig{Target: newListening(t).addr()}, nil
		}},
		{name: "a closed port is blocked", want: Blocked, cfg: func(t *testing.T) (ProberConfig, *recordingDial) {
			return ProberConfig{Target: closedAddr(t)}, nil
		}},
		{name: "every attempt refused", want: Blocked, attempts: 3, cfg: func(*testing.T) (ProberConfig, *recordingDial) {
			d := &recordingDial{err: refused}
			return ProberConfig{Target: "polaris:8181", Resolver: fakeResolver{addrs: []string{"10.96.0.9"}}, Dial: d.dial}, d
		}},
		{name: "every attempt timed out, as a dropped connection does", want: Blocked, attempts: 3, cfg: func(*testing.T) (ProberConfig, *recordingDial) {
			d := &recordingDial{}
			return ProberConfig{Target: "polaris:8181", Resolver: fakeResolver{addrs: []string{"10.96.0.9"}}, Dial: d.dial, AttemptTimeout: 5 * time.Millisecond}, d
		}},
		{name: "a name that does not resolve", want: Unresolved, attempts: 0, cfg: func(*testing.T) (ProberConfig, *recordingDial) {
			d := &recordingDial{err: refused}
			nx := &net.DNSError{Err: "no such host", Name: "polaris", IsNotFound: true}
			return ProberConfig{Target: "polaris:8181", Resolver: fakeResolver{err: nx}, Dial: d.dial}, d
		}},
		{name: "a name that resolves to nothing", want: Unresolved, attempts: 0, cfg: func(*testing.T) (ProberConfig, *recordingDial) {
			d := &recordingDial{err: refused}
			return ProberConfig{Target: "polaris:8181", Resolver: fakeResolver{}, Dial: d.dial}, d
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, d := tc.cfg(t)
			if got := newTestProber(t, cfg).Probe(t.Context()); got != tc.want {
				t.Fatalf("Probe = %s, want %s", got, tc.want)
			}
			if d != nil && len(d.dialled()) != tc.attempts {
				t.Fatalf("dialled %v, want %d attempts", d.dialled(), tc.attempts)
			}
		})
	}
}

// Every address the name resolves to is tried, on the target's port, and
// one connection is enough.
func TestProbeTriesEveryAddress(t *testing.T) {
	l := newListening(t)
	_, port, _ := net.SplitHostPort(l.addr())
	var tried []string
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		tried = append(tried, addr)
		if strings.HasPrefix(addr, "10.") {
			return nil, errors.New("refused")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	p := newTestProber(t, ProberConfig{Target: "polaris:" + port, Resolver: fakeResolver{addrs: []string{"10.96.0.9", "127.0.0.1"}}, Dial: dial})
	if got := p.Probe(t.Context()); got != Reached {
		t.Fatalf("Probe = %s, want reached", got)
	}
	if want := []string{"10.96.0.9:" + port, "127.0.0.1:" + port}; strings.Join(tried, ",") != strings.Join(want, ",") {
		t.Fatalf("tried %v, want %v", tried, want)
	}
}

// One resolving attempt makes the probe blocked rather than unresolved:
// that attempt really dialled and failed.
func TestProbeBlockedOnceAnAttemptResolves(t *testing.T) {
	calls := 0
	resolver := resolverFunc(func() ([]string, error) {
		calls++
		if calls == 2 {
			return []string{"10.96.0.9"}, nil
		}
		return nil, errors.New("timeout")
	})
	d := &recordingDial{err: errors.New("refused")}
	p := newTestProber(t, ProberConfig{Target: "polaris:8181", Resolver: resolver, Dial: d.dial})
	if got := p.Probe(t.Context()); got != Blocked || calls != 3 {
		t.Fatalf("Probe = %s after %d lookups, want blocked after 3", got, calls)
	}
}

type resolverFunc func() ([]string, error)

func (f resolverFunc) LookupHost(context.Context, string) ([]string, error) { return f() }

func TestNewProberRefusesABadTarget(t *testing.T) {
	for _, target := range []string{"", "polaris", ":8181", "polaris:", "polaris:http", "polaris:0", "polaris:70000"} {
		if _, err := NewProber(ProberConfig{Target: target}); err == nil {
			t.Errorf("NewProber(%q) accepted it", target)
		}
	}
}

func serveProber(t *testing.T, p *Prober, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, target, http.NoBody))
	return rec
}

func TestProberHandler(t *testing.T) {
	d := &recordingDial{err: errors.New("refused")}
	p := newTestProber(t, ProberConfig{Target: "polaris:8181", Resolver: fakeResolver{addrs: []string{"10.96.0.9"}}, Dial: d.dial})
	tests := []struct {
		method, target string
		status         int
		body           string
	}{
		{http.MethodGet, "/probe", 200, `{"target":"blocked"}`},
		{http.MethodGet, "/healthz", 200, ``},
		{http.MethodPost, "/probe", 405, "method not allowed\n"},
		{http.MethodHead, "/probe", 405, "method not allowed\n"},
		{http.MethodPut, "/healthz", 405, "method not allowed\n"},
		{http.MethodGet, "/", 404, "404 page not found\n"},
		{http.MethodGet, "/probe/", 404, "404 page not found\n"},
		{http.MethodPost, "/other", 404, "404 page not found\n"},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			rec := serveProber(t, p, tc.method, tc.target)
			if rec.Code != tc.status || rec.Body.String() != tc.body {
				t.Fatalf("%s %s = %d %q, want %d %q", tc.method, tc.target, rec.Code, rec.Body.String(), tc.status, tc.body)
			}
			if rec.Code == 405 && rec.Header().Get("Allow") != http.MethodGet {
				t.Fatalf("Allow = %q, want GET", rec.Header().Get("Allow"))
			}
		})
	}
	rec := serveProber(t, p, http.MethodGet, "/probe")
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
}

// Nothing in a request chooses what the canary dials.
func TestProbeTargetIsNotTheRequests(t *testing.T) {
	d := &recordingDial{err: errors.New("refused")}
	p := newTestProber(t, ProberConfig{Target: "polaris:8181", Resolver: fakeResolver{addrs: []string{"10.96.0.9"}}, Dial: d.dial})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/probe?target=evil.example.com:22&host=evil", http.NoBody)
	req.Host = "evil.example.com:22"
	req.Header.Set("X-Target", "evil.example.com:22")
	p.ServeHTTP(httptest.NewRecorder(), req)
	for _, a := range d.dialled() {
		if a != "10.96.0.9:8181" {
			t.Fatalf("dialled %q, want only the configured target", a)
		}
	}
}

// A probe whose client left is neither answered nor logged.
func TestProbeAbandonedIsNotRecorded(t *testing.T) {
	var logs bytes.Buffer
	d := &recordingDial{err: errors.New("refused")}
	p := newTestProber(t, ProberConfig{Target: "polaris:8181", Resolver: fakeResolver{addrs: []string{"10.96.0.9"}}, Dial: d.dial,
		Log: slog.New(slog.NewTextHandler(&logs, nil))})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/probe", http.NoBody))
	if rec.Body.Len() != 0 || logs.Len() != 0 {
		t.Fatalf("answered %q and logged %q, want neither", rec.Body.String(), logs.String())
	}
}

// The probe logs when its result changes, not on every probe, and warns
// when it reaches the target.
func TestProbeLogsChanges(t *testing.T) {
	var logs bytes.Buffer
	target := newListening(t)
	p := newTestProber(t, ProberConfig{Target: target.addr(), Log: slog.New(slog.NewTextHandler(&logs, nil))})
	for range 3 {
		serveProber(t, p, http.MethodGet, "/probe")
	}
	if n := strings.Count(logs.String(), "probe result changed"); n != 1 || !strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("logs after three reached probes:\n%s\nwant one warning", logs.String())
	}
	_ = target.ln.Close()
	serveProber(t, p, http.MethodGet, "/probe")
	serveProber(t, p, http.MethodGet, "/probe")
	if n := strings.Count(logs.String(), "probe result changed"); n != 2 || !strings.Contains(logs.String(), "level=INFO") {
		t.Fatalf("logs after the target closed:\n%s\nwant one more line, at info", logs.String())
	}
}

func TestProbeMainConfigErrors(t *testing.T) {
	tests := map[string]map[string]string{
		"no target":          {},
		"blank target":       {"CANARY_TARGET": "  "},
		"target without one": {"CANARY_TARGET": "polaris"},
		"bad listen address": {"CANARY_TARGET": "polaris:8181", "CANARY_LISTEN_ADDR": "9197"},
		"port in use":        {"CANARY_TARGET": "polaris:8181"},
	}
	for name, env := range tests {
		t.Run(name, func(t *testing.T) {
			if name == "port in use" {
				env["CANARY_LISTEN_ADDR"] = newListening(t).addr()
			}
			if code := ProbeMain(t.Context(), func(k string) string { return env[k] }); code != 1 {
				t.Fatalf("exit code = %d, want 1", code)
			}
		})
	}
}

func TestLoadProbeReportsEveryProblem(t *testing.T) {
	env := map[string]string{"CANARY_LISTEN_ADDR": "nope"}
	_, _, err := loadProbe(func(k string) string { return env[k] }, discard())
	if err == nil || !strings.Contains(err.Error(), "CANARY_TARGET is required") || !strings.Contains(err.Error(), "CANARY_LISTEN_ADDR") {
		t.Fatalf("err = %v, want both variables named", err)
	}
	_, addr, err := loadProbe(func(k string) string { return map[string]string{"CANARY_TARGET": " polaris:8181 "}[k] }, discard())
	if err != nil || addr != DefaultListenAddr {
		t.Fatalf("loadProbe = %q, %v; want the default listen address", addr, err)
	}
}

// ProbeMain serves until its context ends, then exits 0.
func TestProbeMainServesAndStops(t *testing.T) {
	addr := closedAddr(t)
	target := newListening(t)
	env := map[string]string{"CANARY_TARGET": target.addr(), "CANARY_LISTEN_ADDR": addr}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() { done <- ProbeMain(ctx, func(k string) string { return env[k] }) }()

	var resp *http.Response
	deadline := time.Now().Add(5 * time.Second)
	for {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/probe", http.NoBody)
		var err error
		if resp, err = http.DefaultClient.Do(req); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the probe never answered: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	var body bytes.Buffer
	_, _ = body.ReadFrom(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || body.String() != `{"target":"reached"}` {
		t.Fatalf("GET /probe = %d %s", resp.StatusCode, body.String())
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ProbeMain did not stop")
	}
}

// Serve returns the server's own failure.
func TestServeReturnsTheServersError(t *testing.T) {
	l := newListening(t)
	_ = l.ln.Close()
	if err := Serve(t.Context(), l.ln, http.NotFoundHandler()); err == nil {
		t.Fatal("Serve on a closed listener returned nil")
	}
}
