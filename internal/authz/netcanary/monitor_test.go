package netcanary

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCanary answers every probe with status and body, which a test may
// change between rounds.
type fakeCanary struct {
	srv *httptest.Server

	mu     sync.Mutex
	status int
	body   string
}

func newFakeCanary(t *testing.T, status int, body string) *fakeCanary {
	t.Helper()
	c := &fakeCanary{status: status, body: body}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if r.URL.Path == "/elsewhere" {
			_, _ = w.Write([]byte(`{"target":"blocked"}`))
			return
		}
		if c.status == http.StatusFound {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(c.status)
		_, _ = w.Write([]byte(c.body))
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *fakeCanary) answer(status int, body string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status, c.body = status, body
}

func (c *fakeCanary) url() string { return c.srv.URL + ProbePath }

const (
	blockedBody    = `{"target":"blocked"}`
	reachedBody    = `{"target":"reached"}`
	unresolvedBody = `{"target":"unresolved"}`
)

// clock is a settable Now.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestMonitor(t *testing.T, cfg MonitorConfig) *Monitor {
	t.Helper()
	if cfg.Log == nil {
		cfg.Log = discard()
	}
	cfg.ControlTimeout = cmpOr(cfg.ControlTimeout, time.Second)
	m, err := NewMonitor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func cmpOr(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}

// causeOf is the cause err names, or "" for nil.
func causeOf(t *testing.T, err error) Cause {
	t.Helper()
	if err == nil {
		return causeNone
	}
	var ne *NotEnforcedError
	if !errors.As(err, &ne) || !errors.Is(err, ErrNotEnforced) {
		t.Fatalf("err = %v, want a *NotEnforcedError matching ErrNotEnforced", err)
	}
	if !strings.Contains(err.Error(), string(ne.Cause)) {
		t.Fatalf("err = %q does not name its cause %s", err, ne.Cause)
	}
	return ne.Cause
}

// Enforcement is confirmed only by a canary that was blocked while the
// verifier connected; every other round says why not.
func TestMonitorRound(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		down    bool // the canary's server is gone
		control bool // the control listens
		want    Cause
	}{
		{name: "canary blocked, control connects", status: 200, body: blockedBody, control: true, want: causeNone},
		{name: "canary reached Polaris", status: 200, body: reachedBody, control: true, want: CauseCanaryReachedTarget},
		{name: "canary reached Polaris, control down too", status: 200, body: reachedBody, want: CauseCanaryReachedTarget},
		{name: "canary cannot resolve Polaris", status: 200, body: unresolvedBody, control: true, want: CauseCanaryUnresolved},
		{name: "canary blocked, but so is the verifier", status: 200, body: blockedBody, want: CauseControlUnreachable},
		{name: "canary errs", status: 500, body: blockedBody, control: true, want: CauseCanaryUnreachable},
		{name: "canary redirects", status: http.StatusFound, control: true, want: CauseCanaryUnreachable},
		{name: "canary garbled", status: 200, body: `blocked`, control: true, want: CauseCanaryUnreachable},
		{name: "canary answers an unknown result", status: 200, body: `{"target":"maybe"}`, control: true, want: CauseCanaryUnreachable},
		{name: "canary answers nothing", status: 200, body: ``, control: true, want: CauseCanaryUnreachable},
		{name: "canary not there", down: true, control: true, want: CauseCanaryUnreachable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			canary := newFakeCanary(t, tc.status, tc.body)
			if tc.down {
				canary.srv.Close()
			}
			control := closedAddr(t)
			if tc.control {
				control = newListening(t).addr()
			}
			m := newTestMonitor(t, MonitorConfig{CanaryURL: canary.url(), Control: control})
			m.check(t.Context())
			if got := causeOf(t, m.Enforced()); got != tc.want {
				t.Fatalf("Enforced names %q, want %q", got, tc.want)
			}
		})
	}
}

// Until a round has confirmed enforcement it is not known: the monitor
// fails closed.
func TestMonitorRedBeforeTheFirstRound(t *testing.T) {
	m := newTestMonitor(t, MonitorConfig{CanaryURL: "http://canary:9197/probe", Control: "polaris:8181"})
	if got := causeOf(t, m.Enforced()); got != CauseUnmeasured {
		t.Fatalf("Enforced names %q before any round, want unmeasured", got)
	}
}

// A confirmation lasts StaleRounds intervals and no longer.
func TestMonitorConfirmationGoesStale(t *testing.T) {
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	canary := newFakeCanary(t, 200, blockedBody)
	m := newTestMonitor(t, MonitorConfig{CanaryURL: canary.url(), Control: newListening(t).addr(), Interval: 10 * time.Second, Now: clk.now})
	m.check(t.Context())
	clk.advance(30 * time.Second)
	if err := m.Enforced(); err != nil {
		t.Fatalf("Enforced three intervals after a confirmation = %v, want nil", err)
	}
	clk.advance(time.Millisecond)
	if got := causeOf(t, m.Enforced()); got != CauseStale {
		t.Fatalf("Enforced past three intervals names %q, want stale", got)
	}
	m.check(t.Context())
	if err := m.Enforced(); err != nil {
		t.Fatalf("Enforced after a fresh round = %v, want nil", err)
	}
}

// One red round after green refuses at once: a confirmation does not
// outlive a round that contradicts it.
func TestMonitorRedRoundEndsAConfirmation(t *testing.T) {
	canary := newFakeCanary(t, 200, blockedBody)
	m := newTestMonitor(t, MonitorConfig{CanaryURL: canary.url(), Control: newListening(t).addr()})
	m.check(t.Context())
	canary.answer(200, reachedBody)
	m.check(t.Context())
	if got := causeOf(t, m.Enforced()); got != CauseCanaryReachedTarget {
		t.Fatalf("Enforced names %q, want canary_reached_target", got)
	}
}

// Each change of finding is logged once, at info when enforcement is
// confirmed and at error with its cause when it is not; repeats are not.
func TestMonitorLogsChangesOnce(t *testing.T) {
	var logs bytes.Buffer
	canary := newFakeCanary(t, 200, blockedBody)
	m := newTestMonitor(t, MonitorConfig{CanaryURL: canary.url(), Control: newListening(t).addr(), Log: slog.New(slog.NewTextHandler(&logs, nil))})
	for _, body := range []string{blockedBody, blockedBody, reachedBody, reachedBody, unresolvedBody, blockedBody} {
		canary.answer(200, body)
		m.check(t.Context())
		_ = m.Enforced()
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	want := []string{"level=INFO", "cause=canary_reached_target", "cause=canary_unresolved", "level=INFO"}
	if len(lines) != len(want) {
		t.Fatalf("logged %d lines, want %d:\n%s", len(lines), len(want), logs.String())
	}
	for i, w := range want {
		if !strings.Contains(lines[i], w) {
			t.Errorf("line %d = %s, want %s", i, lines[i], w)
		}
	}
	if !strings.Contains(lines[1], "level=ERROR") {
		t.Errorf("a red finding logged as %s, want an error", lines[1])
	}
}

// A red finding's log carries the error behind it, for the operator.
func TestMonitorLogsTheErrorBehindACause(t *testing.T) {
	var logs bytes.Buffer
	canary := newFakeCanary(t, 503, "")
	m := newTestMonitor(t, MonitorConfig{CanaryURL: canary.url(), Control: newListening(t).addr(), Log: slog.New(slog.NewTextHandler(&logs, nil))})
	m.check(t.Context())
	if !strings.Contains(logs.String(), "cause=canary_unreachable") || !strings.Contains(logs.String(), "HTTP 503") {
		t.Fatalf("log = %s, want the cause and the canary's status", logs.String())
	}
}

// Run checks at once, then every interval, and stops with its context.
func TestMonitorRun(t *testing.T) {
	canary := newFakeCanary(t, 200, reachedBody)
	m := newTestMonitor(t, MonitorConfig{CanaryURL: canary.url(), Control: newListening(t).addr(), Interval: 20 * time.Millisecond})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Run(ctx)
	}()
	waitFor(t, func() bool { return causeOf(t, m.Enforced()) == CauseCanaryReachedTarget })
	canary.answer(200, blockedBody)
	waitFor(t, func() bool { return m.Enforced() == nil })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}

// A round cut short by shutdown records nothing.
func TestMonitorRoundCutShortIsNotRecorded(t *testing.T) {
	canary := newFakeCanary(t, 200, reachedBody)
	m := newTestMonitor(t, MonitorConfig{CanaryURL: canary.url(), Control: newListening(t).addr()})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m.check(ctx)
	if got := causeOf(t, m.Enforced()); got != CauseUnmeasured {
		t.Fatalf("Enforced names %q after a cancelled round, want unmeasured", got)
	}
}

func TestNewMonitorNeedsBothEnds(t *testing.T) {
	for _, cfg := range []MonitorConfig{{Control: "polaris:8181"}, {CanaryURL: "http://canary:9197/probe"}} {
		if _, err := NewMonitor(cfg); err == nil {
			t.Errorf("NewMonitor(%+v) accepted it", cfg)
		}
	}
}

// The default client follows no redirect and keeps no connection.
func TestCanaryClient(t *testing.T) {
	c := canaryClient(time.Second)
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil || !tr.DisableKeepAlives || c.Timeout != time.Second {
		t.Fatalf("client = %+v, transport %+v", c, c.Transport)
	}
	if err := c.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect = %v, want ErrUseLastResponse", err)
	}
}

// A malformed canary URL is unreachable, not a panic.
func TestMonitorBadCanaryURL(t *testing.T) {
	m := newTestMonitor(t, MonitorConfig{CanaryURL: "http://[::1", Control: newListening(t).addr()})
	m.check(t.Context())
	if got := causeOf(t, m.Enforced()); got != CauseCanaryUnreachable {
		t.Fatalf("Enforced names %q, want canary_unreachable", got)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition never held")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
