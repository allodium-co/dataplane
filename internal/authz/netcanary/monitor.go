package netcanary

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

// Cause says why NetworkPolicy enforcement is not known.
type Cause string

// The causes, as the Monitor logs and reports them.
const (
	causeNone Cause = ""
	// CauseUnmeasured is a Monitor that has not finished a round yet.
	CauseUnmeasured Cause = "unmeasured"
	// CauseCanaryUnreachable is a canary that did not answer, or not with
	// a 200 and a result.
	CauseCanaryUnreachable Cause = "canary_unreachable"
	// CauseCanaryReachedTarget is a canary that connected to Polaris,
	// which its ingress policy does not admit it to: the policy is not
	// enforced.
	CauseCanaryReachedTarget Cause = "canary_reached_target"
	// CauseCanaryUnresolved is a canary that could not resolve Polaris's
	// name, so its failure to connect proves nothing.
	CauseCanaryUnresolved Cause = "canary_unresolved"
	// CauseControlUnreachable is the verifier failing to connect to
	// Polaris itself, so a canary that could not either proves nothing.
	CauseControlUnreachable Cause = "control_unreachable"
	// CauseStale is a last confirmation older than StaleRounds intervals:
	// the rounds have stopped.
	CauseStale Cause = "stale"
)

// ErrNotEnforced is NetworkPolicy enforcement not being known. A
// *NotEnforcedError says why.
var ErrNotEnforced = errors.New("netcanary: NetworkPolicy enforcement is not confirmed")

// NotEnforcedError is ErrNotEnforced with its cause.
type NotEnforcedError struct {
	Cause Cause
}

func (e *NotEnforcedError) Error() string { return fmt.Sprintf("%s: %s", ErrNotEnforced, e.Cause) }

// Is makes the error match ErrNotEnforced.
func (e *NotEnforcedError) Is(target error) bool { return target == ErrNotEnforced }

const (
	// DefaultInterval is how often the Monitor checks: a cluster that stops
	// enforcing is noticed within about that long, at the cost of one probe
	// and two connections per verifier per interval.
	DefaultInterval = 30 * time.Second
	// DefaultCanaryTimeout outlasts the probe's own attempts, so a canary
	// whose dials all time out still answers "blocked" in time.
	DefaultCanaryTimeout = 15 * time.Second
	// DefaultControlTimeout bounds the verifier's own dial to Polaris, which
	// its policy admits and so should connect at once.
	DefaultControlTimeout = 5 * time.Second
	// StaleRounds is how many intervals a confirmation lasts: one or two
	// rounds that never finish do not refuse rules, but rounds that have
	// stopped do.
	StaleRounds = 3
	// maxProbeBody caps the canary's answer read, a few bytes of JSON.
	maxProbeBody = 1 << 10
)

// MonitorConfig configures a Monitor. Zero durations, and a nil Client,
// Dial, Now or Log, take the defaults.
type MonitorConfig struct {
	// CanaryURL is the canary's probe URL.
	CanaryURL string
	// Control is Polaris's host:port as the verifier dials it.
	Control string

	Interval       time.Duration
	CanaryTimeout  time.Duration
	ControlTimeout time.Duration
	// Client asks the canary. The default follows no redirect, uses no
	// proxy, and opens a fresh connection for every round.
	Client *http.Client
	// Dial dials the control.
	Dial DialFunc
	Now  func() time.Time
	Log  *slog.Logger
}

// Monitor checks every Interval that the canary is blocked from Polaris
// while the verifier is not, and says whether NetworkPolicy enforcement is
// therefore known. It is unknown until the first round confirms it.
type Monitor struct {
	cfg MonitorConfig

	mu      sync.Mutex
	cause   Cause
	greenAt time.Time
}

// NewMonitor returns a Monitor for cfg, which must name the canary's URL
// and the control's address.
func NewMonitor(cfg MonitorConfig) (*Monitor, error) {
	if cfg.CanaryURL == "" || cfg.Control == "" {
		return nil, errors.New("netcanary: the monitor needs the canary's URL and the control's address")
	}
	cfg.Interval = orDefault(cfg.Interval, DefaultInterval)
	cfg.CanaryTimeout = orDefault(cfg.CanaryTimeout, DefaultCanaryTimeout)
	cfg.ControlTimeout = orDefault(cfg.ControlTimeout, DefaultControlTimeout)
	if cfg.Client == nil {
		cfg.Client = canaryClient(cfg.CanaryTimeout)
	}
	if cfg.Dial == nil {
		cfg.Dial = (&net.Dialer{}).DialContext
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Monitor{cfg: cfg, cause: CauseUnmeasured}, nil
}

func orDefault(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// canaryClient asks the canary and nothing else: a redirect is an answer
// that is not the canary's, a proxy would answer in its place, and a kept
// connection would hide the canary's Service no longer being reachable.
func canaryClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            (&net.Dialer{}).DialContext,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 8 << 10,
		},
	}
}

// Enforced is nil while the last round confirmed enforcement and it did so
// within StaleRounds intervals; otherwise a *NotEnforcedError naming why.
func (m *Monitor) Enforced() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.cause != causeNone:
		return &NotEnforcedError{Cause: m.cause}
	case m.cfg.Now().Sub(m.greenAt) > StaleRounds*m.cfg.Interval:
		return &NotEnforcedError{Cause: CauseStale}
	}
	return nil
}

// Run checks at once and then every Interval, until ctx is done. It is
// called once.
func (m *Monitor) Run(ctx context.Context) {
	tick := time.NewTicker(m.cfg.Interval)
	defer tick.Stop()
	for {
		m.check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// finding is one round's outcome: causeNone when enforcement is confirmed,
// and the error behind a cause where there is one, for the log.
type finding struct {
	cause Cause
	err   error
}

// check runs one round and records it. A round cut short by shutdown is
// not recorded: its failures are the shutdown's, not the cluster's.
func (m *Monitor) check(ctx context.Context) {
	f := m.round(ctx)
	if ctx.Err() != nil {
		return
	}
	m.record(f)
}

// round asks the canary and dials the control. The canary's finding comes
// first: a canary that reached Polaris shows the policy is not enforced
// whether or not the control connects.
func (m *Monitor) round(ctx context.Context) finding {
	canary := m.askCanary(ctx)
	if canary.cause != causeNone {
		return canary
	}
	if err := m.dialControl(ctx); err != nil {
		return finding{cause: CauseControlUnreachable, err: err}
	}
	return finding{}
}

// askCanary asks the canary to probe and reads its answer.
func (m *Monitor) askCanary(ctx context.Context) finding {
	ctx, cancel := context.WithTimeout(ctx, m.cfg.CanaryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.cfg.CanaryURL, http.NoBody)
	if err != nil {
		return finding{cause: CauseCanaryUnreachable, err: err}
	}
	resp, err := m.cfg.Client.Do(req)
	if err != nil {
		return finding{cause: CauseCanaryUnreachable, err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return finding{cause: CauseCanaryUnreachable, err: fmt.Errorf("canary answered HTTP %d", resp.StatusCode)}
	}
	var body probeResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxProbeBody)).Decode(&body); err != nil {
		return finding{cause: CauseCanaryUnreachable, err: fmt.Errorf("canary's answer does not decode: %w", err)}
	}
	return findingOf(body.Target)
}

// findingOf is what the canary's result says.
func findingOf(r Result) finding {
	switch r {
	case Blocked:
		return finding{}
	case Reached:
		return finding{cause: CauseCanaryReachedTarget}
	case Unresolved:
		return finding{cause: CauseCanaryUnresolved}
	}
	return finding{cause: CauseCanaryUnreachable, err: fmt.Errorf("canary answered an unknown result %q", r)}
}

// dialControl connects to Polaris as the verifier and closes the
// connection at once.
func (m *Monitor) dialControl(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, m.cfg.ControlTimeout)
	defer cancel()
	c, err := m.cfg.Dial(ctx, "tcp", m.cfg.Control)
	if err != nil {
		return err
	}
	_ = c.Close()
	return nil
}

// record makes f the current finding and logs it when its cause differs
// from the last round's.
func (m *Monitor) record(f finding) {
	now := m.cfg.Now()
	m.mu.Lock()
	prev := m.cause
	m.cause = f.cause
	if f.cause == causeNone {
		m.greenAt = now
	}
	m.mu.Unlock()
	if f.cause != prev {
		m.logChange(f)
	}
}

// logChange logs a change of finding once, not on every round or request.
func (m *Monitor) logChange(f finding) {
	if f.cause == causeNone {
		m.cfg.Log.Info("authz: the cluster enforces NetworkPolicy; access rules can be created",
			"canary", m.cfg.CanaryURL, "control", m.cfg.Control)
		return
	}
	args := []any{"cause", string(f.cause), "canary", m.cfg.CanaryURL, "control", m.cfg.Control}
	if f.err != nil {
		args = append(args, "err", f.err)
	}
	m.cfg.Log.Error("authz: NetworkPolicy enforcement is not confirmed; access rules cannot be created", args...)
}
