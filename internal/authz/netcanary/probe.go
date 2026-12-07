package netcanary

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Result is what one probe found out about the target.
type Result string

// The probe's results.
const (
	// Reached is a TCP connection to the target: nothing stops a pod that
	// Polaris's ingress policy does not admit.
	Reached Result = "reached"
	// Blocked is every attempt failing to connect to an address the
	// target's name resolved to.
	Blocked Result = "blocked"
	// Unresolved is the target's name never resolving, which says nothing
	// about the policy.
	Unresolved Result = "unresolved"
)

// The probe server's paths.
const (
	ProbePath  = "/probe"
	HealthPath = "/healthz"
)

const (
	// DefaultListenAddr is where the probe server listens on the pod
	// network: its clients are the verifiers, and the canary's own
	// NetworkPolicy admits nothing else to it.
	DefaultListenAddr = ":9197"
	// DefaultAttempts and DefaultAttemptTimeout bound one probe to about
	// nine seconds, well inside the verifier's own timeout for it. A
	// connection a policy drops times out rather than being refused, so
	// every attempt may last its whole timeout.
	DefaultAttempts       = 3
	DefaultAttemptTimeout = 3 * time.Second

	// The probe server's client is the verifier, with a bodiless GET. Its
	// write timeout outlasts the longest probe so even that answer is
	// written; the other bounds only keep a stuck connection from being
	// held open.
	probeReadHeaderTimeout = 5 * time.Second
	probeReadTimeout       = 5 * time.Second
	probeWriteTimeout      = DefaultAttempts*DefaultAttemptTimeout + 10*time.Second
	probeIdleTimeout       = 60 * time.Second
	probeMaxHeaderBytes    = 4 << 10
	// probeShutdownTimeout bounds the drain of a probe in flight after
	// SIGTERM.
	probeShutdownTimeout = probeWriteTimeout
)

// Resolver resolves a host name to addresses. *net.Resolver satisfies it.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// DialFunc opens a connection, as net.Dialer's DialContext does.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// ProberConfig configures a Prober. Zero values take the defaults.
type ProberConfig struct {
	// Target is the host:port the probe dials: Polaris's Service.
	Target         string
	Attempts       int
	AttemptTimeout time.Duration
	Resolver       Resolver
	Dial           DialFunc
	Log            *slog.Logger
}

// Prober serves the probe: GET ProbePath dials Target and answers what it
// found, GET HealthPath answers 200 for the kubelet. It reads nothing of
// a request but its method and path.
type Prober struct {
	cfg        ProberConfig
	host, port string

	mu   sync.Mutex
	last Result
}

// NewProber returns a Prober for cfg, whose Target must be host:port.
func NewProber(cfg ProberConfig) (*Prober, error) {
	host, port, err := splitTarget(cfg.Target)
	if err != nil {
		return nil, err
	}
	cfg.Attempts = cmp.Or(max(cfg.Attempts, 0), DefaultAttempts)
	cfg.AttemptTimeout = cmp.Or(max(cfg.AttemptTimeout, 0), DefaultAttemptTimeout)
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	if cfg.Dial == nil {
		cfg.Dial = (&net.Dialer{}).DialContext
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Prober{cfg: cfg, host: host, port: port}, nil
}

// splitTarget requires a host and a TCP port.
func splitTarget(target string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(target)
	if err != nil || host == "" {
		return "", "", fmt.Errorf("%q is not host:port", target)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("%q does not end in a TCP port", target)
	}
	return host, port, nil
}

// Probe resolves and dials the target up to Attempts times and returns
// Reached at the first connection, which it closes without sending
// anything. Otherwise it is Blocked if any attempt resolved the name and
// Unresolved if none did.
func (p *Prober) Probe(ctx context.Context) Result {
	found := Unresolved
	for range p.cfg.Attempts {
		switch p.attempt(ctx) {
		case Reached:
			return Reached
		case Blocked:
			found = Blocked
		}
	}
	return found
}

// attempt resolves the target's host and dials each of its addresses, all
// within one AttemptTimeout.
func (p *Prober) attempt(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.AttemptTimeout)
	defer cancel()
	addrs, err := p.cfg.Resolver.LookupHost(ctx, p.host)
	if err != nil || len(addrs) == 0 {
		return Unresolved
	}
	for _, a := range addrs {
		if c, err := p.cfg.Dial(ctx, "tcp", net.JoinHostPort(a, p.port)); err == nil {
			_ = c.Close()
			return Reached
		}
	}
	return Blocked
}

// probeResponse is the probe's answer.
type probeResponse struct {
	Target Result `json:"target"`
}

func (p *Prober) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case ProbePath, HealthPath:
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == HealthPath {
		w.WriteHeader(http.StatusOK)
		return
	}
	p.serveProbe(w, r)
}

// serveProbe probes and answers the result. A probe its client gave up on
// is not recorded: its attempts were cut short, not refused.
func (p *Prober) serveProbe(w http.ResponseWriter, r *http.Request) {
	res := p.Probe(r.Context())
	if r.Context().Err() != nil {
		return
	}
	p.observe(r.Context(), res)
	b, _ := json.Marshal(probeResponse{Target: res})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

// observe logs a result that differs from the last one, not every probe:
// every verifier asks once an interval. Reaching the target is a warning,
// since it means the policy is not enforced.
func (p *Prober) observe(ctx context.Context, res Result) {
	p.mu.Lock()
	prev := p.last
	p.last = res
	p.mu.Unlock()
	if res == prev {
		return
	}
	level := slog.LevelInfo
	if res == Reached {
		level = slog.LevelWarn
	}
	p.cfg.Log.Log(ctx, level, "netpol-canary: probe result changed", "target", p.cfg.Target, "result", res, "previous", prev)
}

// ProbeMain is cmd/netpol-canary's whole job after signal setup: read
// CANARY_TARGET (required, host:port) and CANARY_LISTEN_ADDR (default
// DefaultListenAddr), serve the probe until ctx is done, and return the
// process exit code. Errors are logged here.
func ProbeMain(ctx context.Context, getenv func(string) string) int {
	log := slog.Default()
	p, addr, err := loadProbe(getenv, log)
	if err != nil {
		log.Error("netpol-canary: invalid config", "err", err)
		return 1
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		log.Error("netpol-canary: cannot listen", "err", fmt.Errorf("CANARY_LISTEN_ADDR: %w", err))
		return 1
	}
	log.Info("netpol-canary: serving", "addr", ln.Addr().String(), "target", p.cfg.Target)
	if err := Serve(ctx, ln, p); err != nil {
		log.Error("netpol-canary: stopped on error", "err", err)
		return 1
	}
	log.Info("netpol-canary: stopped")
	return 0
}

// loadProbe reads the probe's environment, reporting every problem.
func loadProbe(getenv func(string) string, log *slog.Logger) (*Prober, string, error) {
	var errs []error
	var p *Prober
	target := strings.TrimSpace(getenv("CANARY_TARGET"))
	if target == "" {
		errs = append(errs, errors.New("CANARY_TARGET is required (host:port)"))
	} else if prober, err := NewProber(ProberConfig{Target: target, Log: log}); err != nil {
		errs = append(errs, fmt.Errorf("CANARY_TARGET: %w", err))
	} else {
		p = prober
	}
	addr := cmp.Or(strings.TrimSpace(getenv("CANARY_LISTEN_ADDR")), DefaultListenAddr)
	if _, port, err := net.SplitHostPort(addr); err != nil || port == "" {
		errs = append(errs, fmt.Errorf("CANARY_LISTEN_ADDR: %q is not host:port", addr))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, "", err
	}
	return p, addr, nil
}

// Serve serves h on ln until ctx is done, then drains and returns nil. It
// returns the server's error if it stops on its own.
func Serve(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: probeReadHeaderTimeout,
		ReadTimeout:       probeReadTimeout,
		WriteTimeout:      probeWriteTimeout,
		IdleTimeout:       probeIdleTimeout,
		MaxHeaderBytes:    probeMaxHeaderBytes,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), probeShutdownTimeout)
	defer cancel()
	_ = srv.Shutdown(sctx)
	return nil
}
