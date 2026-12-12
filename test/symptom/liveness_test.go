package symptom

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/allodium-co/contract/agentpbtest"

	"github.com/allodium-co/dataplane/internal/bootstrap"
	"github.com/allodium-co/dataplane/internal/connector"
)

func TestAgentStaysLiveDuringControlPlaneOutageAndReconnects(t *testing.T) {
	store, _ := newSpecStore(t)
	cp := agentpbtest.NewFakeControlPlane(t)
	proxy := newOutageProxy(t, cp.Addr())
	ctx := timeout(t, 45*time.Second)

	conn := connector.New(proxy.addr(), "agent-1", "ws-1", "", "test", false, nil, nil, store, store)
	runAgent(t, conn)

	healthSrv := httptest.NewServer(bootstrap.NewHealthMux(conn))
	t.Cleanup(healthSrv.Close)

	first := acceptStream(ctx, t, cp, "initial stream")
	waitHTTPStatus(ctx, t, healthSrv.URL+"/readyz", http.StatusOK)
	assertHTTPStatus(t, healthSrv.URL+"/healthz", http.StatusOK)

	connectedMetrics := readMetrics(t, healthSrv.URL+"/metrics")
	assertMetricEqual(t, connectedMetrics, "allodium_agent_control_plane_connected", 1)
	if got := metricValue(t, connectedMetrics, "allodium_agent_control_plane_last_connected_timestamp_seconds"); got <= 0 {
		t.Fatalf("last_connected_timestamp_seconds while connected = %d, want > 0", got)
	}
	assertMetricEqual(t, connectedMetrics, "allodium_agent_control_plane_reconnect_attempts_total", 0)

	proxy.cut()
	first.Close(nil)

	waitHTTPStatus(ctx, t, healthSrv.URL+"/readyz", http.StatusServiceUnavailable)
	assertHTTPStatus(t, healthSrv.URL+"/healthz", http.StatusOK)

	outageStart := time.Now()
	waitForReconnectAttempts(ctx, t, healthSrv.URL, 2)
	if elapsed := time.Since(outageStart); elapsed < time.Second {
		t.Fatalf("reached 2 reconnect attempts in %v, want at least 1s of backoff", elapsed)
	}

	assertHTTPStatus(t, healthSrv.URL+"/healthz", http.StatusOK)
	assertHTTPStatus(t, healthSrv.URL+"/readyz", http.StatusServiceUnavailable)
	outageMetrics := readMetrics(t, healthSrv.URL+"/metrics")
	assertMetricEqual(t, outageMetrics, "allodium_agent_control_plane_connected", 0)
	if got := metricValue(t, outageMetrics, "allodium_agent_control_plane_last_connected_timestamp_seconds"); got <= 0 {
		t.Fatalf("last_connected_timestamp_seconds during outage = %d, want > 0", got)
	}
	if got := metricValue(t, outageMetrics, "allodium_agent_control_plane_reconnect_attempts_total"); got < 2 {
		t.Fatalf("reconnect_attempts_total during outage = %d, want >= 2", got)
	}

	proxy.restore()

	second := acceptStream(ctx, t, cp, "reconnect after outage")
	waitHTTPStatus(ctx, t, healthSrv.URL+"/readyz", http.StatusOK)
	assertHTTPStatus(t, healthSrv.URL+"/healthz", http.StatusOK)

	recoveredMetrics := readMetrics(t, healthSrv.URL+"/metrics")
	assertMetricEqual(t, recoveredMetrics, "allodium_agent_control_plane_connected", 1)
	if got := metricValue(t, recoveredMetrics, "allodium_agent_control_plane_reconnect_attempts_total"); got < 2 {
		t.Fatalf("reconnect_attempts_total after recovery = %d, want >= 2", got)
	}

	desired := agentpbtest.DesiredFrame().Desired
	if err := second.SendDesired(desired); err != nil {
		t.Fatalf("SendDesired after reconnect: %v", err)
	}
	waitForSpec(ctx, t, store, desired)
}

func TestAgentHealthzFailsWhenLocalLoopStalls(t *testing.T) {
	cp := agentpbtest.NewFakeControlPlane(t)
	ctx := timeout(t, 30*time.Second)

	conn := connector.New(cp.Addr(), "agent-1", "ws-1", "", "test", false, nil, nil, nil, nil)
	runAgent(t, conn)
	acceptStream(ctx, t, cp, "connected stream")

	var loopAlive atomic.Bool
	loopAlive.Store(true)
	healthSrv := httptest.NewServer(bootstrap.NewHealthMux(conn, bootstrap.LivenessCheck{
		Name:  "reconciler",
		Alive: loopAlive.Load,
	}))
	t.Cleanup(healthSrv.Close)

	waitHTTPStatus(ctx, t, healthSrv.URL+"/readyz", http.StatusOK)
	assertHTTPStatus(t, healthSrv.URL+"/healthz", http.StatusOK)

	loopAlive.Store(false)
	assertHTTPStatus(t, healthSrv.URL+"/healthz", http.StatusServiceUnavailable)
	assertHTTPStatus(t, healthSrv.URL+"/readyz", http.StatusOK)
}

type outageProxy struct {
	lis    net.Listener
	target string
	down   atomic.Bool

	mu     sync.Mutex
	active map[net.Conn]struct{}
}

func newOutageProxy(t *testing.T, target string) *outageProxy {
	t.Helper()
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen outage proxy: %v", err)
	}
	p := &outageProxy{
		lis:    lis,
		target: target,
		active: make(map[net.Conn]struct{}),
	}
	go p.serve()
	t.Cleanup(func() {
		_ = lis.Close()
		p.closeAll()
	})
	return p
}

func (p *outageProxy) addr() string { return p.lis.Addr().String() }

func (p *outageProxy) cut() {
	p.down.Store(true)
	p.closeAll()
}

func (p *outageProxy) restore() {
	p.down.Store(false)
}

func (p *outageProxy) serve() {
	for {
		c, err := p.lis.Accept()
		if err != nil {
			return
		}
		if p.down.Load() {
			resetConn(c)
			continue
		}
		go p.bridge(c)
	}
}

func (p *outageProxy) bridge(client net.Conn) {
	upstream, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", p.target)
	if err != nil {
		resetConn(client)
		return
	}
	p.track(client, upstream)
	defer p.untrack(client, upstream)

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, client)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		done <- struct{}{}
	}()
	<-done
	_ = client.Close()
	_ = upstream.Close()
	<-done
}

func (p *outageProxy) track(a, b net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active[a] = struct{}{}
	p.active[b] = struct{}{}
}

func (p *outageProxy) untrack(a, b net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.active, a)
	delete(p.active, b)
}

func (p *outageProxy) closeAll() {
	p.mu.Lock()
	conns := make([]net.Conn, 0, len(p.active))
	for c := range p.active {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	for _, c := range conns {
		resetConn(c)
	}
}

func resetConn(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = c.Close()
}

func assertHTTPStatus(t *testing.T, url string, want int) {
	t.Helper()
	got, body := getEndpoint(t, url)
	if got != want {
		t.Fatalf("GET %s = %d (%q), want %d", url, got, body, want)
	}
}

func waitHTTPStatus(ctx context.Context, t *testing.T, url string, want int) {
	t.Helper()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	var last int
	for {
		last, _ = getEndpoint(t, url)
		if last == want {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("GET %s never reached %d (last %d): %v", url, want, last, ctx.Err())
		case <-tick.C:
		}
	}
}

func waitForReconnectAttempts(ctx context.Context, t *testing.T, baseURL string, want int64) {
	t.Helper()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		assertHTTPStatus(t, baseURL+"/healthz", http.StatusOK)
		metrics := readMetrics(t, baseURL+"/metrics")
		if metricValue(t, metrics, "allodium_agent_control_plane_reconnect_attempts_total") >= want {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("reconnect_attempts_total never reached %d: %v\nmetrics:\n%s", want, ctx.Err(), metrics)
		case <-tick.C:
		}
	}
}

func getEndpoint(t *testing.T, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new request %s: %v", url, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", url, err)
	}
	return resp.StatusCode, string(body)
}

func readMetrics(t *testing.T, url string) string {
	t.Helper()
	status, body := getEndpoint(t, url)
	if status != http.StatusOK {
		t.Fatalf("GET %s = %d (%q), want 200", url, status, body)
	}
	return body
}

func metricValue(t *testing.T, body, name string) int64 {
	t.Helper()
	prefix := name + " "
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, prefix) {
			v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, prefix)), 10, 64)
			if err != nil {
				t.Fatalf("parse metric %s from %q: %v", name, line, err)
			}
			return v
		}
	}
	t.Fatalf("metric %s not found in:\n%s", name, body)
	return 0
}

func assertMetricEqual(t *testing.T, body, name string, want int64) {
	t.Helper()
	if got := metricValue(t, body, name); got != want {
		t.Fatalf("metric %s = %d, want %d\nmetrics:\n%s", name, got, want, body)
	}
}
