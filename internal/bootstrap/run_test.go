package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/gatewayxds"
)

func TestMain_ConfigInvalid(t *testing.T) {
	prevLogger := slog.Default()
	defer slog.SetDefault(prevLogger)

	// Guarantee the very first required var LoadConfig checks is missing,
	// regardless of what's ambient in the test process's environment.
	t.Setenv("CONTROL_PLANE_URL", "")

	if got := Main(); got != 1 {
		t.Errorf("Main() = %d, want 1", got)
	}
}

func TestWireUsage_OpenFails(t *testing.T) {
	cfg := Config{UsageBufferPath: filepath.Join(t.TempDir(), "missing-dir", "usage.db")}

	drainer, closer, check := wireUsage(context.Background(), cfg, nil)
	if drainer != nil {
		t.Errorf("drainer = %v, want nil", drainer)
	}
	if check != nil {
		t.Errorf("check = %v, want nil", check)
	}
	if err := closer.Close(); err != nil {
		t.Errorf("closer.Close() = %v, want nil (nopCloser)", err)
	}
}

func TestWireSpecStore_Unconfigured(t *testing.T) {
	if got := wireSpecStore(Config{}, nil); got != nil {
		t.Errorf("wireSpecStore(unconfigured) = %v, want nil", got)
	}
}

func TestWireDesiredState_NoSpecStore(t *testing.T) {
	applier, reporter, check := wireDesiredState(context.Background(), Config{}, nil, nil, nil)
	if applier != nil {
		t.Errorf("applier = %v, want nil", applier)
	}
	if reporter != nil {
		t.Errorf("reporter = %v, want nil", reporter)
	}
	if check != nil {
		t.Errorf("check = %v, want nil", check)
	}
}

type fakeHealthSource struct {
	connected bool
	metrics   string
}

func (f fakeHealthSource) IsConnected() bool { return f.connected }

func (f fakeHealthSource) WriteMetrics(w io.Writer) { _, _ = io.WriteString(w, f.metrics) }

func TestHealthzHandler(t *testing.T) {
	tests := []struct {
		name       string
		checks     []LivenessCheck
		wantStatus int
		wantBody   string
	}{
		{name: "no checks reports OK", wantStatus: http.StatusOK},
		{
			name: "all loops alive reports OK",
			checks: []LivenessCheck{
				{Name: "reconciler", Alive: func() bool { return true }},
				{Name: "usage-sampler", Alive: func() bool { return true }},
			},
			wantStatus: http.StatusOK,
		},
		{
			name: "stalled loop reports unavailable",
			checks: []LivenessCheck{
				{Name: "reconciler", Alive: func() bool { return true }},
				{Name: "usage-sampler", Alive: func() bool { return false }},
			},
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   "usage-sampler stalled",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := healthzHandler(tt.checks)

			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
			rec := httptest.NewRecorder()
			handler(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantBody != "" && !strings.Contains(rec.Body.String(), tt.wantBody) {
				t.Errorf("body = %q, want substring %q", rec.Body.String(), tt.wantBody)
			}
		})
	}
}

func TestReadyzHandler(t *testing.T) {
	tests := []struct {
		name       string
		connected  bool
		wantStatus int
	}{
		{name: "connected reports OK", connected: true, wantStatus: http.StatusOK},
		{name: "disconnected reports unavailable", connected: false, wantStatus: http.StatusServiceUnavailable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := readyzHandler(fakeHealthSource{connected: tt.connected})

			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil)
			rec := httptest.NewRecorder()
			handler(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}

func TestNewHealthMux(t *testing.T) {
	src := fakeHealthSource{
		connected: false,
		metrics:   "allodium_agent_control_plane_connected 0\n",
	}
	mux := NewHealthMux(src, LivenessCheck{Name: "reconciler", Alive: func() bool { return true }})

	healthRec := httptest.NewRecorder()
	mux.ServeHTTP(healthRec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil))
	if healthRec.Code != http.StatusOK {
		t.Errorf("/healthz status = %d, want %d", healthRec.Code, http.StatusOK)
	}

	readyRec := httptest.NewRecorder()
	mux.ServeHTTP(readyRec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil))
	if readyRec.Code != http.StatusServiceUnavailable {
		t.Errorf("/readyz status = %d, want %d", readyRec.Code, http.StatusServiceUnavailable)
	}

	metricsRec := httptest.NewRecorder()
	mux.ServeHTTP(metricsRec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
	if metricsRec.Code != http.StatusOK {
		t.Errorf("/metrics status = %d, want %d", metricsRec.Code, http.StatusOK)
	}
	if got := metricsRec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Errorf("/metrics Content-Type = %q, want text/plain", got)
	}
	if got := metricsRec.Body.String(); got != src.metrics {
		t.Errorf("/metrics body = %q, want %q", got, src.metrics)
	}
}

func TestCompactLivenessChecks(t *testing.T) {
	a := &LivenessCheck{Name: "a", Alive: func() bool { return true }}
	b := &LivenessCheck{Name: "b", Alive: func() bool { return false }}
	got := compactLivenessChecks(nil, a, nil, b)
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "b" {
		t.Fatalf("compactLivenessChecks = %+v, want [a b]", got)
	}
}

func TestLogHealthServerError(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantLogged bool
	}{
		{name: "nil is not logged", err: nil, wantLogged: false},
		{name: "ErrServerClosed is not logged", err: http.ErrServerClosed, wantLogged: false},
		{name: "other error is logged", err: errors.New("bind: address already in use"), wantLogged: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			prevLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			defer slog.SetDefault(prevLogger)

			logHealthServerError(tt.err)

			gotLogged := buf.Len() > 0
			if gotLogged != tt.wantLogged {
				t.Errorf("logged = %v (output %q), want %v", gotLogged, buf.String(), tt.wantLogged)
			}
		})
	}
}

// Outside a cluster executor.New fails for want of a service-account token,
// so these tests accept that error and assert on the xDS wiring around it.
func acceptOutsideCluster(t *testing.T, err error) {
	t.Helper()
	if err != nil && !strings.Contains(err.Error(), "k8s client") {
		t.Errorf("newExecutor err = %v, want nil or the k8s client error", err)
	}
}

func TestNewExecutor_GatewayOff(t *testing.T) {
	_, xds, check, err := newExecutor(context.Background(), Config{})
	acceptOutsideCluster(t, err)
	if xds != nil {
		t.Error("newExecutor started an xDS server with the gateway off")
	}
	if check != nil {
		t.Error("newExecutor returned an xDS liveness check with the gateway off")
	}
}

func TestNewExecutor_GatewayListenError(t *testing.T) {
	cfg := Config{XDSPort: "not-a-port", Executor: executor.Config{GatewayDomain: "dp.example.com"}}
	_, _, _, err := newExecutor(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "xDS") {
		t.Errorf("newExecutor err = %v, want an xDS listen error", err)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	free, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("find a free port: %v", err)
	}
	port := strconv.Itoa(free.Addr().(*net.TCPAddr).Port)
	_ = free.Close()
	return port
}

func TestNewExecutor_ServesXDSWhenGatewayOn(t *testing.T) {
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{XDSPort: port, Executor: executor.Config{GatewayDomain: "dp.example.com"}}
	_, _, check, err := newExecutor(ctx, cfg)
	acceptOutsideCluster(t, err)
	if check == nil || !check.Alive() {
		t.Fatalf("xDS liveness check = %+v, want alive", check)
	}

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("the xDS port is not listening: %v", err)
	}
	_ = conn.Close()
}

func TestServeGatewayXDS_LogsServeError(t *testing.T) {
	var buf bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prevLogger)

	lis, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	_ = lis.Close()
	alive := &atomic.Bool{}
	alive.Store(true)
	serveGatewayXDS(context.Background(), gatewayxds.New(slog.New(slog.NewTextHandler(io.Discard, nil))), lis, alive)

	if !strings.Contains(buf.String(), "gateway xds server error") {
		t.Errorf("log = %q, want the xDS server error", buf.String())
	}
	if alive.Load() {
		t.Error("alive remained true after serve error")
	}
}

type binaryProtoCodec struct{}

func (binaryProtoCodec) Marshal(v any) ([]byte, error) {
	return proto.Marshal(v.(proto.Message))
}

func (binaryProtoCodec) Unmarshal(data []byte, v any) error {
	return proto.Unmarshal(data, v.(proto.Message))
}

func (binaryProtoCodec) Name() string { return "proto" }

func TestReconcileOnRoutingChange_GatewayOff(t *testing.T) {
	reconcileOnRoutingChange(nil, func() { t.Error("trigger called with no xDS server") })
}

func TestReconcileOnRoutingChange_GatewayACKTriggers(t *testing.T) {
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{XDSPort: port, Executor: executor.Config{GatewayDomain: "dp.example.com"}}
	_, xds, _, err := newExecutor(ctx, cfg)
	acceptOutsideCluster(t, err)
	triggered := make(chan struct{}, 4)
	reconcileOnRoutingChange(xds, func() { triggered <- struct{}{} })

	conn, err := grpc.NewClient("127.0.0.1:"+port,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(binaryProtoCodec{})))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err != nil {
		t.Fatalf("open ADS stream: %v", err)
	}
	err = stream.Send(&discoveryv3.DiscoveryRequest{
		Node:        &corev3.Node{Id: "gw-0"},
		TypeUrl:     resourcev3.ClusterType,
		VersionInfo: "c1",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}

	select {
	case <-triggered:
	case <-time.After(5 * time.Second):
		t.Fatal("a gateway ACK did not trigger a reconcile")
	}
}
