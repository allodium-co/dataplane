package connector

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/clusterspec"
)

// TestTransportCredentialsPlaintext guards the default in-cluster / kind dev
// path: without TLS the dial must stay genuine plaintext (SecurityProtocol
// "insecure"), so flipping this fix in never breaks a non-TLS agentserver.
func TestTransportCredentialsPlaintext(t *testing.T) {
	creds := transportCredentials(false, nil)
	if got := creds.Info().SecurityProtocol; got != "insecure" {
		t.Fatalf("useTLS=false: got SecurityProtocol %q, want %q", got, "insecure")
	}
}

// TestTransportCredentialsTLS verifies the opt-in path constructs real TLS
// credentials (SecurityProtocol "tls"), with or without a CA bundle — not a
// skip-verify downgrade. A full handshake needs a live TLS endpoint + cert
// fixture (none exists yet), so this asserts the credentials that get
// dialled; the RootCAs decision itself is covered directly via tlsConfig in
// TestTLSConfig below, since credentials.TransportCredentials does
// not expose the tls.Config it wraps for inspection.
func TestTransportCredentialsTLS(t *testing.T) {
	for _, caBundlePEM := range [][]byte{nil, mustSelfSignedCertPEM(t)} {
		creds := transportCredentials(true, caBundlePEM)
		if got := creds.Info().SecurityProtocol; got != "tls" {
			t.Fatalf("useTLS=true: got SecurityProtocol %q, want %q", got, "tls")
		}
	}
}

// TestTLSConfig covers both the fallback-to-system-CA path (no bundle, or an
// unparseable one) and the CA-bundle path: a control-plane endpoint behind a
// private CA or a TLS-intercepting proxy needs the mounted bundle trusted on
// top of the system root CAs, not instead of them.
func TestTLSConfig(t *testing.T) {
	t.Run("no bundle falls back to system root CAs", func(t *testing.T) {
		cfg := tlsConfig(nil)
		if cfg.RootCAs != nil {
			t.Fatal("RootCAs should be nil (system pool) when no CA bundle is configured")
		}
	})

	t.Run("invalid bundle falls back to system root CAs", func(t *testing.T) {
		cfg := tlsConfig([]byte("not a pem cert"))
		if cfg.RootCAs != nil {
			t.Fatal("RootCAs should be nil (system pool fallback) when the CA bundle fails to parse")
		}
	})

	t.Run("valid bundle is added to the system root CAs", func(t *testing.T) {
		publicPEM := mustSelfSignedCertPEM(t)
		stubSystemCertPool(t, func() (*x509.CertPool, error) { return poolOf(t, publicPEM), nil })
		certPEM := mustSelfSignedCertPEM(t)

		cfg := tlsConfig(certPEM)
		if cfg.RootCAs == nil {
			t.Fatal("RootCAs is nil: custom CA bundle was not applied to the TLS config")
		}
		// Pools built from the same certificates are Equal, so this pins
		// exactly what the dial trusts: the stand-in public root and the
		// bundle, neither dropped.
		if !cfg.RootCAs.Equal(poolOf(t, publicPEM, certPEM)) {
			t.Fatal("RootCAs is not the system roots plus the supplied CA bundle")
		}
	})

	t.Run("valid bundle alone when the system roots are unavailable", func(t *testing.T) {
		stubSystemCertPool(t, func() (*x509.CertPool, error) { return nil, errors.New("no system roots") })
		certPEM := mustSelfSignedCertPEM(t)

		cfg := tlsConfig(certPEM)
		if !cfg.RootCAs.Equal(poolOf(t, certPEM)) {
			t.Fatal("RootCAs is not the supplied CA bundle")
		}
	})
}

// stubSystemCertPool replaces the system root source for the rest of the
// test. Tests calling it must not run in parallel.
func stubSystemCertPool(t *testing.T, stub func() (*x509.CertPool, error)) {
	t.Helper()
	orig := systemCertPool
	t.Cleanup(func() { systemCertPool = orig })
	systemCertPool = stub
}

func poolOf(t *testing.T, pems ...[]byte) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	for _, p := range pems {
		if !pool.AppendCertsFromPEM(p) {
			t.Fatal("test setup: PEM holds no certificate")
		}
	}
	return pool
}

// mustSelfSignedCertPEM generates a throwaway self-signed cert (PEM-encoded)
// for use as a CA bundle fixture in tests — its private key is never used.
func mustSelfSignedCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "connector-test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// fakeApplier records the last desired state routed to it.
type fakeApplier struct {
	mu      sync.Mutex
	applied *clusterspec.ClusterSpec
}

func (f *fakeApplier) ApplySpec(_ context.Context, spec *clusterspec.ClusterSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = spec
	return nil
}

func (f *fakeApplier) got() *clusterspec.ClusterSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applied
}

// fakeDesiredStreamHandler pushes one Desired frame, then errors the stream.
func fakeDesiredStreamHandler(_ interface{}, stream grpc.ServerStream) error {
	msg := &agentpb.AgentMessage{Desired: &clusterspec.ClusterSpec{
		Warehouses: []clusterspec.WarehouseSpec{{ID: "wh-1", Name: "sales", Profile: "s"}},
	}}
	if err := stream.SendMsg(msg); err != nil {
		return err
	}
	return status.Error(codes.Unavailable, "simulated disconnect")
}

var fakeDesiredServiceDesc = grpc.ServiceDesc{
	ServiceName: "agent.v1.AgentService",
	HandlerType: (*any)(nil),
	Streams: []grpc.StreamDesc{
		{
			StreamName:    "StreamCommands",
			Handler:       fakeDesiredStreamHandler,
			ServerStreams: true,
			ClientStreams: true,
		},
	},
}

// TestRunOnceRoutesDesiredToApplier verifies a Desired frame off the stream is
// handed to the DesiredApplier (which, in production, writes the ClusterSpec CR).
func TestRunOnceRoutesDesiredToApplier(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcServer := grpc.NewServer()
	grpcServer.RegisterService(&fakeDesiredServiceDesc, nil)
	go grpcServer.Serve(lis)
	defer grpcServer.Stop()

	fa := &fakeApplier{}
	c := New(lis.Addr().String(), "agent-1", "ws-1", "", "", false, nil, nil, fa, nil)

	// runOnce returns once the stream errors, after the Desired frame is processed.
	opened, _ := c.runOnce(context.Background())
	if opened.IsZero() {
		t.Fatal("runOnce opened a stream but reported no time it opened")
	}

	got := fa.got()
	if got == nil {
		t.Fatal("applier was not called with desired state")
	}
	if len(got.Warehouses) != 1 || got.Warehouses[0].ID != "wh-1" {
		t.Fatalf("wrong desired spec applied: %+v", got)
	}
}

// fakeReporter returns a fixed observed status, standing in for the reconciler
// reading the ClusterSpec CR's .status.
type fakeReporter struct{ st *clusterspec.ClusterStatus }

func (f *fakeReporter) ObservedStatus(context.Context) (*clusterspec.ClusterStatus, error) {
	return f.st, nil
}

// TestRunOnceStreamsObservedStatusUp verifies the connector forwards the observed
// ClusterSpec status up the stream (once immediately on connect), so the control
// plane learns real workload phases without reading the data-plane Kubernetes.
func TestRunOnceStreamsObservedStatusUp(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	got := make(chan *clusterspec.ClusterStatus, 1)
	handler := func(_ interface{}, stream grpc.ServerStream) error {
		for {
			var msg agentpb.AgentMessage
			if err := stream.RecvMsg(&msg); err != nil {
				return err
			}
			if msg.Observed != nil {
				got <- msg.Observed
				return status.Error(codes.Unavailable, "done")
			}
		}
	}
	desc := grpc.ServiceDesc{
		ServiceName: "agent.v1.AgentService",
		HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{{
			StreamName:    "StreamCommands",
			Handler:       handler,
			ServerStreams: true,
			ClientStreams: true,
		}},
	}
	grpcServer := grpc.NewServer()
	grpcServer.RegisterService(&desc, nil)
	go grpcServer.Serve(lis)
	defer grpcServer.Stop()

	fr := &fakeReporter{st: &clusterspec.ClusterStatus{
		Warehouses: []clusterspec.WarehouseStatus{{ID: "wh-1", Phase: clusterspec.PhaseRunning}},
	}}
	c := New(lis.Addr().String(), "agent-1", "ws-1", "", "", false, nil, nil, nil, fr)

	go func() { _, _ = c.runOnce(context.Background()) }()

	select {
	case obs := <-got:
		if len(obs.Warehouses) != 1 || obs.Warehouses[0].Phase != clusterspec.PhaseRunning {
			t.Fatalf("wrong observed status forwarded: %+v", obs)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("observed status was not streamed up")
	}
}

// TestStreamMetadata covers the pure metadata-building helper split out of
// runOnce: agent-id and workspace-id always present, enrollment-token and
// agent-version present only when set (so an agent with no enrollment token
// or no self-reported version doesn't send an empty header for it).
func TestStreamMetadata(t *testing.T) {
	tests := []struct {
		name            string
		enrollmentToken string
		agentVersion    string
	}{
		{name: "no enrollment token, no agent version"},
		{name: "enrollment token only", enrollmentToken: "tok-123"},
		{name: "agent version only", agentVersion: "v1.2.3"},
		{name: "both set", enrollmentToken: "tok-123", agentVersion: "v1.2.3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			md := streamMetadata("agent-1", "ws-1", tt.enrollmentToken, tt.agentVersion)

			if got := md.Get("agent-id"); len(got) != 1 || got[0] != "agent-1" {
				t.Fatalf("agent-id = %v, want [agent-1]", got)
			}
			if got := md.Get("workspace-id"); len(got) != 1 || got[0] != "ws-1" {
				t.Fatalf("workspace-id = %v, want [ws-1]", got)
			}

			if tt.enrollmentToken == "" {
				if got := md.Get("enrollment-token"); len(got) != 0 {
					t.Fatalf("enrollment-token should be absent when unset, got %v", got)
				}
			} else if got := md.Get("enrollment-token"); len(got) != 1 || got[0] != tt.enrollmentToken {
				t.Fatalf("enrollment-token = %v, want [%s]", got, tt.enrollmentToken)
			}

			if tt.agentVersion == "" {
				if got := md.Get("agent-version"); len(got) != 0 {
					t.Fatalf("agent-version should be absent when unset, got %v", got)
				}
			} else if got := md.Get("agent-version"); len(got) != 1 || got[0] != tt.agentVersion {
				t.Fatalf("agent-version = %v, want [%s]", got, tt.agentVersion)
			}
		})
	}
}

// fakeUsageDrainer sends one fixed UsageReport then blocks until ctx is done,
// standing in for usagebuffer.Buffer.Drain (which keeps polling for newly
// appended samples for the life of the connection), and records the sample
// IDs Ack is called with.
type fakeUsageDrainer struct {
	rep *agentpb.UsageReport

	mu    sync.Mutex
	acked []string
}

func (f *fakeUsageDrainer) Drain(ctx context.Context, send func(*agentpb.UsageReport) error) error {
	if err := send(f.rep); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

func (f *fakeUsageDrainer) Ack(sampleID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acked = append(f.acked, sampleID)
	return nil
}

func (f *fakeUsageDrainer) gotAcks() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.acked...)
}

// TestRunOnceRoutesUsageAckToDrainer verifies a UsageAck frame off the stream
// reaches the UsageDrainer's Ack with its SampleID — the only signal on which
// the usage buffer may delete a sample.
func TestRunOnceRoutesUsageAckToDrainer(t *testing.T) {
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	handler := func(_ interface{}, stream grpc.ServerStream) error {
		if err := stream.SendMsg(&agentpb.AgentMessage{UsageAck: &agentpb.UsageAck{SampleID: "s-1"}}); err != nil {
			return err
		}
		return status.Error(codes.Unavailable, "simulated disconnect")
	}
	desc := grpc.ServiceDesc{
		ServiceName: "agent.v1.AgentService",
		HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{{
			StreamName:    "StreamCommands",
			Handler:       handler,
			ServerStreams: true,
			ClientStreams: true,
		}},
	}
	grpcServer := grpc.NewServer()
	grpcServer.RegisterService(&desc, nil)
	go func() { _ = grpcServer.Serve(lis) }()
	defer grpcServer.Stop()

	drainer := &fakeUsageDrainer{rep: &agentpb.UsageReport{SampleID: "s-1"}}
	c := New(lis.Addr().String(), "agent-1", "ws-1", "", "", false, nil, drainer, nil, nil)

	// runOnce returns once the stream errors, after the ack frame is processed.
	_, _ = c.runOnce(context.Background())

	if got := drainer.gotAcks(); len(got) != 1 || got[0] != "s-1" {
		t.Fatalf("Ack calls = %v, want [s-1]", got)
	}
}

// TestRunOnceDrainsUsageToStream verifies a buffered usage sample reaches the
// stream as a Usage frame — exercising startUsageDrain, sendUsage, the
// single send loop's usage case and sendUsageFrame together, the way
// TestRunOnceStreamsObservedStatusUp does for the observed-status path.
func TestRunOnceDrainsUsageToStream(t *testing.T) {
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	got := make(chan *agentpb.AgentMessage, 1)
	handler := func(_ interface{}, stream grpc.ServerStream) error {
		for {
			var msg agentpb.AgentMessage
			if err := stream.RecvMsg(&msg); err != nil {
				return err
			}
			if msg.Usage != nil {
				got <- &msg
				return status.Error(codes.Unavailable, "done")
			}
		}
	}
	desc := grpc.ServiceDesc{
		ServiceName: "agent.v1.AgentService",
		HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{{
			StreamName:    "StreamCommands",
			Handler:       handler,
			ServerStreams: true,
			ClientStreams: true,
		}},
	}
	grpcServer := grpc.NewServer()
	grpcServer.RegisterService(&desc, nil)
	go func() { _ = grpcServer.Serve(lis) }()
	defer grpcServer.Stop()

	drainer := &fakeUsageDrainer{rep: &agentpb.UsageReport{WorkspaceID: "ws-1"}}
	c := New(lis.Addr().String(), "agent-1", "ws-1", "", "", false, nil, drainer, nil, nil)

	go func() { _, _ = c.runOnce(context.Background()) }()

	select {
	case msg := <-got:
		if msg.Usage == nil || msg.Usage.WorkspaceID != "ws-1" {
			t.Fatalf("wrong usage frame forwarded: %+v", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("usage sample was not streamed up")
	}
}

// captureLogs redirects the default slog logger to a buffer for the duration
// of the test, restoring it on cleanup.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// TestLogRunOnceExit covers the distinction Run relies on to decide whether a
// session ending is worth a warning: io.EOF (and no error) is a clean close,
// logged at info; anything else is a warning.
func TestLogRunOnceExit(t *testing.T) {
	t.Run("stream error logs a warning", func(t *testing.T) {
		buf := captureLogs(t)
		logRunOnceExit(errors.New("boom"), 2*time.Second)
		if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), "connector: stream error, reconnecting") {
			t.Fatalf("want a WARN stream-error log, got: %s", buf.String())
		}
	})
	t.Run("io.EOF is a clean close, logged at info", func(t *testing.T) {
		buf := captureLogs(t)
		logRunOnceExit(io.EOF, 2*time.Second)
		if !strings.Contains(buf.String(), "level=INFO") || !strings.Contains(buf.String(), "connector: stream closed, reconnecting") {
			t.Fatalf("want an INFO stream-closed log for io.EOF, got: %s", buf.String())
		}
	})
	t.Run("nil error is also a clean close", func(t *testing.T) {
		buf := captureLogs(t)
		logRunOnceExit(nil, 2*time.Second)
		if !strings.Contains(buf.String(), "level=INFO") {
			t.Fatalf("want an INFO stream-closed log for a nil err, got: %s", buf.String())
		}
	})
}

// TestRunRetriesAndBacksOff drives Run with a stubbed runOnceFn that always
// fails immediately, and tiny backoff bounds (the ALL-164 test seam), to
// verify the retry loop itself: it calls runOnceFn again after each backoff
// wait, the wait grows (doubles) at least once, and it stays capped at
// maxBackoff rather than growing unboundedly.
func TestRunRetriesAndBacksOff(t *testing.T) {
	c := New("unused", "agent-1", "ws-1", "", "", false, nil, nil, nil, nil)
	c.initialBackoff = 5 * time.Millisecond
	c.maxBackoff = 20 * time.Millisecond

	var mu sync.Mutex
	var calls []time.Time
	c.runOnceFn = func(context.Context) (time.Time, error) {
		mu.Lock()
		calls = append(calls, time.Now())
		mu.Unlock()
		return time.Time{}, errors.New("boom")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()

	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after ctx cancellation")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) < 4 {
		t.Fatalf("want at least 4 runOnceFn calls in 150ms with a 5-20ms backoff, got %d", len(calls))
	}

	deltas := make([]time.Duration, 0, len(calls)-1)
	for i := 1; i < len(calls); i++ {
		deltas = append(deltas, calls[i].Sub(calls[i-1]))
	}

	// The first wait should be close to initialBackoff, not already at the
	// cap — otherwise this isn't exercising the doubling at all.
	if deltas[0] > c.maxBackoff {
		t.Fatalf("first retry gap %v was already at/above maxBackoff %v — backoff did not start small", deltas[0], c.maxBackoff)
	}
	// Some later wait should have grown past the first — the "doubles" half
	// of the contract.
	maxDelta := deltas[0]
	for _, d := range deltas {
		if d > maxDelta {
			maxDelta = d
		}
	}
	if maxDelta <= deltas[0] {
		t.Fatalf("backoff never grew: deltas=%v", deltas)
	}
	// But capped at maxBackoff (generous tolerance for scheduler jitter) —
	// the "caps" half of the contract: it must not keep doubling unboundedly.
	if maxDelta > c.maxBackoff*3 {
		t.Fatalf("backoff was not capped: largest gap %v, maxBackoff %v, deltas=%v", maxDelta, c.maxBackoff, deltas)
	}
}

// TestRunReturnsWhenCtxCancelledDuringRunOnce verifies Run returns right
// after runOnceFn, without waiting out a backoff, when ctx was cancelled
// while runOnceFn was running — and does not retry.
func TestRunReturnsWhenCtxCancelledDuringRunOnce(t *testing.T) {
	c := New("unused", "agent-1", "ws-1", "", "", false, nil, nil, nil, nil)
	// Large relative to the cancellation delay below: if Run waited out a
	// backoff instead of returning immediately, the test would catch it.
	c.initialBackoff = time.Second
	c.maxBackoff = time.Second

	var calls int32
	started := make(chan struct{})
	c.runOnceFn = func(ctx context.Context) (time.Time, error) {
		atomic.AddInt32(&calls, 1)
		close(started)
		<-ctx.Done()
		return time.Time{}, ctx.Err()
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()

	<-started
	start := time.Now()
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after ctx cancellation during runOnceFn")
	}
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("Run took %v to return after ctx cancellation — looks like it waited out the backoff instead of returning immediately", elapsed)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("want exactly one runOnceFn call (no retry after ctx cancellation), got %d", got)
	}
}

// TestRunReturnsWhenCtxCancelledDuringBackoffWait verifies Run returns
// promptly when ctx is cancelled while it is waiting out a backoff, instead
// of waiting out the full duration.
func TestRunReturnsWhenCtxCancelledDuringBackoffWait(t *testing.T) {
	c := New("unused", "agent-1", "ws-1", "", "", false, nil, nil, nil, nil)
	// Large relative to the cancellation delay below.
	c.initialBackoff = time.Second
	c.maxBackoff = time.Second

	var calls int32
	called := make(chan struct{}, 1)
	c.runOnceFn = func(context.Context) (time.Time, error) {
		atomic.AddInt32(&calls, 1)
		select {
		case called <- struct{}{}:
		default:
		}
		return time.Time{}, errors.New("boom")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()

	<-called                          // Run has called runOnceFn once and is heading into the 1s backoff wait
	time.Sleep(10 * time.Millisecond) // best effort: cancel inside the wait rather than racing the log line
	start := time.Now()
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after ctx cancellation during the backoff wait")
	}
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("Run took %v to return after cancelling mid-backoff (initialBackoff=1s) — looks like it waited out the full backoff", elapsed)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("want exactly one runOnceFn call before cancellation, got %d", got)
	}
}

func TestNextBackoff(t *testing.T) {
	c := New("unused", "agent-1", "ws-1", "", "", false, nil, nil, nil, nil)
	tests := []struct {
		name     string
		previous time.Duration
		session  time.Duration
		want     time.Duration
	}{
		{name: "first failure waits the initial backoff", previous: 0, session: 0, want: time.Second},
		{name: "short session doubles", previous: 2 * time.Second, session: 9 * time.Second, want: 4 * time.Second},
		{name: "doubling caps at max", previous: 4 * time.Minute, session: 0, want: 5 * time.Minute},
		{name: "at the cap stays at the cap", previous: 5 * time.Minute, session: time.Second, want: 5 * time.Minute},
		{name: "healthy session resets to initial", previous: 8 * time.Second, session: 10 * time.Second, want: time.Second},
		{name: "healthy session resets from the cap", previous: 5 * time.Minute, session: time.Hour, want: time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := c.nextBackoff(tt.previous, tt.session); got != tt.want {
				t.Fatalf("nextBackoff(%v, %v) = %v, want %v", tt.previous, tt.session, got, tt.want)
			}
		})
	}
}

func TestJitterWaitsForTheSameFailureCountDifferBetweenRunsWithinTheBound(t *testing.T) {
	base := 4 * time.Second
	seen := map[time.Duration]bool{}
	for range 200 {
		wait := jitter(base)
		if wait < base/2 || wait > base {
			t.Fatalf("jitter(%v) = %v, want within [%v, %v]", base, wait, base/2, base)
		}
		seen[wait] = true
	}
	if len(seen) < 2 {
		t.Fatalf("200 jittered waits for %v were all %v: the fleet would reconnect in lockstep", base, seen)
	}
}

func TestJitterOfZeroIsZero(t *testing.T) {
	if got := jitter(0); got != 0 {
		t.Fatalf("jitter(0) = %v, want 0", got)
	}
}

type scriptedSession struct {
	length       time.Duration
	openedStream bool
}

func newScriptedConnector() *Connector {
	c := New("unused", "agent-1", "ws-1", "", "", false, nil, nil, nil, nil)
	c.initialBackoff = 20 * time.Millisecond
	c.maxBackoff = 160 * time.Millisecond
	c.healthySession = 200 * time.Millisecond
	return c
}

func runScriptedSessions(t *testing.T, c *Connector, script []scriptedSession) []time.Duration {
	t.Helper()
	var mu sync.Mutex
	var starts, ends []time.Time
	finished := make(chan struct{})
	c.runOnceFn = func(ctx context.Context) (time.Time, error) {
		mu.Lock()
		n := len(starts)
		starts = append(starts, time.Now())
		mu.Unlock()
		if n == len(script) {
			close(finished)
			<-ctx.Done()
			return time.Time{}, ctx.Err()
		}
		var opened time.Time
		if script[n].openedStream {
			opened = time.Now()
		}
		time.Sleep(script[n].length)
		mu.Lock()
		ends = append(ends, time.Now())
		mu.Unlock()
		return opened, errors.New("boom")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not reach the session after the scripted ones")
	}
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	gaps := make([]time.Duration, len(script))
	for i := range script {
		gaps[i] = starts[i+1].Sub(ends[i])
	}
	return gaps
}

func TestRunResetsBackoffAfterAHealthySession(t *testing.T) {
	c := newScriptedConnector()
	gaps := runScriptedSessions(t, c, []scriptedSession{
		{openedStream: true}, {openedStream: true}, {openedStream: true}, {openedStream: true},
		{length: 250 * time.Millisecond, openedStream: true},
	})

	if gaps[3] < c.maxBackoff/2 {
		t.Fatalf("gap after four short sessions = %v, want at least %v: short sessions must keep growing the backoff", gaps[3], c.maxBackoff/2)
	}
	if gaps[4] >= c.maxBackoff/2 {
		t.Fatalf("gap after a healthy session = %v, want under %v: the backoff was not reset", gaps[4], c.maxBackoff/2)
	}
}

func TestRunKeepsBackingOffAfterALongAttemptThatNeverOpenedAStream(t *testing.T) {
	c := newScriptedConnector()
	gaps := runScriptedSessions(t, c, []scriptedSession{
		{}, {}, {}, {},
		{length: 250 * time.Millisecond},
	})

	if gaps[4] < c.maxBackoff/2 {
		t.Fatalf("gap after a %v connect attempt that never opened a stream = %v, want at least %v: a hung connect must not reset the backoff", 250*time.Millisecond, gaps[4], c.maxBackoff/2)
	}
}

func TestRunOnceReportsNoOpenedStreamWhenTheControlPlaneRefuses(t *testing.T) {
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := lis.Addr().String()
	if err := lis.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	c := New(addr, "agent-1", "ws-1", "", "", false, nil, nil, nil, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	opened, err := c.runOnce(ctx)
	if err == nil {
		t.Fatal("runOnce against a refusing control plane returned no error")
	}
	if !opened.IsZero() {
		t.Fatalf("runOnce never opened a stream but reported it opened at %v", opened)
	}
}

func TestConnectorMetricsTrackConnectivityAndReconnects(t *testing.T) {
	c := New("unused", "agent-1", "ws-1", "", "", false, nil, nil, nil, nil)
	now := time.Unix(1_750_000_000, 0).UTC()
	c.now = func() time.Time { return now }

	if !c.LastConnected().IsZero() {
		t.Fatalf("initial LastConnected = %v, want zero", c.LastConnected())
	}
	if c.ReconnectAttempts() != 0 {
		t.Fatalf("initial ReconnectAttempts = %d, want 0", c.ReconnectAttempts())
	}

	var before bytes.Buffer
	c.WriteMetrics(&before)
	for _, want := range []string{
		"allodium_agent_control_plane_connected 0\n",
		"allodium_agent_control_plane_last_connected_timestamp_seconds 0\n",
		"allodium_agent_control_plane_reconnect_attempts_total 0\n",
	} {
		if !strings.Contains(before.String(), want) {
			t.Errorf("initial metrics missing %q:\n%s", want, before.String())
		}
	}

	c.markConnected(now)
	if !c.IsConnected() {
		t.Fatal("IsConnected = false after markConnected")
	}
	if got := c.LastConnected(); !got.Equal(now) {
		t.Fatalf("LastConnected = %v, want %v", got, now)
	}

	var during bytes.Buffer
	c.WriteMetrics(&during)
	for _, want := range []string{
		"allodium_agent_control_plane_connected 1\n",
		"allodium_agent_control_plane_last_connected_timestamp_seconds 1750000000\n",
	} {
		if !strings.Contains(during.String(), want) {
			t.Errorf("connected metrics missing %q:\n%s", want, during.String())
		}
	}

	now = now.Add(45 * time.Second)
	c.markDisconnected()
	if c.IsConnected() {
		t.Fatal("IsConnected = true after markDisconnected")
	}
	if got := c.LastConnected(); !got.Equal(now) {
		t.Fatalf("LastConnected after disconnect = %v, want %v", got, now)
	}

	c.initialBackoff = 5 * time.Millisecond
	c.maxBackoff = 10 * time.Millisecond
	runScriptedSessions(t, c, []scriptedSession{{}, {}, {}})
	if got := c.ReconnectAttempts(); got != 3 {
		t.Fatalf("ReconnectAttempts = %d, want 3", got)
	}

	var after bytes.Buffer
	c.WriteMetrics(&after)
	for _, want := range []string{
		"allodium_agent_control_plane_connected 0\n",
		"allodium_agent_control_plane_last_connected_timestamp_seconds 1750000045\n",
		"allodium_agent_control_plane_reconnect_attempts_total 3\n",
	} {
		if !strings.Contains(after.String(), want) {
			t.Errorf("post-reconnect metrics missing %q:\n%s", want, after.String())
		}
	}
}

func TestRunOnceImmediateRejectionDoesNotOverwriteLastConnected(t *testing.T) {
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	desc := grpc.ServiceDesc{
		ServiceName: "agent.v1.AgentService",
		HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{{
			StreamName: "StreamCommands",
			Handler: func(_ any, _ grpc.ServerStream) error {
				return status.Error(codes.Unavailable, "503 Service Temporarily Unavailable")
			},
			ServerStreams: true,
			ClientStreams: true,
		}},
	}
	srv := grpc.NewServer()
	srv.RegisterService(&desc, nil)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	c := New(lis.Addr().String(), "agent-1", "ws-1", "", "", false, nil, nil, nil, nil)
	prior := time.Unix(1_750_000_000, 0).UTC()
	c.lastConnectedUnix.Store(prior.Unix())
	c.now = func() time.Time { return prior.Add(10 * time.Minute) }

	_, err = c.runOnce(context.Background())
	if err == nil {
		t.Fatal("runOnce against rejecting server returned nil error")
	}
	if c.IsConnected() {
		t.Fatal("IsConnected = true after rejected stream")
	}
	if got := c.LastConnected(); !got.Equal(prior) {
		t.Fatalf("LastConnected = %v, want preserved %v", got, prior)
	}
}
