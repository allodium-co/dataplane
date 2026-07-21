package connector

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"sync"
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
// TestTLSConfig below (al-eee.8), since credentials.TransportCredentials does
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
// unparseable one) and the custom-CA-pool path (al-eee.8): once al-bgd adds a
// TLS controlplane agentserver ingress with a locally-trusted/self-signed
// cert, the agent needs RootCAs set to a pool built from the mounted CA
// bundle instead of the (unchanged) default system root pool.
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

	t.Run("valid bundle builds and uses a custom cert pool", func(t *testing.T) {
		certPEM := mustSelfSignedCertPEM(t)

		cfg := tlsConfig(certPEM)
		if cfg.RootCAs == nil {
			t.Fatal("RootCAs is nil: custom CA bundle was not applied to the TLS config")
		}
		want := x509.NewCertPool()
		if !want.AppendCertsFromPEM(certPEM) {
			t.Fatal("test setup: failed to build comparison pool from the same PEM bytes")
		}
		// A pool built from the exact same PEM bytes should be a byte-for-byte
		// match — a cheap way to confirm the pool holds *our* cert (not merged
		// with, or replaced by, the system pool).
		if !cfg.RootCAs.Equal(want) {
			t.Fatal("RootCAs does not match the pool built from the supplied CA bundle")
		}
	})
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
	_ = c.runOnce(context.Background())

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

	go c.runOnce(context.Background())

	select {
	case obs := <-got:
		if len(obs.Warehouses) != 1 || obs.Warehouses[0].Phase != clusterspec.PhaseRunning {
			t.Fatalf("wrong observed status forwarded: %+v", obs)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("observed status was not streamed up")
	}
}
