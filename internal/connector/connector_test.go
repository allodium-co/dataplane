package connector

import (
	"context"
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
	creds := transportCredentials(false)
	if got := creds.Info().SecurityProtocol; got != "insecure" {
		t.Fatalf("useTLS=false: got SecurityProtocol %q, want %q", got, "insecure")
	}
}

// TestTransportCredentialsTLS verifies the opt-in path constructs real TLS
// credentials (SecurityProtocol "tls") validated against system roots — not a
// skip-verify downgrade. A full handshake needs a live TLS endpoint + cert
// fixture (none exists yet), so this asserts the credentials that get dialled.
func TestTransportCredentialsTLS(t *testing.T) {
	creds := transportCredentials(true)
	if got := creds.Info().SecurityProtocol; got != "tls" {
		t.Fatalf("useTLS=true: got SecurityProtocol %q, want %q", got, "tls")
	}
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
	c := New(lis.Addr().String(), "agent-1", "ws-1", "", "", false, nil, fa, nil)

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
	c := New(lis.Addr().String(), "agent-1", "ws-1", "", "", false, nil, nil, fr)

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
