package connector

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/clusterspec"
)

// frameCollectingHandler forwards every AgentMessage the fake server receives
// onto got, looping until the client disconnects. Mirrors the handler shape
// in connector_test.go (fakeDesiredStreamHandler et al.) but keeps every
// frame instead of reacting to just one kind.
func frameCollectingHandler(got chan *agentpb.AgentMessage) func(interface{}, grpc.ServerStream) error {
	return func(_ interface{}, stream grpc.ServerStream) error {
		for {
			var msg agentpb.AgentMessage
			if err := stream.RecvMsg(&msg); err != nil {
				return err
			}
			got <- &msg
		}
	}
}

// newTestSession starts a fake AgentService that collects every frame it
// receives, dials and opens a stream to it through the connector's own dial /
// openStream, and wraps that stream in a session — so the session methods
// under test (sendHeartbeat, sendObserved, sendUsageFrame, ...) run against a
// real gRPC stream without waiting on any of runOnce's own timers or standing
// up the whole send/recv loop. The returned closeConn lets a test force the
// next Send to fail deterministically (closing the ClientConn breaks the
// transport outright; cancelling the stream's context is a race against
// Send and was flaky under -race/coverage instrumentation).
func newTestSession(t *testing.T) (sess *session, got chan *agentpb.AgentMessage, closeConn func()) {
	t.Helper()
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	got = make(chan *agentpb.AgentMessage, 8)
	desc := grpc.ServiceDesc{
		ServiceName: "agent.v1.AgentService",
		HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{{
			StreamName:    "StreamCommands",
			Handler:       frameCollectingHandler(got),
			ServerStreams: true,
			ClientStreams: true,
		}},
	}
	grpcServer := grpc.NewServer()
	grpcServer.RegisterService(&desc, nil)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	c := New(lis.Addr().String(), "agent-1", "ws-1", "", "", false, nil, nil, nil, nil)
	conn, err := c.dial()
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	ctx := context.Background()
	stream, err := c.openStream(ctx, conn)
	if err != nil {
		t.Fatalf("openStream: %v", err)
	}

	sess = c.newSession(ctx, stream)
	t.Cleanup(sess.cancel)
	return sess, got, func() { _ = conn.Close() }
}

// TestSessionSendHeartbeat verifies sendHeartbeat puts a Status frame with
// Phase "heartbeat" (the control plane's keepalive) on the stream — called
// directly rather than through sendLoop's real 30s ticker.
func TestSessionSendHeartbeat(t *testing.T) {
	sess, got, _ := newTestSession(t)

	if err := sess.sendHeartbeat(); err != nil {
		t.Fatalf("sendHeartbeat: %v", err)
	}

	select {
	case msg := <-got:
		if msg.Status == nil || msg.Status.Phase != "heartbeat" {
			t.Fatalf("want a Status frame with Phase heartbeat, got %+v", msg)
		}
		if msg.Status.Timestamp.IsZero() {
			t.Fatal("heartbeat Timestamp was not set")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat frame was not received")
	}
}

// TestSessionSendObserved verifies sendObserved forwards the exact
// ClusterStatus it's given as an Observed frame.
func TestSessionSendObserved(t *testing.T) {
	sess, got, _ := newTestSession(t)

	obs := &clusterspec.ClusterStatus{
		Warehouses: []clusterspec.WarehouseStatus{{ID: "wh-1", Phase: clusterspec.PhaseRunning}},
	}
	if err := sess.sendObserved(obs); err != nil {
		t.Fatalf("sendObserved: %v", err)
	}

	select {
	case msg := <-got:
		if msg.Observed == nil || len(msg.Observed.Warehouses) != 1 || msg.Observed.Warehouses[0].ID != "wh-1" {
			t.Fatalf("wrong observed frame: %+v", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("observed frame was not received")
	}
}

// TestSessionSendUsageFrame verifies a successful send both reaches the
// stream as a Usage frame and reports a nil outcome on resp before
// returning — the signal sendUsage (and the usage buffer behind it) needs to
// know it is safe to delete the sample.
func TestSessionSendUsageFrame(t *testing.T) {
	sess, got, _ := newTestSession(t)

	rep := &agentpb.UsageReport{WorkspaceID: "ws-1"}
	resp := make(chan error, 1)
	if err := sess.sendUsageFrame(usageSend{rep: rep, resp: resp}); err != nil {
		t.Fatalf("sendUsageFrame: %v", err)
	}

	select {
	case err := <-resp:
		if err != nil {
			t.Fatalf("resp reported an error for a successful send: %v", err)
		}
	default:
		t.Fatal("sendUsageFrame did not report its outcome on resp before returning")
	}

	select {
	case msg := <-got:
		if msg.Usage == nil || msg.Usage.WorkspaceID != "ws-1" {
			t.Fatalf("wrong usage frame: %+v", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("usage frame was not received")
	}
}

// TestSessionSendUsageFrameReportsSendError verifies a failed Send is
// reported back through us.resp — the at-least-once contract usagebuffer.Buffer
// depends on: it must learn the send failed so it keeps (does not delete) the
// sample for the next connection to replay.
func TestSessionSendUsageFrameReportsSendError(t *testing.T) {
	sess, _, closeConn := newTestSession(t)
	closeConn() // breaks the underlying transport so the next Send fails

	rep := &agentpb.UsageReport{WorkspaceID: "ws-1"}
	resp := make(chan error, 1)
	err := sess.sendUsageFrame(usageSend{rep: rep, resp: resp})
	if err == nil {
		t.Fatal("want an error sending on a cancelled stream, got nil")
	}

	select {
	case gotErr := <-resp:
		if gotErr != err {
			t.Fatalf("resp got %v, want the same error sendUsageFrame returned (%v)", gotErr, err)
		}
	default:
		t.Fatal("sendUsageFrame did not report the send failure on resp")
	}
}
