package symptom

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/agentpbtest"

	"github.com/allodium-co/dataplane/internal/connector"
	"github.com/allodium-co/dataplane/internal/usagebuffer"
)

// Symptom: usage the control plane never stored is never billed. The control
// plane receives a usage sample from the agent but fails to store it, so it
// sends no ack, and then the connection breaks. Through the agent's real
// durable buffer and its real connector against a fake control plane, the
// agent must send the same sample again on the next connection, keep it
// buffered until the control plane acks it, and delete it once the ack
// arrives. The control: the ack really removes the sample, so the buffer is
// not simply keeping everything.
func TestUnstoredUsageSampleIsResent(t *testing.T) {
	cp := agentpbtest.NewFakeControlPlane(t)
	// The reconnect waits out the connector's first backoff of a second.
	ctx := timeout(t, 45*time.Second)

	buf := openUsageBuffer(t)
	sample := agentpbtest.UsageFrame().Usage
	if err := buf.Append(sample); err != nil {
		t.Fatalf("buffer a usage sample: %v", err)
	}
	runAgent(t, connector.New(cp.Addr(), "agent-1", "ws-1", "", "test", false, nil, buf, nil, nil))

	first, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept first stream: %v", err)
	}
	waitForSample(ctx, t, first, sample.SampleID, "the first stream")
	// The control plane failed to store it: no ack, and the stream breaks.
	first.Close(status.Error(codes.Unavailable, "control plane failed to store the usage sample"))

	second, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept the reconnect: %v", err)
	}
	waitForSample(ctx, t, second, sample.SampleID, "the stream after the reconnect")
	if n := buf.Len(); n != 1 {
		t.Fatalf("buffer holds %d samples before the control plane acked, want 1", n)
	}

	if err := second.SendUsageAck(sample.SampleID); err != nil {
		t.Fatalf("SendUsageAck: %v", err)
	}
	waitForEmpty(ctx, t, buf)
}

// openUsageBuffer opens the agent's durable usage buffer in a temp dir and
// closes it when the test ends; registered before runAgent, it closes after
// the connector has stopped.
func openUsageBuffer(t *testing.T) *usagebuffer.Buffer {
	t.Helper()
	buf, err := usagebuffer.Open(t.TempDir() + "/usage.db")
	if err != nil {
		t.Fatalf("open usage buffer: %v", err)
	}
	t.Cleanup(func() {
		if err := buf.Close(); err != nil {
			t.Errorf("close usage buffer: %v", err)
		}
	})
	return buf
}

// carriesSample matches a usage frame carrying the sample with sampleID.
func carriesSample(sampleID string) func(*agentpb.AgentMessage) bool {
	return func(m *agentpb.AgentMessage) bool {
		return m.Usage != nil && m.Usage.SampleID == sampleID
	}
}

// waitForSample fails the test unless stream delivers the usage sample with
// sampleID within 15s.
func waitForSample(ctx context.Context, t *testing.T, stream *agentpbtest.AgentStream, sampleID, where string) {
	t.Helper()
	soon, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if _, err := stream.WaitFor(soon, carriesSample(sampleID)); err != nil {
		t.Fatalf("usage sample %s not delivered on %s within 15s: %v", sampleID, where, err)
	}
}

// waitForEmpty fails the test unless buf is empty within 15s.
func waitForEmpty(ctx context.Context, t *testing.T, buf *usagebuffer.Buffer) {
	t.Helper()
	soon, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for buf.Len() != 0 {
		select {
		case <-soon.Done():
			t.Fatalf("buffer still holds %d samples 15s after the control plane acked", buf.Len())
		case <-tick.C:
		}
	}
}
