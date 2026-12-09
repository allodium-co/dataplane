package connector

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/agentpbtest"

	"github.com/allodium-co/dataplane/internal/usagebuffer"
)

func TestUsageSampleAckedBeforeItsSendReturnsIsDeletedAndNotResent(t *testing.T) {
	cp := agentpbtest.NewFakeControlPlane(t, agentpbtest.AckOnReceive())
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	buf := openUsageBuffer(t)
	sample := agentpbtest.UsageFrame().Usage
	if err := buf.Append(sample); err != nil {
		t.Fatalf("buffer a usage sample: %v", err)
	}
	c := New(cp.Addr(), "agent-1", "ws-1", "", "test", false, nil, buf, nil, nil)
	c.extraDialOpts = []grpc.DialOption{agentpbtest.HoldUsageSendUntilAckHandled()}
	runConnector(t, c)

	stream, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if _, err := stream.WaitFor(ctx, carriesSample(sample.SampleID)); err != nil {
		t.Fatalf("usage sample %s never delivered: %v", sample.SampleID, err)
	}

	emptied := waitForEmptyBuffer(ctx, buf, 10*time.Second)
	if !emptied {
		t.Fatalf("buffer still holds %d samples 10s after the control plane acked %s as its frame arrived",
			buf.Len(), sample.SampleID)
	}
	if n := countFrames(stream.Received(), carriesSample(sample.SampleID)); n != 1 {
		t.Fatalf("control plane received usage sample %s %d times, want once", sample.SampleID, n)
	}
}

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

func runConnector(t *testing.T, c *Connector) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Run did not return within 10s of its context being cancelled")
		}
	})
}

func carriesSample(sampleID string) func(*agentpb.AgentMessage) bool {
	return func(m *agentpb.AgentMessage) bool {
		return m.Usage != nil && m.Usage.SampleID == sampleID
	}
}

func waitForEmptyBuffer(ctx context.Context, buf *usagebuffer.Buffer, within time.Duration) bool {
	soon, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for buf.Len() != 0 {
		select {
		case <-soon.Done():
			return false
		case <-tick.C:
		}
	}
	return true
}

func countFrames(frames []*agentpb.AgentMessage, match func(*agentpb.AgentMessage) bool) int {
	n := 0
	for _, f := range frames {
		if match(f) {
			n++
		}
	}
	return n
}
