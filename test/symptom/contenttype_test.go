package symptom

import (
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/agentpbtest"

	"github.com/allodium-co/dataplane/internal/connector"
)

func TestAgentStreamDeclaresItsJSONCodec(t *testing.T) {
	cp := agentpbtest.NewFakeControlPlane(t)
	ctx := timeout(t, 30*time.Second)

	buf := openUsageBuffer(t)
	sample := agentpbtest.UsageFrame().Usage
	if err := buf.Append(sample); err != nil {
		t.Fatalf("buffer a usage sample: %v", err)
	}
	runAgent(t, connector.New(cp.Addr(), "agent-1", "ws-1", "", "test", false, nil, buf, nil, nil))

	stream, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	want := "application/grpc+" + agentpb.ContentSubtype
	if got := stream.Metadata().Get("content-type"); !slices.Equal(got, []string{want}) {
		t.Fatalf("agent stream content-type = %q, want [%s]", got, want)
	}

	waitForSample(ctx, t, stream, sample.SampleID, "the json stream")
	if err := stream.SendUsageAck(sample.SampleID); err != nil {
		t.Fatalf("SendUsageAck: %v", err)
	}
	waitForEmpty(ctx, t, buf)
}
