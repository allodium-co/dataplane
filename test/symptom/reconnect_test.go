package symptom

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/allodium-co/contract/agentpbtest"

	"github.com/allodium-co/dataplane/internal/connector"
)

func TestAgentReconnectsPromptlyAfterAHealthySession(t *testing.T) {
	cp := agentpbtest.NewFakeControlPlane(t)
	ctx := timeout(t, 45*time.Second)

	runAgent(t, connector.New(cp.Addr(), "agent-1", "ws-1", "", "test", false, nil, nil, nil, nil))

	first := acceptStream(ctx, t, cp, "the first stream")
	first.Close(status.Error(codes.Unavailable, "control plane restarting"))
	second := acceptStream(ctx, t, cp, "the first reconnect")
	second.Close(status.Error(codes.Unavailable, "control plane restarting"))
	secondClosed := time.Now()

	third := acceptStream(ctx, t, cp, "the second reconnect")
	if gap := time.Since(secondClosed); gap < time.Second {
		t.Fatalf("agent reconnected %v after its second failed session, want at least 1s: short sessions must still back off", gap)
	}

	select {
	case <-ctx.Done():
		t.Fatalf("context ended while holding the healthy stream open: %v", ctx.Err())
	case <-time.After(11 * time.Second):
	}
	third.Close(status.Error(codes.Unavailable, "control plane deploying"))
	thirdClosed := time.Now()

	acceptStream(ctx, t, cp, "the reconnect after the healthy session")
	if gap := time.Since(thirdClosed); gap >= 2*time.Second {
		t.Fatalf("agent waited %v to reconnect after a healthy session, want under 2s: the backoff was not reset", gap)
	}
}

func acceptStream(ctx context.Context, t *testing.T, cp *agentpbtest.FakeControlPlane, which string) *agentpbtest.AgentStream {
	t.Helper()
	s, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept %s: %v", which, err)
	}
	return s
}
