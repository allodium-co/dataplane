package symptom

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/allodium-co/contract/agentpbtest"

	"github.com/allodium-co/dataplane/internal/connector"
	"github.com/allodium-co/dataplane/internal/reconciler"
)

// Symptom: a user creates a warehouse and it never starts, or the control
// plane shows stale phases after the agent reconnects. The agent's real
// connector, dialling a fake control plane, must write pushed desired state
// into the ClusterSpec CR on the real API server, and on a new stream after a
// disconnect must report the CR's observed status straight away, so the
// control plane re-hydrates real phases without waiting for the next tick.
func TestAgentAppliesDesiredStateAndReportsObservedStatus(t *testing.T) {
	store, _ := newSpecStore(t)
	cp := agentpbtest.NewFakeControlPlane(t)
	// The reconnect waits out the connector's first backoff of a second.
	ctx := timeout(t, 45*time.Second)

	runAgent(t, connector.New(cp.Addr(), "agent-1", "ws-1", "", "test", false, nil, nil, store, store))

	first, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept first stream: %v", err)
	}
	md := first.Metadata()
	if got := md.Get("agent-id"); len(got) != 1 || got[0] != "agent-1" {
		t.Errorf("stream metadata agent-id = %q, want [agent-1]", got)
	}
	if got := md.Get("workspace-id"); len(got) != 1 || got[0] != "ws-1" {
		t.Errorf("stream metadata workspace-id = %q, want [ws-1]", got)
	}

	desired := agentpbtest.DesiredFrame().Desired
	if err := first.SendDesired(desired); err != nil {
		t.Fatalf("SendDesired: %v", err)
	}
	waitForSpec(ctx, t, store, desired)

	observed := agentpbtest.ObservedFrame().Observed
	if err := store.PatchStatus(ctx, *observed); err != nil {
		t.Fatalf("PatchStatus: %v", err)
	}
	first.Close(status.Error(codes.Unavailable, "control plane restarting"))

	second, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept the reconnect: %v", err)
	}
	// Well inside the connector's 15s status interval, so only the report it
	// sends on connect can arrive in time, not the next tick's.
	soon, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	frame, err := second.WaitFor(soon, agentpbtest.HasObserved)
	if err != nil {
		t.Fatalf("no observed status on the new stream within 5s of connecting: %v", err)
	}
	requireSameJSON(t, "first observed status after the reconnect", observed, frame.Observed)
}

// runAgent runs c until the test ends, then stops it and waits for Run to
// return, so no agent goroutine outlives the test or its API server.
func runAgent(t *testing.T, c *connector.Connector) {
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
			t.Error("connector.Run did not return within 10s of its context being cancelled")
		}
	})
}

// waitForSpec polls the CR until its .spec holds want, failing the test if
// ctx ends first.
func waitForSpec(ctx context.Context, t *testing.T, store *reconciler.SpecStore, want any) {
	t.Helper()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	var last any
	for {
		if got, err := store.Get(ctx); err == nil {
			if ok, _, _ := sameJSON(t, want, got); ok {
				return
			}
			last = got
		} else {
			last = err
		}
		select {
		case <-ctx.Done():
			t.Fatalf("ClusterSpec never held the pushed desired state: %v\n want %+v\n last %+v", ctx.Err(), want, last)
		case <-tick.C:
		}
	}
}
