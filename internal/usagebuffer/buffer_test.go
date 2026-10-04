package usagebuffer

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"testing"
	"time"

	bbolt "go.etcd.io/bbolt"

	"github.com/allodium-co/contract/agentpb"
)

func openTemp(t *testing.T) *Buffer {
	t.Helper()
	b, err := Open(filepath.Join(t.TempDir(), "usage.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func sample(id string) *agentpb.UsageReport {
	return &agentpb.UsageReport{SampleID: id, Workloads: []agentpb.WorkloadUsage{{WorkloadID: "wh-1"}}}
}

func TestFlushOldestFirstAndEmpties(t *testing.T) {
	b := openTemp(t)
	for _, id := range []string{"s1", "s2", "s3"} {
		if err := b.Append(sample(id)); err != nil {
			t.Fatalf("Append %s: %v", id, err)
		}
	}
	if b.Len() != 3 {
		t.Fatalf("Len = %d, want 3", b.Len())
	}

	var got []string
	if err := b.flushPending(context.Background(), func(r *agentpb.UsageReport) error {
		got = append(got, r.SampleID)
		return nil
	}); err != nil {
		t.Fatalf("flushPending: %v", err)
	}
	if fmt.Sprint(got) != "[s1 s2 s3]" {
		t.Errorf("flush order = %v, want [s1 s2 s3]", got)
	}
	if b.Len() != 0 {
		t.Errorf("Len after flush = %d, want 0", b.Len())
	}
}

// A send failure must NOT delete the sample — it stays for replay on reconnect.
func TestSendErrorRetainsSampleForReplay(t *testing.T) {
	b := openTemp(t)
	_ = b.Append(sample("s1"))
	_ = b.Append(sample("s2"))

	// First flush: send fails on the very first sample → nothing delivered/deleted.
	delivered := 0
	_ = b.flushPending(context.Background(), func(r *agentpb.UsageReport) error {
		return errors.New("connection lost")
	})
	if b.Len() != 2 {
		t.Fatalf("Len after failed flush = %d, want 2 (nothing lost)", b.Len())
	}

	// Reconnect: second flush succeeds → both replayed in order, buffer drains.
	var got []string
	_ = b.flushPending(context.Background(), func(r *agentpb.UsageReport) error {
		delivered++
		got = append(got, r.SampleID)
		return nil
	})
	if fmt.Sprint(got) != "[s1 s2]" || b.Len() != 0 {
		t.Errorf("replay = %v, Len = %d; want [s1 s2], 0", got, b.Len())
	}
}

// Samples survive a process restart (close + reopen the same file).
func TestDurableAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "usage.db")

	b1, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	_ = b1.Append(sample("persist-me"))
	b1.Close()

	b2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer b2.Close()
	if b2.Len() != 1 {
		t.Fatalf("Len after reopen = %d, want 1", b2.Len())
	}
	var got string
	_ = b2.flushPending(context.Background(), func(r *agentpb.UsageReport) error {
		got = r.SampleID
		return nil
	})
	if got != "persist-me" {
		t.Errorf("recovered sample = %q, want persist-me", got)
	}
}

// Append cannot durably store a sample that doesn't even marshal to JSON — a
// NaN resource quantity is the one way agentpb.UsageReport can hit that (the
// JSON codec rejects NaN/Inf floats).
func TestAppend_MarshalErrorPropagates(t *testing.T) {
	b := openTemp(t)
	bad := &agentpb.UsageReport{
		SampleID: "s1",
		Workloads: []agentpb.WorkloadUsage{{
			WorkloadID: "wh-1",
			Resources:  []agentpb.ResourceUsage{{ResourceType: "CPU", Quantity: math.NaN()}},
		}},
	}
	if err := b.Append(bad); err == nil {
		t.Fatal("expected Append to fail marshalling a NaN quantity")
	}
}

// flushPending must not touch the db once ctx is already cancelled.
func TestFlushPending_CtxCancelledReturnsCtxErr(t *testing.T) {
	b := openTemp(t)
	_ = b.Append(sample("s1"))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := b.flushPending(ctx, func(*agentpb.UsageReport) error {
		t.Fatal("send must not be called once ctx is already cancelled")
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("flushPending err = %v, want context.Canceled", err)
	}
	if b.Len() != 1 {
		t.Errorf("Len = %d, want 1 (sample untouched)", b.Len())
	}
}

// A corrupt stored value (decode failure) must propagate as an error rather
// than being silently skipped or dropped.
func TestFlushPending_UnmarshalErrorPropagates(t *testing.T) {
	b := openTemp(t)
	if err := b.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketName).Put([]byte{0, 0, 0, 0, 0, 0, 0, 1}, []byte("not json"))
	}); err != nil {
		t.Fatalf("seed bad entry: %v", err)
	}

	err := b.flushPending(context.Background(), func(*agentpb.UsageReport) error { return nil })
	if err == nil {
		t.Fatal("expected flushPending to return the decode error")
	}
}

// If the db goes away between a successful send and the delete that
// acknowledges it, the delete's error must propagate rather than being
// swallowed — losing track of what's still unsent would double-bill on replay.
func TestFlushPending_DeleteErrorAfterSendPropagates(t *testing.T) {
	b := openTemp(t)
	_ = b.Append(sample("s1"))

	err := b.flushPending(context.Background(), func(*agentpb.UsageReport) error {
		_ = b.Close() // simulate the db going away mid-flush
		return nil
	})
	if err == nil {
		t.Fatal("expected flushPending to return the delete error after the db closed mid-flush")
	}
}

// Drain returns flushPending's error immediately without ever reaching the
// poll wait.
func TestDrain_ReturnsErrorFromFlushPending(t *testing.T) {
	b := openTemp(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := b.Drain(ctx, func(*agentpb.UsageReport) error { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Drain err = %v, want context.Canceled", err)
	}
}

// Once the buffer is drained, Drain waits on either the poll ticker or ctx —
// cancelling ctx must return promptly without waiting out flushPoll (5s).
func TestDrain_ReturnsCtxErrWhenCancelledDuringWait(t *testing.T) {
	b := openTemp(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := b.Drain(ctx, func(*agentpb.UsageReport) error { return nil })
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Drain took %v, want well under flushPoll (5s)", elapsed)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Drain err = %v, want context.DeadlineExceeded", err)
	}
}

func TestBoundDropsOldest(t *testing.T) {
	b := openTemp(t)
	b.maxEntries = 3
	for i := 1; i <= 5; i++ {
		if err := b.Append(sample(fmt.Sprintf("s%d", i))); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	if b.Len() != 3 {
		t.Fatalf("Len = %d, want 3 (bounded)", b.Len())
	}
	// The three newest survive, oldest-first.
	var got []string
	_ = b.flushPending(context.Background(), func(r *agentpb.UsageReport) error {
		got = append(got, r.SampleID)
		return nil
	})
	if fmt.Sprint(got) != "[s3 s4 s5]" {
		t.Errorf("survivors = %v, want [s3 s4 s5]", got)
	}
}
