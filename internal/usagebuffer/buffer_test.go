package usagebuffer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"path/filepath"
	"strings"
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

// fakeClock is a settable clock for the Buffer's now seam.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// withClock points b at a fake clock and returns it.
func withClock(b *Buffer) *fakeClock {
	c := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	b.now = c.now
	return c
}

// flushIDs runs one flush pass whose sends all succeed and returns the sample
// IDs it sent, in order.
func flushIDs(t *testing.T, b *Buffer) []string {
	t.Helper()
	var got []string
	if _, err := b.flushPending(context.Background(), func(r *agentpb.UsageReport) error {
		got = append(got, r.SampleID)
		return nil
	}); err != nil {
		t.Fatalf("flushPending: %v", err)
	}
	return got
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

// A pass sends oldest-first, and sending deletes nothing: the samples stay
// buffered until the control plane acks them.
func TestFlushOldestFirstAndKeepsUntilAcked(t *testing.T) {
	b := openTemp(t)
	for _, id := range []string{"s1", "s2", "s3"} {
		if err := b.Append(sample(id)); err != nil {
			t.Fatalf("Append %s: %v", id, err)
		}
	}
	if b.Len() != 3 {
		t.Fatalf("Len = %d, want 3", b.Len())
	}

	if got := flushIDs(t, b); fmt.Sprint(got) != "[s1 s2 s3]" {
		t.Errorf("flush order = %v, want [s1 s2 s3]", got)
	}
	if b.Len() != 3 {
		t.Errorf("Len after flush = %d, want 3 (nothing acked yet)", b.Len())
	}
}

// A successful send is not delivery: the sample stays until its ack, the ack
// removes it, and it is never sent again.
func TestSentSampleStaysUntilAcked(t *testing.T) {
	b := openTemp(t)
	_ = b.Append(sample("s1"))
	if got := flushIDs(t, b); fmt.Sprint(got) != "[s1]" {
		t.Fatalf("sent %v, want [s1]", got)
	}
	if b.Len() != 1 {
		t.Fatalf("Len after send = %d, want 1 (kept until acked)", b.Len())
	}

	if err := b.Ack("s1"); err != nil {
		t.Fatalf("Ack: %v", err)
	}
	if b.Len() != 0 {
		t.Errorf("Len after ack = %d, want 0", b.Len())
	}
	b.resendAllOnReconnect()
	if got := flushIDs(t, b); len(got) != 0 {
		t.Errorf("an acked sample was sent again: %v", got)
	}
}

// Samples taken in the same second share a SampleID and the control plane
// stores them as one, so one ack removes every entry with that ID — and only
// those.
func TestAckRemovesEveryEntrySharingTheID(t *testing.T) {
	b := openTemp(t)
	for _, id := range []string{"s1", "s1", "s2"} {
		_ = b.Append(sample(id))
	}
	_ = flushIDs(t, b)

	if err := b.Ack("s1"); err != nil {
		t.Fatalf("Ack: %v", err)
	}
	if b.Len() != 1 {
		t.Fatalf("Len after acking s1 = %d, want 1", b.Len())
	}
	b.resendAllOnReconnect()
	if got := flushIDs(t, b); fmt.Sprint(got) != "[s2]" {
		t.Errorf("left after acking s1 = %v, want [s2]", got)
	}
}

// An ack for an ID that is not in flight — unknown, or buffered but never
// sent — is ignored, not an error, and removes nothing.
func TestAckForSampleNotInFlightIsIgnored(t *testing.T) {
	b := openTemp(t)
	_ = b.Append(sample("s1"))

	for _, id := range []string{"unknown", "s1"} {
		if err := b.Ack(id); err != nil {
			t.Errorf("Ack(%q) = %v, want nil", id, err)
		}
	}
	if b.Len() != 1 {
		t.Errorf("Len = %d, want 1 (an ack for an unsent sample removes nothing)", b.Len())
	}
}

// If the db cannot delete an acked sample, Ack must say so rather than
// pretend the sample is gone.
func TestAck_DeleteErrorPropagates(t *testing.T) {
	b := openTemp(t)
	_ = b.Append(sample("s1"))
	_ = flushIDs(t, b)
	_ = b.Close()

	if err := b.Ack("s1"); err == nil {
		t.Fatal("expected Ack to fail on a closed db")
	}
}

// An ack for a sample not in flight opens no write transaction — Ack runs on
// the connector's receive goroutine — so it succeeds even on a closed db.
func TestAck_UnknownSampleTouchesNoDB(t *testing.T) {
	b := openTemp(t)
	_ = b.Append(sample("s1"))
	_ = flushIDs(t, b)
	_ = b.Close()

	if err := b.Ack("never-sent"); err != nil {
		t.Fatalf("Ack of a sample not in flight = %v, want nil without touching the db", err)
	}
}

// An unacked sample is sent again once its ack is overdue: after ackTimeout,
// then after a deadline that doubles per send, capped at maxResendInterval —
// and not a moment before each deadline.
func TestUnackedSampleIsResentWithBackoff(t *testing.T) {
	b := openTemp(t)
	clock := withClock(b)
	b.ackTimeout = time.Minute
	b.maxResendInterval = 4 * time.Minute
	_ = b.Append(sample("s1"))
	if got := flushIDs(t, b); fmt.Sprint(got) != "[s1]" {
		t.Fatalf("first send = %v, want [s1]", got)
	}

	// Each deadline counts from the previous send: 1m, 2m, 4m, then capped at 4m.
	for i, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 4 * time.Minute} {
		clock.advance(wait - time.Second)
		if got := flushIDs(t, b); len(got) != 0 {
			t.Fatalf("resend %d: sent %v a second before its %v deadline", i+1, got, wait)
		}
		clock.advance(time.Second)
		if got := flushIDs(t, b); fmt.Sprint(got) != "[s1]" {
			t.Fatalf("resend %d: sent %v at its %v deadline, want [s1]", i+1, got, wait)
		}
	}
}

// A sample in flight and not yet due is not sent again on the next pass,
// while a newly appended one is.
func TestInFlightSampleNotDueIsNotResent(t *testing.T) {
	b := openTemp(t)
	withClock(b)
	_ = b.Append(sample("s1"))
	_ = flushIDs(t, b)
	_ = b.Append(sample("s2"))

	if got := flushIDs(t, b); fmt.Sprint(got) != "[s2]" {
		t.Errorf("second pass sent %v, want only the new [s2]", got)
	}
}

// A new connection's Drain resends every unacknowledged sample at once,
// however recently it was sent, since an ack for the old connection's frame
// can no longer arrive — and restarts its backoff.
func TestDrainResendsEveryUnackedSampleOnReconnect(t *testing.T) {
	b := openTemp(t)
	clock := withClock(b)
	_ = b.Append(sample("s1"))
	_ = b.Append(sample("s2"))
	// Resent on overdue acks until the backoff is 8m: an unchanged backoff
	// would not make them due again within the next minute.
	_ = flushIDs(t, b)
	for _, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		clock.advance(wait)
		if got := flushIDs(t, b); len(got) != 2 {
			t.Fatalf("setup: overdue resend sent %v, want both", got)
		}
	}

	// Bounded well under flushPoll, so a Drain that resends nothing at once
	// fails here instead of hanging.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var got []string
	err := b.Drain(ctx, func(r *agentpb.UsageReport) error {
		got = append(got, r.SampleID)
		if len(got) == 2 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Drain err = %v, want context.Canceled", err)
	}
	if fmt.Sprint(got) != "[s1 s2]" {
		t.Errorf("resent on reconnect = %v, want [s1 s2]", got)
	}
	// The backoff restarted: due again after one ackTimeout, not a longer one.
	clock.advance(b.ackTimeout)
	if got := flushIDs(t, b); fmt.Sprint(got) != "[s1 s2]" {
		t.Errorf("resent one ackTimeout after reconnect = %v, want [s1 s2]", got)
	}
}

// A control plane older than usage acks receives samples but never acks.
// Each new sample must still go out on the next pass, not queue behind the
// unacked backlog; the buffer must stay at its bound; and each sample dropped
// there must be one that was sent, logged by ID and send count.
func TestControlPlaneThatNeverAcks(t *testing.T) {
	logs := captureLogs(t)
	b := openTemp(t)
	clock := withClock(b)
	b.maxEntries = 3

	for i := 1; i <= 10; i++ {
		id := fmt.Sprintf("s%d", i)
		if err := b.Append(sample(id)); err != nil {
			t.Fatalf("Append %s: %v", id, err)
		}
		got := flushIDs(t, b)
		if len(got) == 0 || got[len(got)-1] != id {
			t.Fatalf("pass after appending %s sent %v; the new sample must go out at once", id, got)
		}
		if n := b.Len(); n != min(i, 3) {
			t.Fatalf("Len after %d samples = %d, want %d (bounded at maxEntries)", i, n, min(i, 3))
		}
		clock.advance(30 * time.Second) // overdue ones are resent along the way
	}

	out := logs.String()
	if !strings.Contains(out, "dropped the oldest unacknowledged sample") ||
		!strings.Contains(out, "sample_id=s1 ") || strings.Contains(out, "times_sent=0") {
		t.Errorf("drops at the bound not logged as sent samples by ID and send count:\n%s", out)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.inflight) != 3 || len(b.bySample) != 3 {
		t.Errorf("delivery records = %d (index %d), want 3: a dropped sample's record must go with it",
			len(b.inflight), len(b.bySample))
	}
}

// The overdue-ack warning is logged once per connection, not once per pass,
// and not at all while nothing is overdue.
func TestWarnOverdueOncePerConnection(t *testing.T) {
	logs := captureLogs(t)
	warned := false
	for _, overdue := range []int{0, 2, 5} {
		warned = warnOverdue(warned, overdue)
	}
	if !warned {
		t.Fatal("warnOverdue did not report having warned")
	}
	if n := strings.Count(logs.String(), "has not acknowledged usage samples"); n != 1 {
		t.Errorf("warned %d times, want 1:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "overdue=2") {
		t.Errorf("warning does not carry the first overdue count:\n%s", logs.String())
	}
}

// flushPending counts the samples it resends because their ack is overdue,
// which is what Drain's warning reports.
func TestFlushPendingCountsOverdue(t *testing.T) {
	b := openTemp(t)
	clock := withClock(b)
	_ = b.Append(sample("s1"))
	_ = b.Append(sample("s2"))
	_ = flushIDs(t, b)
	clock.advance(b.ackTimeout)
	_ = b.Append(sample("s3"))

	overdue, err := b.flushPending(context.Background(), func(*agentpb.UsageReport) error { return nil })
	if err != nil {
		t.Fatalf("flushPending: %v", err)
	}
	if overdue != 2 {
		t.Errorf("overdue = %d, want 2 (s3 is new, not overdue)", overdue)
	}
}

// A send failure must NOT delete the sample — it stays for replay on reconnect.
func TestSendErrorRetainsSampleForReplay(t *testing.T) {
	b := openTemp(t)
	_ = b.Append(sample("s1"))
	_ = b.Append(sample("s2"))

	// First flush: send fails on the very first sample → the pass stops.
	calls := 0
	_, _ = b.flushPending(context.Background(), func(*agentpb.UsageReport) error {
		calls++
		return errors.New("connection lost")
	})
	if calls != 1 {
		t.Errorf("send called %d times, want 1 (the pass stops at the first failure)", calls)
	}
	if b.Len() != 2 {
		t.Fatalf("Len after failed flush = %d, want 2 (nothing lost)", b.Len())
	}

	// Reconnect: both are replayed in order and stay buffered until acked.
	b.resendAllOnReconnect()
	if got := flushIDs(t, b); fmt.Sprint(got) != "[s1 s2]" || b.Len() != 2 {
		t.Errorf("replay = %v, Len = %d; want [s1 s2], 2", got, b.Len())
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
	if got := flushIDs(t, b2); fmt.Sprint(got) != "[persist-me]" {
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
	_, err := b.flushPending(ctx, func(*agentpb.UsageReport) error {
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

	_, err := b.flushPending(context.Background(), func(*agentpb.UsageReport) error { return nil })
	if err == nil {
		t.Fatal("expected flushPending to return the decode error")
	}
}

// If the db goes away mid-pass, the next read's error must propagate rather
// than being mistaken for an empty buffer.
func TestFlushPending_ReadErrorAfterSendPropagates(t *testing.T) {
	b := openTemp(t)
	_ = b.Append(sample("s1"))

	_, err := b.flushPending(context.Background(), func(*agentpb.UsageReport) error {
		_ = b.Close() // simulate the db going away mid-flush
		return nil
	})
	if err == nil {
		t.Fatal("expected flushPending to return the read error after the db closed mid-flush")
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
	if got := flushIDs(t, b); fmt.Sprint(got) != "[s3 s4 s5]" {
		t.Errorf("survivors = %v, want [s3 s4 s5]", got)
	}
}
