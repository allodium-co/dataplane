package usagebuffer

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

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
