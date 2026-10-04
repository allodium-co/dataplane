// Package usagebuffer is the agent's durable, on-disk queue of billing usage
// samples (epic lakehouse_mvp-cff, issue cff.1.2). The Usage Reporter samples on
// its own local clock regardless of control-plane connectivity and Appends here;
// while connected, the connector Drains oldest-first and deletes each sample only
// after a confirmed send. Connection gaps become a delivery delay, never an
// estimation — no sample is lost, only delivered late (docs/billing/billing-model.md §4).
//
// Backed by bbolt on a PVC in the agent namespace, so it survives pod restarts
// and is private to the agent ServiceAccount. All contents are metadata only.
package usagebuffer

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	bbolt "go.etcd.io/bbolt"

	"github.com/allodium-co/contract/agentpb"
)

var bucketName = []byte("usage")

const (
	// defaultMaxEntries bounds on-disk growth. At ~one sample per 60s this is
	// many days of backlog — comfortably longer than the invoice grace window
	// (billing-model.md §4/§6) — so drop-oldest effectively never triggers.
	defaultMaxEntries = 20000

	// flushPoll is how often Drain re-checks for newly appended samples while the
	// stream stays connected; the initial pass replays any backlog immediately.
	flushPoll = 5 * time.Second
)

type Buffer struct {
	db         *bbolt.DB
	maxEntries int
}

// Open opens (or creates) the buffer file. bbolt takes an exclusive file lock,
// so a second process on the same file fails fast rather than corrupting it.
func Open(path string) (*Buffer, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open usage buffer %s: %w", path, err)
	}
	if err := db.Update(func(tx *bbolt.Tx) error {
		_, e := tx.CreateBucketIfNotExists(bucketName)
		return e
	}); err != nil {
		db.Close()
		return nil, fmt.Errorf("init usage buffer: %w", err)
	}
	return &Buffer{db: db, maxEntries: defaultMaxEntries}, nil
}

func (b *Buffer) Close() error { return b.db.Close() }

// Append durably stores one sample. Keyed by a monotonic sequence so iteration is
// FIFO (oldest first). Enforces the size bound by dropping the oldest entries.
func (b *Buffer) Append(rep *agentpb.UsageReport) error {
	data, err := json.Marshal(rep)
	if err != nil {
		return fmt.Errorf("marshal usage sample: %w", err)
	}
	return b.db.Update(func(tx *bbolt.Tx) error {
		bk := tx.Bucket(bucketName)
		seq, err := bk.NextSequence()
		if err != nil {
			return err
		}
		key := make([]byte, 8)
		binary.BigEndian.PutUint64(key, seq)
		if err := bk.Put(key, data); err != nil {
			return err
		}
		return b.enforceCapacity(bk)
	})
}

// enforceCapacity drops the oldest entries while bk is over b.maxEntries. Count
// via a cursor, which reflects this transaction's pending Put — Bucket.Stats()
// does not account for uncommitted writes mid-transaction. Dropping is rare and
// logged so a persistently disconnected agent's data loss is visible (also
// caught by the billing-integrity check, lakehouse_mvp-smr). Split out of
// Append (ALL-167) so the capacity-bound loop's own branches don't add to
// Append's complexity.
func (b *Buffer) enforceCapacity(bk *bbolt.Bucket) error {
	count := 0
	c := bk.Cursor()
	for k, _ := c.First(); k != nil; k, _ = c.Next() {
		count++
	}
	for count > b.maxEntries {
		dk, _ := bk.Cursor().First()
		if dk == nil {
			break
		}
		if err := bk.Delete(dk); err != nil {
			return err
		}
		count--
		slog.Warn("usagebuffer: over capacity, dropped oldest sample", "max", b.maxEntries)
	}
	return nil
}

// Len returns the number of buffered (unsent) samples.
func (b *Buffer) Len() int {
	n := 0
	_ = b.db.View(func(tx *bbolt.Tx) error {
		n = tx.Bucket(bucketName).Stats().KeyN
		return nil
	})
	return n
}

// Drain flushes buffered samples to send (oldest first), then keeps flushing
// newly appended samples until ctx is done. It is meant to run for one stream
// connection: on a send error it stops flushing and returns, leaving unsent
// samples in place for the next connection to replay. Delivery is at-least-once;
// the control plane dedups on the sample's idempotency key so replay is safe.
func (b *Buffer) Drain(ctx context.Context, send func(*agentpb.UsageReport) error) error {
	t := time.NewTicker(flushPoll)
	defer t.Stop()
	for {
		if err := b.flushPending(ctx, send); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// flushPending sends every currently-buffered sample oldest-first, deleting each
// only after send confirms. Returns nil when the buffer is drained, when send
// fails (connection lost — keep the sample), or when ctx is cancelled.
func (b *Buffer) flushPending(ctx context.Context, send func(*agentpb.UsageReport) error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var key []byte
		var rep agentpb.UsageReport
		found := false
		if err := b.db.View(func(tx *bbolt.Tx) error {
			c := tx.Bucket(bucketName).Cursor()
			k, v := c.First()
			if k == nil {
				return nil
			}
			key = append([]byte(nil), k...)
			found = true
			return json.Unmarshal(v, &rep)
		}); err != nil {
			return err
		}
		if !found {
			return nil // buffer empty
		}
		if err := send(&rep); err != nil {
			// Connection lost — keep the sample, stop flushing. The caller's
			// per-connection ctx will end and a reconnect resumes the drain.
			slog.Debug("usagebuffer: send failed, retaining sample for replay", "err", err)
			return nil
		}
		if err := b.db.Update(func(tx *bbolt.Tx) error {
			return tx.Bucket(bucketName).Delete(key)
		}); err != nil {
			return err
		}
	}
}
