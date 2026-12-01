// Package usagebuffer is the agent's durable, on-disk queue of billing usage
// samples. The Usage Reporter samples on its own local clock regardless of
// control-plane connectivity and Appends here; while connected, the connector
// Drains it oldest-first, and a sample is deleted only when the control plane
// acknowledges that it has stored it (Ack). Handing a frame to the gRPC stream
// proves nothing — the stream can break, or the control plane can fail to
// store the sample — so an unacknowledged sample is sent again on every
// reconnect and after an ack timeout. The control plane stores samples
// idempotently on their SampleID, which makes every resend safe. Connection
// gaps become a delivery delay, never an estimation — no sample is lost, only
// delivered late (docs/billing/billing-model.md §4).
//
// Backed by bbolt on a PVC in the agent namespace, so it survives pod restarts
// and is private to the agent ServiceAccount. All contents are metadata only.
// What has been sent and when is kept in memory only: a restarted agent has no
// record of it and sends every buffered sample once more.
package usagebuffer

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	bbolt "go.etcd.io/bbolt"

	"github.com/allodium-co/contract/agentpb"
)

var bucketName = []byte("usage")

const (
	// defaultMaxEntries bounds on-disk growth. At ~one sample per 60s this is
	// many days of backlog — comfortably longer than the invoice grace window
	// (billing-model.md §4/§6) — so against an acking control plane drop-oldest
	// effectively never triggers. A control plane that never acks (one older
	// than usage acks) fills the buffer to this bound, after which each new
	// sample drops the oldest, with a warning, rather than growing the PVC.
	defaultMaxEntries = 20000

	// flushPoll is how often Drain re-checks for newly appended samples and for
	// samples whose ack is overdue while the stream stays connected; the
	// initial pass replays any backlog immediately.
	flushPoll = 5 * time.Second

	// defaultAckTimeout is how long a sent sample waits for its ack before it
	// is sent again. The control plane acks as soon as it has stored the
	// sample, so a minute without one means the frame or the store was lost.
	defaultAckTimeout = time.Minute

	// defaultMaxResendInterval caps the per-sample resend backoff, which
	// doubles the ack timeout on each unacked send. A control plane that never
	// acks still gets each buffered sample at most once an hour, which bounds
	// the duplicate traffic it has to absorb.
	defaultMaxResendInterval = time.Hour
)

// delivery is what the buffer knows about one sample it has sent and that is
// not yet acknowledged.
type delivery struct {
	sampleID string
	// sentAt and attempts drive the resend deadline: attempts counts sends
	// since the current connection's Drain began, so zero means "due now".
	sentAt   time.Time
	attempts int
	// sends counts every send of the sample for the life of the Buffer, so a
	// sample dropped at the capacity bound is logged with its full history.
	sends int
}

type Buffer struct {
	db         *bbolt.DB
	maxEntries int

	// ackTimeout, maxResendInterval and now are unexported test seams,
	// defaulted in Open so tests can shrink the resend schedule and drive a
	// fake clock. Never settable by a caller of Open.
	ackTimeout        time.Duration
	maxResendInterval time.Duration
	now               func() time.Time

	// mu guards inflight and bySample. Lock order: a bbolt transaction may
	// take mu, but nothing holding mu ever opens a transaction, so the bbolt
	// locks and mu cannot deadlock against each other.
	mu sync.Mutex
	// inflight is keyed by the sample's bbolt key (as a string).
	inflight map[string]*delivery
	// bySample indexes inflight by SampleID, so Ack does not scan every
	// in-flight sample. Several keys can share one SampleID: samples taken in
	// the same second get the same ID and the control plane stores them as one.
	bySample map[string][]string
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
	return &Buffer{
		db:                db,
		maxEntries:        defaultMaxEntries,
		ackTimeout:        defaultAckTimeout,
		maxResendInterval: defaultMaxResendInterval,
		now:               time.Now,
		inflight:          map[string]*delivery{},
		bySample:          map[string][]string{},
	}, nil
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
// does not account for uncommitted writes mid-transaction. Split out of Append
// so the capacity-bound loop's own branches don't add to Append's complexity.
func (b *Buffer) enforceCapacity(bk *bbolt.Bucket) error {
	count := 0
	c := bk.Cursor()
	for k, _ := c.First(); k != nil; k, _ = c.Next() {
		count++
	}
	for ; count > b.maxEntries; count-- {
		if err := b.dropOldest(bk); err != nil {
			return err
		}
	}
	return nil
}

// dropOldest deletes the oldest entry in bk and its delivery record. Dropping
// loses a sample the control plane may never have stored, so it is logged
// with the sample's ID and how often it was sent — a persistently
// disconnected agent, or a control plane that never acks, shows up in the
// agent's log rather than as silently missing usage (the billing-integrity
// check catches the gap too).
func (b *Buffer) dropOldest(bk *bbolt.Bucket) error {
	k, v := bk.Cursor().First()
	if k == nil {
		return nil
	}
	// Copy out of the page before Delete can reuse it.
	key := string(k)
	sampleID := storedSampleID(v)
	if err := bk.Delete([]byte(key)); err != nil {
		return err
	}
	sends := b.forget(key)
	slog.Warn("usagebuffer: over capacity, dropped the oldest unacknowledged sample",
		"max", b.maxEntries, "sample_id", sampleID, "times_sent", sends)
	return nil
}

// storedSampleID reads the SampleID out of a stored sample, for logging; a
// value that does not decode yields "".
func storedSampleID(v []byte) string {
	var rep struct {
		SampleID string `json:"sample_id"`
	}
	_ = json.Unmarshal(v, &rep)
	return rep.SampleID
}

// Len returns the number of buffered (unacknowledged) samples.
func (b *Buffer) Len() int {
	n := 0
	_ = b.db.View(func(tx *bbolt.Tx) error {
		n = tx.Bucket(bucketName).Stats().KeyN
		return nil
	})
	return n
}

// Ack deletes every buffered sample sent with sampleID: the control plane has
// stored it. Samples taken in the same second share an ID and the control
// plane stores them as one, so one ack removes all of them. An ack for an ID
// that is not in flight — already acked, dropped at the capacity bound, or
// sent before an agent restart — is ignored; the control plane has the sample
// either way. Such an ack returns before opening a write transaction: Ack runs
// on the connector's receive goroutine, and bbolt syncs even an empty commit.
func (b *Buffer) Ack(sampleID string) error {
	keys := b.keysFor(sampleID)
	if len(keys) == 0 {
		slog.Debug("usagebuffer: ack for a sample not in flight, ignored", "sample_id", sampleID)
		return nil
	}
	err := b.db.Update(func(tx *bbolt.Tx) error {
		bk := tx.Bucket(bucketName)
		for _, k := range keys {
			if err := bk.Delete([]byte(k)); err != nil {
				return err
			}
		}
		for _, k := range keys {
			b.forget(k)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("ack usage sample %s: %w", sampleID, err)
	}
	return nil
}

// keysFor returns the bbolt keys of the in-flight samples sent with sampleID.
func (b *Buffer) keysFor(sampleID string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.bySample[sampleID]...)
}

// forget drops key's delivery record and returns how often it was sent (0 if
// it never was).
func (b *Buffer) forget(key string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.forgetLocked(key)
}

// forgetLocked is forget for a caller that holds b.mu.
func (b *Buffer) forgetLocked(key string) int {
	d, ok := b.inflight[key]
	if !ok {
		return 0
	}
	delete(b.inflight, key)
	if rest := without(b.bySample[d.sampleID], key); len(rest) > 0 {
		b.bySample[d.sampleID] = rest
	} else {
		delete(b.bySample, d.sampleID)
	}
	return d.sends
}

// without returns keys minus key.
func without(keys []string, key string) []string {
	out := keys[:0]
	for _, k := range keys {
		if k != key {
			out = append(out, k)
		}
	}
	return out
}

// Drain sends buffered samples (oldest first) for the life of one stream
// connection, then keeps sending newly appended samples and samples whose ack
// is overdue until ctx is done. It never deletes a sample — only Ack does —
// so a sample the stream or the control plane lost is sent again: every
// unacknowledged sample at once when a new connection's Drain begins, and
// otherwise after its ack timeout, which doubles on each unacked send up to
// an hourly cap. On a send error it stops the pass and waits for ctx to end;
// the next connection replays. Delivery is at-least-once; the control plane
// dedups on the sample's SampleID so a resend is safe.
func (b *Buffer) Drain(ctx context.Context, send func(*agentpb.UsageReport) error) error {
	b.resendAllOnReconnect()
	t := time.NewTicker(flushPoll)
	defer t.Stop()
	warned := false
	for {
		overdue, err := b.flushPending(ctx, send)
		if err != nil {
			return err
		}
		warned = warnOverdue(warned, overdue)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// resendAllOnReconnect makes every in-flight sample due now with its resend
// backoff reset: an ack for a frame sent on the previous connection can never
// arrive on this one. It also forgets records whose sample is no longer
// buffered, which an ack racing a resend can leave behind.
func (b *Buffer) resendAllOnReconnect() {
	_ = b.db.View(func(tx *bbolt.Tx) error {
		bk := tx.Bucket(bucketName)
		b.mu.Lock()
		defer b.mu.Unlock()
		for key, d := range b.inflight {
			if bk.Get([]byte(key)) == nil {
				b.forgetLocked(key)
				continue
			}
			d.attempts = 0
		}
		return nil
	})
}

// warnOverdue logs, at most once per connection (warned), that overdue
// samples are waiting for an ack, and returns whether it has now warned.
func warnOverdue(warned bool, overdue int) bool {
	if warned || overdue == 0 {
		return warned
	}
	slog.Warn("usagebuffer: the control plane has not acknowledged usage samples within the ack timeout; "+
		"they stay buffered and are resent. A control plane older than usage acks never acknowledges.",
		"overdue", overdue)
	return true
}

// flushPending makes one pass over the buffer oldest-first, sending every
// sample that was never sent on this connection or whose ack is overdue, and
// returns how many were overdue. It returns when the pass is done, when send
// fails (connection lost — the sample stays buffered), or when ctx is
// cancelled.
func (b *Buffer) flushPending(ctx context.Context, send func(*agentpb.UsageReport) error) (int, error) {
	overdue := 0
	var after []byte
	for {
		if err := ctx.Err(); err != nil {
			return overdue, err
		}
		next, err := b.nextDue(after)
		if err != nil || next == nil {
			return overdue, err
		}
		after = next.key
		if next.overdue {
			overdue++
		}
		if err := send(next.rep); err != nil {
			// Connection lost — stop sending. The caller's per-connection ctx
			// will end and a reconnect resends the sample.
			slog.Debug("usagebuffer: send failed, retaining sample for replay", "err", err)
			return overdue, nil
		}
	}
}

// due is a sample flushPending is about to send.
type due struct {
	key     []byte
	rep     *agentpb.UsageReport
	overdue bool
}

// nextDue finds the oldest due sample after key after (from the start when
// after is nil), decodes it and records it as sent. It records the send
// before it happens because the control plane's ack can arrive before send
// returns. It returns nil when no sample after after is due.
func (b *Buffer) nextDue(after []byte) (*due, error) {
	var next *due
	err := b.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucketName).Cursor()
		for k, v := seekAfter(c, after); k != nil; k, v = c.Next() {
			isDue, overdue := b.dueState(string(k))
			if !isDue {
				continue
			}
			var rep agentpb.UsageReport
			if err := json.Unmarshal(v, &rep); err != nil {
				return fmt.Errorf("decode buffered usage sample: %w", err)
			}
			b.recordSend(string(k), rep.SampleID)
			next = &due{key: append([]byte(nil), k...), rep: &rep, overdue: overdue}
			return nil
		}
		return nil
	})
	return next, err
}

// seekAfter positions c on the first key strictly after after, or on the
// first key when after is nil.
func seekAfter(c *bbolt.Cursor, after []byte) ([]byte, []byte) {
	if after == nil {
		return c.First()
	}
	k, v := c.Seek(after)
	if bytes.Equal(k, after) {
		return c.Next()
	}
	return k, v
}

// dueState reports whether the sample at key is due to be sent, and whether
// that is because its ack is overdue (rather than it not having been sent on
// this connection yet).
func (b *Buffer) dueState(key string) (isDue, overdue bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, ok := b.inflight[key]
	if !ok || d.attempts == 0 {
		return true, false
	}
	if b.now().Before(d.sentAt.Add(b.resendAfter(d.attempts))) {
		return false, false
	}
	return true, true
}

// resendAfter is how long a sample sent attempts times waits for its ack:
// ackTimeout, doubled for each send after the first, capped at
// maxResendInterval.
func (b *Buffer) resendAfter(attempts int) time.Duration {
	d := b.ackTimeout
	for i := 1; i < attempts && d < b.maxResendInterval; i++ {
		d *= 2
	}
	return min(d, b.maxResendInterval)
}

// recordSend records that the sample at key, with sampleID, is being sent now.
func (b *Buffer) recordSend(key, sampleID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, ok := b.inflight[key]
	if !ok {
		d = &delivery{sampleID: sampleID}
		b.inflight[key] = d
		b.bySample[sampleID] = append(b.bySample[sampleID], key)
	}
	d.sentAt = b.now()
	d.attempts++
	d.sends++
}
