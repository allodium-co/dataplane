package specwatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// item is one decoded watch event, or the error that ended the stream.
type item struct {
	typ    string
	obj    object
	code   int
	reason string
	err    error
}

// stream opens a watch from rv and delivers its events on the returned
// channel, which is closed when the stream ends cleanly, after a final
// error item, or once ctx is done.
func (w *Watcher) stream(ctx context.Context, rv string) <-chan item {
	ch := make(chan item)
	go func() {
		defer close(ch)
		w.readStream(ctx, rv, func(it item) bool {
			select {
			case ch <- it:
				return true
			case <-ctx.Done():
				return false
			}
		})
	}()
	return ch
}

// readStream reads one watch until it ends, handing each event to send. The
// stream is cut watchSlack after the server should have ended it, so a hung
// connection is noticed.
func (w *Watcher) readStream(ctx context.Context, rv string, send func(item) bool) {
	ctx, cancel := context.WithTimeout(ctx, w.watchTimeout+watchSlack)
	defer cancel()
	body, err := w.openWatch(ctx, rv)
	if err != nil {
		send(item{err: err})
		return
	}
	defer func() { _ = body.Close() }()
	dec := newEventDecoder(body, w.maxEventBytes, w.cfg.Name)
	for {
		it, err := dec.next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			it = item{err: err}
		}
		if !send(it) || it.err != nil {
			return
		}
	}
}

func (w *Watcher) openWatch(ctx context.Context, rv string) (io.ReadCloser, error) {
	resp, err := w.do(ctx, w.watchURL(rv))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("specwatch: watch the ClusterSpec: the API server answered %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// budgetReader fails once more than left bytes have been read since left was
// last reset, so one event cannot grow the decoder's buffer without bound.
type budgetReader struct {
	r    io.Reader
	left int64
}

func (b *budgetReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errEventTooLarge
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}

// eventDecoder reads a watch stream's newline-delimited JSON events, each
// bounded to limit bytes.
type eventDecoder struct {
	budget *budgetReader
	dec    *json.Decoder
	limit  int64
	name   string
}

func newEventDecoder(r io.Reader, limit int64, name string) *eventDecoder {
	b := &budgetReader{r: r}
	return &eventDecoder{budget: b, dec: json.NewDecoder(b), limit: limit, name: name}
}

type rawEvent struct {
	Type   string          `json:"type"`
	Object json.RawMessage `json:"object"`
}

// next returns the next event, io.EOF at a clean end of stream, or the error
// that makes the stream unusable.
func (d *eventDecoder) next() (item, error) {
	d.budget.left = d.limit
	var e rawEvent
	if err := d.dec.Decode(&e); err != nil {
		return item{}, err
	}
	return parseEvent(e, d.name)
}

func parseEvent(e rawEvent, name string) (item, error) {
	switch e.Type {
	case evAdded, evModified, evDeleted:
		return parseObjectEvent(e, name)
	case evBookmark:
		return item{typ: e.Type}, nil
	case evError:
		return parseErrorEvent(e)
	}
	return item{}, fmt.Errorf("specwatch: watch event of unknown type %.32q", e.Type)
}

// parseObjectEvent decodes an event carrying the resource. One naming any
// other resource is refused rather than applied: the field selector should
// have excluded it, so the stream is not what was asked for.
func parseObjectEvent(e rawEvent, name string) (item, error) {
	var o object
	if err := json.Unmarshal(e.Object, &o); err != nil {
		return item{}, fmt.Errorf("specwatch: unreadable %s event: %w", e.Type, err)
	}
	if o.Metadata.Name != name {
		return item{}, fmt.Errorf("specwatch: %s event for %.64q, not the watched ClusterSpec", e.Type, o.Metadata.Name)
	}
	return item{typ: e.Type, obj: o}, nil
}

// parseErrorEvent reads the metav1.Status an ERROR event carries, keeping
// only its code and reason.
func parseErrorEvent(e rawEvent) (item, error) {
	var s struct {
		Code   int    `json:"code"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(e.Object, &s); err != nil {
		return item{}, fmt.Errorf("specwatch: unreadable ERROR event: %w", err)
	}
	return item{typ: evError, code: s.Code, reason: s.Reason}, nil
}

// backoff spaces the cycles of Run.
type backoff struct {
	min, max, healthy time.Duration
	cur               time.Duration
}

// after returns how long to wait before the next cycle, given how the last
// one ended and how long it ran. A cycle that ended cleanly after running
// healthy or longer lists again at once; any other waits, the delay doubling
// up to max, so neither a failing API server nor a stream that ends at once
// turns into a busy loop.
func (b *backoff) after(err error, lasted time.Duration) time.Duration {
	if lasted >= b.healthy {
		b.cur = b.min
		if err == nil {
			return 0
		}
	}
	d := max(b.cur, b.min)
	b.cur = min(2*d, b.max)
	return d
}

func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
