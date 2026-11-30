package querylog

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// MaxBodyBytes bounds a request's body, both as sent and after gunzipping,
// so a small gzip body cannot expand without limit in memory.
const MaxBodyBytes = 32 << 20

// retryAfterSeconds is how long the Collector waits before sending a batch
// again after a database error. It keeps the batch in its disk queue and
// retries forever, so a short wait only costs one request each time.
const retryAfterSeconds = "5"

// insertTimeout bounds one batch's database work, so a Postgres that stops
// answering turns into a 503 before the Collector's own request timeout
// gives up on the request.
const insertTimeout = 20 * time.Second

// Inserter stores a batch of rows, all or none.
type Inserter interface {
	Insert(ctx context.Context, rows []Row) error
}

// codec is one of the two OTLP/HTTP encodings.
type codec struct {
	contentType string
	unmarshal   func([]byte, proto.Message) error
	marshal     func(proto.Message) ([]byte, error)
}

// codecs skip fields they do not know, in JSON as protobuf does anyway, so
// a Collector built against a newer OTLP is not refused.
var codecs = map[string]codec{
	"application/x-protobuf": {"application/x-protobuf", proto.Unmarshal, proto.Marshal},
	"application/json":       {"application/json", protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal, protojson.Marshal},
}

// errBodyTooLarge is a body over MaxBodyBytes, sent or gunzipped.
var errBodyTooLarge = errors.New("body too large")

// NewHandler is the OTLP/HTTP logs receiver: POST /v1/logs stores the
// request's log records, one row per query, in one transaction, and
// answers 200 only once it is committed; GET /healthz answers 200 while the
// process serves, without touching the database. It never logs query text,
// attribute values or bodies, only counts and error classes.
func NewHandler(store Inserter, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/v1/logs", &receiver{store: store, log: log})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

type receiver struct {
	store Inserter
	log   *slog.Logger
}

func (h *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	c, ok := requestCodec(r)
	if !ok {
		http.Error(w, "unsupported content type or encoding", http.StatusUnsupportedMediaType)
		return
	}
	req, status := decode(w, r, c)
	if status != http.StatusOK {
		h.log.Warn("query-log: request refused", "status", status, "content_type", c.contentType, "bytes", r.ContentLength)
		http.Error(w, http.StatusText(status), status)
		return
	}
	h.answer(r.Context(), w, c, Rows(req))
}

// answer inserts the rows and answers: 200 with an empty
// ExportLogsServiceResponse once they are committed, 503 with Retry-After
// when the database failed, so the Collector sends the batch again.
func (h *receiver) answer(ctx context.Context, w http.ResponseWriter, c codec, rows []Row) {
	ctx, cancel := context.WithTimeout(ctx, insertTimeout)
	defer cancel()
	if err := h.insert(ctx, rows); err != nil {
		h.log.Error("query-log: insert failed", "records", len(rows), "error_class", errorClass(err))
		w.Header().Set("Retry-After", retryAfterSeconds)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	h.log.Debug("query-log: stored", "records", len(rows))
	body, _ := c.marshal(&collogspb.ExportLogsServiceResponse{})
	w.Header().Set("Content-Type", c.contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// insert skips the database for a request with no records.
func (h *receiver) insert(ctx context.Context, rows []Row) error {
	if len(rows) == 0 {
		return nil
	}
	return h.store.Insert(ctx, rows)
}

// requestCodec picks the codec for the request's Content-Type, and checks
// its Content-Encoding is one decode reads.
func requestCodec(r *http.Request) (codec, bool) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return codec{}, false
	}
	c, ok := codecs[mt]
	return c, ok && encodingSupported(r.Header.Get("Content-Encoding"))
}

func encodingSupported(enc string) bool {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "identity", "gzip":
		return true
	}
	return false
}

// decode reads and decodes the request. It returns 413 for a body over
// MaxBodyBytes and 400 for one that is not gzip where it says so or not an
// ExportLogsServiceRequest.
func decode(w http.ResponseWriter, r *http.Request, c codec) (*collogspb.ExportLogsServiceRequest, int) {
	body, err := readBody(w, r)
	if errors.Is(err, errBodyTooLarge) {
		return nil, http.StatusRequestEntityTooLarge
	}
	if err != nil {
		return nil, http.StatusBadRequest
	}
	req := &collogspb.ExportLogsServiceRequest{}
	if err := c.unmarshal(body, req); err != nil {
		return nil, http.StatusBadRequest
	}
	return req, http.StatusOK
}

// readBody reads at most MaxBodyBytes from the wire and, for a gzip body,
// at most MaxBodyBytes after gunzipping.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	var body io.Reader = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		zr, err := gzip.NewReader(body)
		if err != nil {
			return nil, tooLargeOr(err)
		}
		defer func() { _ = zr.Close() }()
		body = zr
	}
	b, err := io.ReadAll(io.LimitReader(body, MaxBodyBytes+1))
	if err != nil {
		return nil, tooLargeOr(err)
	}
	if len(b) > MaxBodyBytes {
		return nil, errBodyTooLarge
	}
	return b, nil
}

// tooLargeOr turns the wire limit's error into errBodyTooLarge.
func tooLargeOr(err error) error {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return errBodyTooLarge
	}
	return err
}

// Serve answers on ln with h until ctx is done. Then it stops accepting
// connections and waits up to grace for requests in flight to finish, so a
// batch it committed is still answered 200 and one it did not is never
// lost: the Collector sends it again. A request's own context is not
// cancelled by ctx, so its insert is not cut short.
func Serve(ctx context.Context, ln net.Listener, h http.Handler, grace time.Duration) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	select {
	case err := <-served:
		return fmt.Errorf("querylog: serve: %w", err)
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	err := srv.Shutdown(shutdownCtx)
	<-served
	if err != nil {
		return fmt.Errorf("querylog: shut down: %w", err)
	}
	return nil
}
