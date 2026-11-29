package querylog

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/allodium-co/dataplane/internal/pgtest"
)

// installStore runs the real Setup on a fresh install, as the setup Job
// does, so the receiver writes through the grants Setup gives the writer.
func installStore(t *testing.T) {
	t.Helper()
	resetInstall(t)
	admin := pgtest.Admin(t)
	admin.Database = ""
	if _, err := Setup(t.Context(), admin, setupConfig(), time.Now()); err != nil {
		t.Fatalf("setup: %v", err)
	}
}

// pool is a connection pool for cfg, as serve builds one from libpq's
// environment.
func pool(t *testing.T, cfg *pgx.ConnConfig) *pgxpool.Pool {
	t.Helper()
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig = cfg
	p, err := pgxpool.NewWithConfig(t.Context(), pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// writerPool logs in as query_log_writer, the role serve runs as.
func writerPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return pool(t, pgtest.Config(t, WriterRole, writerPassword, Database))
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// receiverServer serves the real handler over HTTP, the way the Collector
// reaches it, storing through db.
func receiverServer(t *testing.T, db TxBeginner) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(NewHandler(NewStore(db), discardLog()))
	t.Cleanup(srv.Close)
	return srv
}

// encoding is one way the Collector can send a request.
type encoding struct {
	name        string
	contentType string
	gzip        bool
}

var (
	protoGzip = encoding{"protobuf gzip", "application/x-protobuf", true}
	protoRaw  = encoding{"protobuf", "application/x-protobuf", false}
	jsonRaw   = encoding{"json", "application/json", false}
	jsonGzip  = encoding{"json gzip", "application/json", true}
)

func (e encoding) body(t *testing.T, req *collogspb.ExportLogsServiceRequest) []byte {
	t.Helper()
	marshal := proto.Marshal
	if e.contentType == "application/json" {
		marshal = protojson.Marshal
	}
	b, err := marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if e.gzip {
		return gzipped(t, b)
	}
	return b
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// reply is a response with its body read.
type reply struct {
	status int
	header http.Header
	body   []byte
}

// post sends body to url with the given headers.
func post(t *testing.T, method, url string, header map[string]string, body []byte) reply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply{resp.StatusCode, resp.Header, b}
}

// export posts req to the server as the Collector's otlp_http exporter
// would in encoding e.
func export(t *testing.T, srv *httptest.Server, e encoding, req *collogspb.ExportLogsServiceRequest) reply {
	t.Helper()
	h := map[string]string{"Content-Type": e.contentType}
	if e.gzip {
		h["Content-Encoding"] = "gzip"
	}
	return post(t, http.MethodPost, srv.URL+"/v1/logs", h, e.body(t, req))
}

// truncateRecords empties the store between cases, as the admin: no
// store role may.
func truncateRecords(t *testing.T) {
	t.Helper()
	if _, err := pgtest.AdminConn(t, Database).Exec(t.Context(), "TRUNCATE query_log.records"); err != nil {
		t.Fatal(err)
	}
}

// storedRows reads every row back as query_log_reader, the role the read
// path uses, oldest query first, with recorded_at checked and left out.
func storedRows(t *testing.T) []Row {
	t.Helper()
	r := pgtest.MustConnect(t, ReaderRole, readerPassword, Database)
	rows, err := r.Query(t.Context(), "SELECT recorded_at, "+strings.Join(insertColumns, ", ")+
		" FROM query_log.records ORDER BY started_at NULLS LAST, query_id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			t.Fatal(err)
		}
		if at, ok := vals[0].(time.Time); !ok || time.Since(at).Abs() > time.Minute {
			t.Errorf("recorded_at = %v, want the time of the insert", vals[0])
		}
		row := Row{}
		for i, name := range insertColumns {
			row[name] = normalize(t, vals[i+1])
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// asStored is the row as storedRows reads it back: every column present.
func asStored(t *testing.T, r Row) Row {
	t.Helper()
	out := Row{}
	for _, name := range insertColumns {
		out[name] = normalize(t, r[name])
	}
	return out
}

// normalize brings a Go value and the value pgx reads back to one form:
// times in UTC, arrays as []any, JSON through a round trip.
func normalize(t *testing.T, v any) any {
	t.Helper()
	switch x := v.(type) {
	case time.Time:
		return x.UTC()
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	case map[string]any:
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	return v
}

func requireStored(t *testing.T, want ...Row) {
	t.Helper()
	got := storedRows(t)
	expected := make([]Row, len(want))
	for i, r := range want {
		expected[i] = asStored(t, r)
	}
	if len(got) == 0 && len(expected) == 0 {
		return
	}
	if !reflect.DeepEqual(got, expected) {
		t.Errorf("stored rows:\n got %#v\nwant %#v", got, expected)
	}
}

// requireEmptyResponse checks a 200 carrying an empty
// ExportLogsServiceResponse in the request's encoding.
func requireEmptyResponse(t *testing.T, e encoding, r reply) {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("status %d, want 200: %s", r.status, r.body)
	}
	if ct := r.header.Get("Content-Type"); ct != e.contentType {
		t.Errorf("Content-Type %q, want %q", ct, e.contentType)
	}
	unmarshal := proto.Unmarshal
	if e.contentType == "application/json" {
		unmarshal = protojson.Unmarshal
	}
	var got collogspb.ExportLogsServiceResponse
	if err := unmarshal(r.body, &got); err != nil {
		t.Fatalf("response %q is not an ExportLogsServiceResponse: %v", r.body, err)
	}
	if !proto.Equal(&got, &collogspb.ExportLogsServiceResponse{}) {
		t.Errorf("response %v, want an empty one", &got)
	}
}

// requireRefused checks a non-200 status and that nothing was stored.
func requireRefused(t *testing.T, r reply, status int) {
	t.Helper()
	if r.status != status {
		t.Errorf("status %d, want %d: %s", r.status, status, r.body)
	}
	if n := countRecords(t); n != 0 {
		t.Errorf("%d rows stored by a refused request", n)
	}
}

func countRecords(t *testing.T) int {
	t.Helper()
	var n int
	if err := pgtest.AdminConn(t, Database).QueryRow(t.Context(), "SELECT count(*) FROM query_log.records").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A finished query and a failed one, exported by the Collector, are each a
// row in the query history that the read path sees with every column.
func TestReceiverStoresCollectorRecords(t *testing.T) {
	installStore(t)
	srv := receiverServer(t, writerPool(t))
	for _, e := range []encoding{protoGzip, protoRaw, jsonRaw, jsonGzip} {
		t.Run(e.name, func(t *testing.T) {
			truncateRecords(t)
			r := export(t, srv, e, request(selectRecord(), failedRecord()))
			requireEmptyResponse(t, e, r)
			requireStored(t, selectRow(), failedRow())
		})
	}

	t.Run("a NUL in the query text", func(t *testing.T) {
		truncateRecords(t)
		r := export(t, srv, protoGzip, requestWithQueryText("SELECT '\x00'"))
		requireEmptyResponse(t, protoGzip, r)
		want := selectRow()
		want["query_text"] = "SELECT '\uFFFD'"
		requireStored(t, want)
	})

	t.Run("json with a field this OTLP does not know", func(t *testing.T) {
		truncateRecords(t)
		r := post(t, http.MethodPost, srv.URL+"/v1/logs", map[string]string{"Content-Type": "application/json; charset=utf-8"},
			[]byte(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"severityText":"INFO","futureField":1}]}]}]}`))
		requireEmptyResponse(t, jsonRaw, r)
		requireStored(t, Row{"severity": "INFO", "tables_read_truncated": false,
			"attributes": map[string]any{"log": map[string]any{}, "resource": map[string]any{}}})
	})

	t.Run("a request with no records", func(t *testing.T) {
		truncateRecords(t)
		r := export(t, srv, protoGzip, &collogspb.ExportLogsServiceRequest{})
		requireEmptyResponse(t, protoGzip, r)
		requireStored(t)
	})
}

func TestReceiverRefusesBadRequests(t *testing.T) {
	installStore(t)
	srv := receiverServer(t, writerPool(t))
	valid := protoRaw.body(t, request(selectRecord()))
	bigText := strings.Repeat("a", MaxBodyBytes)
	bomb := protoGzip.body(t, requestWithQueryText(bigText))
	if len(bomb) > MaxBodyBytes/100 {
		t.Fatalf("the gzip body is %d bytes; it should be small on the wire", len(bomb))
	}
	for _, tc := range []struct {
		name   string
		method string
		header map[string]string
		body   []byte
		status int
	}{
		{"protobuf that does not decode", http.MethodPost, map[string]string{"Content-Type": "application/x-protobuf"}, []byte("\x0a\x05abc"), http.StatusBadRequest},
		{"json that does not decode", http.MethodPost, map[string]string{"Content-Type": "application/json"}, []byte(`{"resourceLogs": [`), http.StatusBadRequest},
		{"json of the wrong shape", http.MethodPost, map[string]string{"Content-Type": "application/json"}, []byte(`{"resourceLogs": "x"}`), http.StatusBadRequest},
		{"gzip that is not gzip", http.MethodPost, map[string]string{"Content-Type": "application/x-protobuf", "Content-Encoding": "gzip"}, valid, http.StatusBadRequest},
		{"gzip cut short", http.MethodPost, map[string]string{"Content-Type": "application/x-protobuf", "Content-Encoding": "gzip"}, gzipped(t, valid)[:20], http.StatusBadRequest},
		{"unknown content type", http.MethodPost, map[string]string{"Content-Type": "text/plain"}, valid, http.StatusUnsupportedMediaType},
		{"no content type", http.MethodPost, nil, valid, http.StatusUnsupportedMediaType},
		{"unknown content encoding", http.MethodPost, map[string]string{"Content-Type": "application/x-protobuf", "Content-Encoding": "br"}, valid, http.StatusUnsupportedMediaType},
		{"GET", http.MethodGet, nil, nil, http.StatusMethodNotAllowed},
		{"PUT", http.MethodPut, map[string]string{"Content-Type": "application/x-protobuf"}, valid, http.StatusMethodNotAllowed},
		{"over 32 MiB on the wire", http.MethodPost, map[string]string{"Content-Type": "application/x-protobuf"}, make([]byte, MaxBodyBytes+1), http.StatusRequestEntityTooLarge},
		{"over 32 MiB gunzipped", http.MethodPost, map[string]string{"Content-Type": "application/x-protobuf", "Content-Encoding": "gzip"}, bomb, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := post(t, tc.method, srv.URL+"/v1/logs", tc.header, tc.body)
			requireRefused(t, r, tc.status)
			if tc.status == http.StatusMethodNotAllowed && r.header.Get("Allow") != http.MethodPost {
				t.Errorf("Allow = %q, want POST", r.header.Get("Allow"))
			}
		})
	}
}

// requestWithQueryText is the successful SELECT's request with its query
// text replaced.
func requestWithQueryText(text string) *collogspb.ExportLogsServiceRequest {
	rec := selectRecord()
	rec.Attributes[1] = kv("db.query.text", str(text))
	return request(rec)
}

// closedPort is a local port nothing listens on.
func closedPort(t *testing.T) uint16 {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return uint16(port) //nolint:gosec // a TCP port always fits
}

// When Postgres cannot take the batch, the Collector is told to retry it
// later, and nothing is stored.
func TestReceiverAnswers503WhenPostgresRefuses(t *testing.T) {
	installStore(t)
	wrongPassword := pgtest.Config(t, WriterRole, "not-the-writer-password", Database)
	closed := pgtest.Config(t, WriterRole, writerPassword, Database)
	closed.Port = closedPort(t)
	for name, cfg := range map[string]*pgx.ConnConfig{
		"wrong writer password":  wrongPassword,
		"postgres not listening": closed,
	} {
		t.Run(name, func(t *testing.T) {
			srv := receiverServer(t, pool(t, cfg))
			r := export(t, srv, protoGzip, request(selectRecord(), failedRecord()))
			requireRefused(t, r, http.StatusServiceUnavailable)
			if s, err := strconv.Atoi(r.header.Get("Retry-After")); err != nil || s <= 0 {
				t.Errorf("Retry-After = %q, want a number of seconds", r.header.Get("Retry-After"))
			}
			if health := post(t, http.MethodGet, srv.URL+"/healthz", nil, nil); health.status != http.StatusOK {
				t.Errorf("GET /healthz = %d while Postgres refuses, want 200", health.status)
			}
		})
	}
}

// One row Postgres refuses fails the whole request: the rows before it in
// the same transaction are not stored either, and the Collector retries the
// batch.
func TestReceiverStoresABatchWhollyOrNotAtAll(t *testing.T) {
	installStore(t)
	admin := pgtest.AdminConn(t, Database)
	// No content the mapping produces makes Postgres refuse a row (NULs,
	// the one thing text refuses, are replaced), so the test has Postgres
	// refuse one by a constraint only this test adds.
	if _, err := admin.Exec(t.Context(), `ALTER TABLE query_log.records
  ADD CONSTRAINT refuse_marked CHECK (query_id IS DISTINCT FROM 'refuse-me')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pgtest.AdminConn(t, Database).Exec(context.WithoutCancel(t.Context()),
			"ALTER TABLE query_log.records DROP CONSTRAINT refuse_marked")
	})
	srv := receiverServer(t, writerPool(t))
	refused := selectRecord()
	refused.Attributes[4] = kv("trino.query.id", str("refuse-me"))
	r := export(t, srv, protoGzip, request(selectRecord(), refused, failedRecord()))
	requireRefused(t, r, http.StatusServiceUnavailable)

	// The same batch without the refused row goes through whole.
	r = export(t, srv, protoGzip, request(selectRecord(), failedRecord()))
	requireEmptyResponse(t, protoGzip, r)
	requireStored(t, selectRow(), failedRow())
}

// waitFor polls cond until it holds or ten seconds pass.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A batch in flight when the pod is told to stop is still committed and
// answered 200, while new connections are refused.
func TestServeFinishesInFlightRequestsOnShutdown(t *testing.T) {
	installStore(t)
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	served := make(chan error, 1)
	go func() { served <- Serve(ctx, ln, NewHandler(NewStore(writerPool(t)), discardLog()), 30*time.Second) }()

	// Hold the insert at the table lock, so the request is in flight.
	admin := pgtest.AdminConn(t, Database)
	lock, err := admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := lock.Exec(t.Context(), "LOCK TABLE query_log.records IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		status int
		err    error
	}
	answered := make(chan answer, 1)
	go func() {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+addr+"/v1/logs",
			bytes.NewReader(protoGzip.body(t, request(selectRecord()))))
		req.Header.Set("Content-Type", protoGzip.contentType)
		req.Header.Set("Content-Encoding", "gzip")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			answered <- answer{err: err}
			return
		}
		_ = resp.Body.Close()
		answered <- answer{status: resp.StatusCode}
	}()
	observer := pgtest.AdminConn(t, "postgres")
	waitFor(t, "the insert to wait on the lock", func() bool {
		var n int
		err := observer.QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity
WHERE usename = $1 AND wait_event_type = 'Lock'`, WriterRole).Scan(&n)
		return err == nil && n == 1
	})

	stop()
	waitFor(t, "the listener to close", func() bool {
		var d net.Dialer
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err == nil {
			_ = c.Close()
		}
		return err != nil
	})
	select {
	case err := <-served:
		t.Fatalf("Serve returned with a request in flight: %v", err)
	case a := <-answered:
		t.Fatalf("the request was answered before its insert could commit: %+v", a)
	default:
	}

	if err := lock.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-answered:
		if a.err != nil || a.status != http.StatusOK {
			t.Fatalf("in-flight request: status %d, error %v; want 200", a.status, a.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the in-flight request was never answered")
	}
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after its last request")
	}
	requireStored(t, selectRow())
}

func TestServeReturnsWhenTheListenerFails(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	err = Serve(t.Context(), ln, http.NotFoundHandler(), time.Second)
	if err == nil || !errors.Is(err, net.ErrClosed) {
		t.Errorf("Serve on a closed listener = %v, want net.ErrClosed", err)
	}
}

func TestErrorClass(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "timeout"},
		{context.Canceled, "canceled"},
		{&net.OpError{Op: "dial", Err: errors.New("refused")}, "network"},
		{errors.New("other"), "*errors.errorString"},
	} {
		if got := errorClass(tc.err); got != tc.want {
			t.Errorf("errorClass(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
	_, err := pgtest.Connect(t, WriterRole, "wrong", Database)
	if got := errorClass(err); got != "sqlstate 28P01" {
		t.Errorf("errorClass(a refused login) = %q, want its SQLSTATE", got)
	}
	closed := pgtest.Config(t, WriterRole, writerPassword, Database)
	closed.Port = closedPort(t)
	_, err = pgx.ConnectConfig(t.Context(), closed)
	if got := errorClass(err); got != "connect" {
		t.Errorf("errorClass(a refused connection) = %q, want connect", got)
	}
}
