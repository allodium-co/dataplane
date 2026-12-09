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
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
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

// withAttribute is a copy of rec with attribute key set to v, or removed
// when v is nil.
func withAttribute(rec *logspb.LogRecord, key string, v *commonpb.AnyValue) *logspb.LogRecord {
	out, _ := proto.Clone(rec).(*logspb.LogRecord)
	attrs := out.Attributes[:0]
	for _, a := range out.Attributes {
		if a.Key != key {
			attrs = append(attrs, a)
		}
	}
	if v != nil {
		attrs = append(attrs, kv(key, v))
	}
	out.Attributes = attrs
	return out
}

// storedKey is how storedKeys prints a row: query_id/warehouse_id/query_text,
// NULL as "-".
func storedKey(queryID, warehouseID, queryText string) string {
	return queryID + "/" + warehouseID + "/" + queryText
}

// storedKeys lists every stored row's storedKey, sorted, read as the admin.
func storedKeys(t *testing.T) []string {
	t.Helper()
	keys, err := queryStrings(t.Context(), pgtest.AdminConn(t, Database), `SELECT
  concat_ws('/', coalesce(query_id, '-'), coalesce(warehouse_id, '-'), coalesce(query_text, '-'))
FROM query_log.records ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func requireKeys(t *testing.T, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := storedKeys(t); !slices.Equal(got, want) {
		t.Errorf("stored rows:\n got %q\nwant %q", got, want)
	}
}

// The Collector delivers at least once: Trino's event listener posts an
// event again after a timeout, and the Collector replays its disk queue
// after a restart, so the service is sent records it already stored. The
// query history still holds one row per query, and every delivery is
// answered as a success, so the Collector drops the batch from its queue.
func TestReceiverStoresARedeliveredQueryOnce(t *testing.T) {
	installStore(t)
	srv := receiverServer(t, writerPool(t))
	exportTwice := func(t *testing.T, req *collogspb.ExportLogsServiceRequest) {
		t.Helper()
		for range 2 {
			requireEmptyResponse(t, protoGzip, export(t, srv, protoGzip, req))
		}
	}
	text := selectRow()["query_text"].(string)

	t.Run("a batch sent again", func(t *testing.T) {
		truncateRecords(t)
		exportTwice(t, request(selectRecord(), failedRecord()))
		requireStored(t, selectRow(), failedRow())
	})

	t.Run("a query sent again beside a new one", func(t *testing.T) {
		truncateRecords(t)
		requireEmptyResponse(t, protoGzip, export(t, srv, protoGzip, request(selectRecord())))
		requireEmptyResponse(t, protoGzip, export(t, srv, protoGzip, request(selectRecord(), failedRecord())))
		requireStored(t, selectRow(), failedRow())
	})

	t.Run("a query twice in one batch", func(t *testing.T) {
		truncateRecords(t)
		requireEmptyResponse(t, protoGzip, export(t, srv, protoGzip, request(selectRecord(), selectRecord())))
		requireStored(t, selectRow())
	})

	t.Run("records without a query id are all kept", func(t *testing.T) {
		truncateRecords(t)
		noID := withAttribute(selectRecord(), "trino.query.id", nil)
		other := withAttribute(noID, "db.query.text", str("SELECT 2"))
		exportTwice(t, request(noID, noID, other))
		requireKeys(t,
			storedKey("-", "wh-7f3a", text), storedKey("-", "wh-7f3a", text),
			storedKey("-", "wh-7f3a", text), storedKey("-", "wh-7f3a", text),
			storedKey("-", "wh-7f3a", "SELECT 2"), storedKey("-", "wh-7f3a", "SELECT 2"))
	})

	t.Run("the same query id from another warehouse is kept", func(t *testing.T) {
		truncateRecords(t)
		elsewhere := withAttribute(selectRecord(), "allodium.warehouse.id", str("wh-other"))
		nowhere := withAttribute(selectRecord(), "allodium.warehouse.id", nil)
		exportTwice(t, request(selectRecord(), elsewhere, nowhere))
		id := selectRow()["query_id"].(string)
		requireKeys(t, storedKey(id, "wh-7f3a", text), storedKey(id, "wh-other", text), storedKey(id, "-", text))
	})
}

// Only the same event is skipped, not another record under its query ID:
// a writer that stores a row first under a predicted query ID cannot
// suppress the real record without its exact content.
func TestReceiverKeepsARealRecordBesideAForgedOne(t *testing.T) {
	installStore(t)
	srv := receiverServer(t, writerPool(t))
	row := selectRow()
	id, warehouse, text := row["query_id"].(string), row["warehouse_id"].(string), row["query_text"].(string)

	t.Run("a row planted under the query's ID", func(t *testing.T) {
		truncateRecords(t)
		w := pgtest.MustConnect(t, WriterRole, writerPassword, Database)
		if _, err := w.Exec(t.Context(), `INSERT INTO query_log.records
  (query_id, warehouse_id, user_name, query_state, started_at, query_text, ended_at)
  VALUES ($1, $2, $3, $4, $5, 'SELECT forged', $6)`,
			id, warehouse, row["user_name"], row["query_state"], row["started_at"],
			row["ended_at"].(time.Time).Add(time.Millisecond)); err != nil {
			t.Fatalf("forge: %v", err)
		}
		requireEmptyResponse(t, protoGzip, export(t, srv, protoGzip, request(selectRecord())))
		requireKeys(t, storedKey(id, warehouse, "SELECT forged"), storedKey(id, warehouse, text))
	})

	t.Run("the same query under another subject", func(t *testing.T) {
		truncateRecords(t)
		other := withAttribute(selectRecord(), "user.id", str("another-subject"))
		requireEmptyResponse(t, protoGzip, export(t, srv, protoGzip, request(other)))
		requireEmptyResponse(t, protoGzip, export(t, srv, protoGzip, request(selectRecord())))
		requireKeys(t, storedKey(id, warehouse, text), storedKey(id, warehouse, text))
	})

	t.Run("the same query with another end time", func(t *testing.T) {
		truncateRecords(t)
		later := withAttribute(selectRecord(), "trino.query.end_time", str("2026-11-29T10:15:31.457Z"))
		requireEmptyResponse(t, protoGzip, export(t, srv, protoGzip, request(selectRecord())))
		requireEmptyResponse(t, protoGzip, export(t, srv, protoGzip, request(later)))
		requireKeys(t, storedKey(id, warehouse, text), storedKey(id, warehouse, text))
	})
}

// A delivery is recognised as one even when the first copy is in an
// earlier month's partition, as when the Collector replays its queue
// across a month boundary.
func TestReceiverSkipsAQueryStoredInAnotherPartition(t *testing.T) {
	installStore(t)
	ctx := t.Context()
	lastMonth := monthStart(time.Now()).AddDate(0, -1, 0).Add(time.Hour)
	maintainer := pgtest.MustConnect(t, MaintainerRole, maintainerPassword, Database)
	if _, err := Maintain(ctx, maintainer, DefaultRetentionMonths, lastMonth); err != nil {
		t.Fatalf("create last month's partition: %v", err)
	}
	// The first copy, the whole record as the service stores it, but last
	// month. The service never sets recorded_at, so the maintainer writes it.
	params := make([]string, len(insertColumns))
	for i := range params {
		params[i] = "$" + strconv.Itoa(i+2)
	}
	if _, err := maintainer.Exec(ctx, "INSERT INTO query_log.records (recorded_at, "+strings.Join(insertColumns, ", ")+
		") VALUES ($1, "+strings.Join(params, ", ")+")", append([]any{lastMonth}, selectRow().args()...)...); err != nil {
		t.Fatal(err)
	}

	srv := receiverServer(t, writerPool(t))
	requireEmptyResponse(t, protoGzip, export(t, srv, protoGzip, request(selectRecord())))
	want := map[string]int{PartitionName(lastMonth): 1}
	if got := rowCounts(t, pgtest.AdminConn(t, Database)); !reflect.DeepEqual(got, want) {
		t.Errorf("rows by partition %v, want %v", got, want)
	}
}

// Two deliveries of one query in flight at once, as when the Collector
// gives up on a request whose insert is still running and sends the batch
// again, store one row: the second waits for the first to commit, then
// sees its row.
func TestStoreSkipsAQueryDeliveredTwiceAtOnce(t *testing.T) {
	installStore(t)
	ctx := t.Context()
	args := selectRow().args()
	first := pgtest.MustConnect(t, WriterRole, writerPassword, Database)
	second := pgtest.MustConnect(t, WriterRole, writerPassword, Database)
	tx1, err := first.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx1.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx1.Exec(ctx, insertSQL, args...); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	tx2, err := second.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx2.Rollback(context.WithoutCancel(ctx)) }()
	inserted := make(chan error, 1)
	go func() {
		_, err := tx2.Exec(ctx, insertSQL, args...)
		inserted <- err
	}()

	// The second insert either waits on a lock the first transaction holds
	// or, if nothing makes it wait, finishes at once and stores a second
	// row; either way the commits below tell which.
	observer := pgtest.AdminConn(t, "postgres")
	var secondErr error
	finished := false
	waitFor(t, "the second insert to wait or finish", func() bool {
		select {
		case secondErr = <-inserted:
			finished = true
			return true
		default:
		}
		var n int
		err := observer.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
WHERE usename = $1 AND wait_event_type = 'Lock'`, WriterRole).Scan(&n)
		return err == nil && n == 1
	})
	if err := tx1.Commit(ctx); err != nil {
		t.Fatalf("first commit: %v", err)
	}
	if !finished {
		select {
		case secondErr = <-inserted:
		case <-time.After(10 * time.Second):
			t.Fatal("the second insert never finished after the first committed")
		}
	}
	if secondErr != nil {
		t.Fatalf("second insert: %v", secondErr)
	}
	if err := tx2.Commit(ctx); err != nil {
		t.Fatalf("second commit: %v", err)
	}
	requireStored(t, selectRow())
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
	return uint16(port) //nolint:gosec // G115: a TCP port always fits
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
