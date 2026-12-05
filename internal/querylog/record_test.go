package querylog

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
)

func str(s string) *commonpb.AnyValue {
	return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: s}}
}

func i64(i int64) *commonpb.AnyValue {
	return &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: i}}
}

func boolean(b bool) *commonpb.AnyValue {
	return &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: b}}
}

func double(f float64) *commonpb.AnyValue {
	return &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: f}}
}

func array(vs ...*commonpb.AnyValue) *commonpb.AnyValue {
	return &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{ArrayValue: &commonpb.ArrayValue{Values: vs}}}
}

func strs(ss ...string) *commonpb.AnyValue {
	vs := make([]*commonpb.AnyValue, len(ss))
	for i, s := range ss {
		vs[i] = str(s)
	}
	return array(vs...)
}

func kv(k string, v *commonpb.AnyValue) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: v}
}

// request wraps log records the way the Collector's otlp_http exporter
// sends them: one resource (the Collector sets service.name), one scope.
func request(records ...*logspb.LogRecord) *collogspb.ExportLogsServiceRequest {
	return &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		Resource:  &resourcepb.Resource{Attributes: []*commonpb.KeyValue{kv("service.name", str("trino"))}},
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: records}},
	}}}
}

func unixNano(s string) uint64 {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return uint64(t.UnixNano()) //nolint:gosec // fixture times are after 1970
}

// selectRecord is what the Collector's transform/trino processor makes of
// a successful SELECT that read two tables, run through the gateway, which
// sets the trace token user.id is taken from.
func selectRecord() *logspb.LogRecord {
	return &logspb.LogRecord{
		TimeUnixNano:         unixNano("2026-11-29T10:15:31.456Z"),
		ObservedTimeUnixNano: unixNano("2026-11-29T10:15:31.501Z"),
		SeverityNumber:       logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
		SeverityText:         "INFO",
		Body:                 str(""),
		Attributes: []*commonpb.KeyValue{
			kv("db.system.name", str("trino")),
			kv("db.query.text", str("SELECT o.id, c.name FROM orders o JOIN customers c ON o.customer = c.id")),
			kv("db.operation.name", str("SELECT")),
			kv("db.namespace", str("iceberg.sales")),
			kv("trino.query.id", str("20261129_101530_00042_abcde")),
			kv("trino.query.state", str("FINISHED")),
			kv("trino.query.type", str("SELECT")),
			kv("user.name", str("alice@example.com")),
			kv("user.id", str("2f0c5c1e-alice")),
			kv("allodium.warehouse.id", str("wh-7f3a")),
			kv("trino.query.start_time", str("2026-11-29T10:15:30.123Z")),
			kv("trino.query.end_time", str("2026-11-29T10:15:31.456Z")),
			kv("db.response.returned_rows", i64(42)),
			kv("trino.query.output_bytes", i64(1337)),
			kv("trino.query.read_rows", i64(1000)),
			kv("trino.query.read_bytes", i64(65536)),
			kv("trino.query.written_rows", i64(0)),
			kv("trino.query.written_bytes", i64(0)),
			kv("trino.query.tables_read", strs("iceberg.sales.orders", "iceberg.sales.customers")),
		},
	}
}

func selectRow() Row {
	return Row{
		"db_system":             "trino",
		"query_text":            "SELECT o.id, c.name FROM orders o JOIN customers c ON o.customer = c.id",
		"operation":             "SELECT",
		"namespace":             "iceberg.sales",
		"query_id":              "20261129_101530_00042_abcde",
		"query_state":           "FINISHED",
		"query_type":            "SELECT",
		"user_name":             "alice@example.com",
		"user_id":               "2f0c5c1e-alice",
		"warehouse_id":          "wh-7f3a",
		"started_at":            time.Date(2026, 11, 29, 10, 15, 30, 123e6, time.UTC),
		"ended_at":              time.Date(2026, 11, 29, 10, 15, 31, 456e6, time.UTC),
		"returned_rows":         int64(42),
		"output_bytes":          int64(1337),
		"read_rows":             int64(1000),
		"read_bytes":            int64(65536),
		"written_rows":          int64(0),
		"written_bytes":         int64(0),
		"tables_read":           []string{"iceberg.sales.orders", "iceberg.sales.customers"},
		"tables_read_truncated": false,
		"severity":              "INFO",
		"attributes": map[string]any{
			"log":      map[string]any{},
			"resource": map[string]any{"service.name": "trino"},
		},
	}
}

// failedRecord is what the processor makes of a query Trino failed: an
// ERROR record with the failure's code, name and message, and no tables.
// It has no user.id, as an event Trino posts for a query without a trace
// token.
func failedRecord() *logspb.LogRecord {
	return &logspb.LogRecord{
		TimeUnixNano:         unixNano("2026-11-29T10:20:00.010Z"),
		ObservedTimeUnixNano: unixNano("2026-11-29T10:20:00.050Z"),
		SeverityNumber:       logspb.SeverityNumber_SEVERITY_NUMBER_ERROR,
		SeverityText:         "ERROR",
		Body:                 str(""),
		Attributes: []*commonpb.KeyValue{
			kv("db.system.name", str("trino")),
			kv("db.query.text", str("SELECT * FROM nope")),
			kv("db.operation.name", str("SELECT")),
			kv("db.namespace", str("iceberg.sales")),
			kv("trino.query.id", str("20261129_102000_00043_fghij")),
			kv("trino.query.state", str("FAILED")),
			kv("trino.query.type", str("SELECT")),
			kv("user.name", str("bob@example.com")),
			kv("allodium.warehouse.id", str("wh-7f3a")),
			kv("trino.query.start_time", str("2026-11-29T10:19:59.900Z")),
			kv("trino.query.end_time", str("2026-11-29T10:20:00.010Z")),
			kv("error.type", str("TABLE_NOT_FOUND")),
			kv("db.response.status_code", str("46")),
			kv("trino.error.message", str("line 1:15: Table 'iceberg.sales.nope' does not exist")),
			kv("db.response.returned_rows", i64(0)),
			kv("trino.query.output_bytes", i64(0)),
			kv("trino.query.read_rows", i64(0)),
			kv("trino.query.read_bytes", i64(0)),
			kv("trino.query.written_rows", i64(0)),
			kv("trino.query.written_bytes", i64(0)),
		},
	}
}

func failedRow() Row {
	return Row{
		"db_system":             "trino",
		"query_text":            "SELECT * FROM nope",
		"operation":             "SELECT",
		"namespace":             "iceberg.sales",
		"query_id":              "20261129_102000_00043_fghij",
		"query_state":           "FAILED",
		"query_type":            "SELECT",
		"user_name":             "bob@example.com",
		"warehouse_id":          "wh-7f3a",
		"started_at":            time.Date(2026, 11, 29, 10, 19, 59, 900e6, time.UTC),
		"ended_at":              time.Date(2026, 11, 29, 10, 20, 0, 10e6, time.UTC),
		"error_type":            "TABLE_NOT_FOUND",
		"status_code":           "46",
		"error_message":         "line 1:15: Table 'iceberg.sales.nope' does not exist",
		"returned_rows":         int64(0),
		"output_bytes":          int64(0),
		"read_rows":             int64(0),
		"read_bytes":            int64(0),
		"written_rows":          int64(0),
		"written_bytes":         int64(0),
		"tables_read_truncated": false,
		"severity":              "ERROR",
		"attributes": map[string]any{
			"log":      map[string]any{},
			"resource": map[string]any{"service.name": "trino"},
		},
	}
}

func requireRows(t *testing.T, got, want []Row) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rows:\n got %#v\nwant %#v", got, want)
	}
}

func TestRowsMapsCollectorRecords(t *testing.T) {
	requireRows(t, Rows(request(selectRecord(), failedRecord())), []Row{selectRow(), failedRow()})
}

// oneRow maps a single record carrying attrs, in a request with no resource
// attributes.
func oneRow(t *testing.T, attrs ...*commonpb.KeyValue) Row {
	t.Helper()
	rows := Rows(&collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{Attributes: attrs}}}},
	}}})
	if len(rows) != 1 {
		t.Fatalf("want one row, got %d", len(rows))
	}
	return rows[0]
}

func TestRowFromAttributes(t *testing.T) {
	for _, tc := range []struct {
		name string
		attr *commonpb.KeyValue
		// column is the column the attribute maps to and want its value;
		// a nil want means the column stays NULL and the attribute stays in
		// attributes.log as logged.
		column string
		want   any
		logged any
	}{
		{"text", kv("user.name", str("alice")), "user_name", "alice", nil},
		{"subject", kv("user.id", str("2f0c5c1e-alice")), "user_id", "2f0c5c1e-alice", nil},
		{"subject that is an int", kv("user.id", i64(7)), "user_id", nil, int64(7)},
		{"text that is an int", kv("trino.query.id", i64(7)), "query_id", nil, int64(7)},
		{"int", kv("trino.query.read_bytes", i64(-1)), "read_bytes", int64(-1), nil},
		{"int that is a string", kv("db.response.returned_rows", str("42")), "returned_rows", nil, "42"},
		{"int that is a double", kv("trino.query.read_rows", double(3)), "read_rows", nil, 3.0},
		{"time", kv("trino.query.start_time", str("2026-11-29T11:15:30.5+01:00")), "started_at", time.Date(2026, 11, 29, 10, 15, 30, 5e8, time.UTC), nil},
		{"time without fraction", kv("trino.query.end_time", str("2026-11-29T10:15:30Z")), "ended_at", time.Date(2026, 11, 29, 10, 15, 30, 0, time.UTC), nil},
		{"unparseable time", kv("trino.query.end_time", str("yesterday")), "ended_at", nil, "yesterday"},
		{"time without offset", kv("trino.query.start_time", str("2026-11-29 10:15:30")), "started_at", nil, "2026-11-29 10:15:30"},
		{"time that is an int", kv("trino.query.start_time", i64(1764411330)), "started_at", nil, int64(1764411330)},
		{"array", kv("trino.query.tables_written", strs("a.b.c")), "tables_written", []string{"a.b.c"}, nil},
		{"empty array", kv("trino.query.tables_read", array()), "tables_read", []string{}, nil},
		{"array with a non-string", kv("trino.query.tables_read", array(str("a.b.c"), i64(1))), "tables_read", nil, []any{"a.b.c", int64(1)}},
		{"array that is a string", kv("trino.query.tables_read", str("a.b.c")), "tables_read", nil, "a.b.c"},
		{"truncated", kv("trino.query.tables_read_truncated", boolean(true)), "tables_read_truncated", true, nil},
		{"unset value", kv("user.name", nil), "user_name", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := oneRow(t, tc.attr)
			if got := row[tc.column]; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s = %#v, want %#v", tc.column, got, tc.want)
			}
			logged, inLog := row["attributes"].(map[string]any)["log"].(map[string]any)[tc.attr.Key]
			if (tc.want == nil) != inLog || !reflect.DeepEqual(logged, tc.logged) {
				t.Errorf("attributes.log[%q] = %#v (present %v), want %#v present %v", tc.attr.Key, logged, inLog, tc.logged, tc.want == nil)
			}
		})
	}
}

func TestRowFromTruncatedDefaultsFalse(t *testing.T) {
	for name, row := range map[string]Row{
		"absent":         oneRow(t),
		"wrong type":     oneRow(t, kv("trino.query.tables_read_truncated", str("true"))),
		"explicit false": oneRow(t, kv("trino.query.tables_read_truncated", boolean(false))),
	} {
		if got := row["tables_read_truncated"]; got != false {
			t.Errorf("%s: tables_read_truncated = %#v, want false", name, got)
		}
	}
	logged := oneRow(t, kv("trino.query.tables_read_truncated", str("true")))["attributes"].(map[string]any)["log"]
	if !reflect.DeepEqual(logged, map[string]any{"trino.query.tables_read_truncated": "true"}) {
		t.Errorf("a wrong-typed flag is not kept in attributes.log: %#v", logged)
	}
}

func TestRowFromUnmappedAndResourceAttributes(t *testing.T) {
	req := request(&logspb.LogRecord{Attributes: []*commonpb.KeyValue{
		kv("user.name", str("alice")),
		kv("http.request.header.user-agent", strs("Trino/470")),
		kv("trino.query.retries", i64(2)),
	}})
	req.ResourceLogs[0].Resource.Attributes = append(req.ResourceLogs[0].Resource.Attributes,
		kv("k8s.pod.name", str("query-log-collector-0")),
		kv("ratio", double(0.5)),
		kv("nan", double(math.NaN())),
		kv("inf", double(math.Inf(-1))),
		kv("raw", &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: []byte{0xde, 0xad}}}),
		kv("nested", &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{
			Values: []*commonpb.KeyValue{kv("on", boolean(true)), kv("list", array(i64(1), str("two"), nil))},
		}}}),
		kv("empty", nil),
	)
	got := Rows(req)[0]["attributes"]
	want := map[string]any{
		"log": map[string]any{
			"http.request.header.user-agent": []any{"Trino/470"},
			"trino.query.retries":            int64(2),
		},
		"resource": map[string]any{
			"service.name": "trino",
			"k8s.pod.name": "query-log-collector-0",
			"ratio":        0.5,
			"nan":          "NaN",
			"inf":          "-Inf",
			"raw":          "3q0=",
			"nested":       map[string]any{"on": true, "list": []any{int64(1), "two", nil}},
			"empty":        nil,
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("attributes:\n got %#v\nwant %#v", got, want)
	}
}

func TestRowFromIgnoresBody(t *testing.T) {
	rec := selectRecord()
	rec.Body = str("plan and statistics: SELECT secret FROM vault")
	rows := Rows(request(rec))
	requireRows(t, rows, []Row{selectRow()})
	if strings.Contains(fmt.Sprint(rows), "vault") {
		t.Error("the body reached the row")
	}
}

func TestRowFromReplacesNUL(t *testing.T) {
	row := oneRow(t,
		kv("db.query.text", str("SELECT '\x00'")),
		kv("trino.query.tables_read", strs("a.b\x00.c")),
		kv("other\x00key", str("v\x00")),
	)
	if got := row["query_text"]; got != "SELECT '\uFFFD'" {
		t.Errorf("query_text = %q", got)
	}
	if got := row["tables_read"]; !reflect.DeepEqual(got, []string{"a.b\uFFFD.c"}) {
		t.Errorf("tables_read = %q", got)
	}
	if got := row["attributes"].(map[string]any)["log"]; !reflect.DeepEqual(got, map[string]any{"other\uFFFDkey": "v\uFFFD"}) {
		t.Errorf("attributes.log = %q", got)
	}
}

func TestRowsSeverityAndOrder(t *testing.T) {
	req := &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{
		{ScopeLogs: []*logspb.ScopeLogs{
			{LogRecords: []*logspb.LogRecord{{SeverityText: "INFO"}, {}}},
			{LogRecords: []*logspb.LogRecord{{SeverityText: "ERROR"}}},
		}},
		{ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{SeverityText: "WARN"}}}}},
		{},
	}}
	rows := Rows(req)
	var got []any
	for _, r := range rows {
		got = append(got, r["severity"])
	}
	if want := []any{"INFO", nil, "ERROR", "WARN"}; !reflect.DeepEqual(got, want) {
		t.Errorf("severities = %#v, want %#v", got, want)
	}
	if n := len(Rows(&collogspb.ExportLogsServiceRequest{})); n != 0 {
		t.Errorf("an empty request maps to %d rows", n)
	}
}
