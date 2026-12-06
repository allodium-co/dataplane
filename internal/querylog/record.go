package querylog

import (
	"encoding/base64"
	"math"
	"strconv"
	"strings"
	"time"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
)

// Row is one query_log.records row, keyed by column name. A column that is
// missing is stored as NULL, or as its default for a NOT NULL column.
// recorded_at is never in it: the database sets it, so a record the
// Collector replays late lands in a partition that exists.
type Row map[string]any

// Attributes keys: the record's own attributes that no column took, and its
// resource's attributes.
const (
	attributesLog      = "log"
	attributesResource = "resource"
)

// column maps one log attribute to one column. parse returns the column's
// value, or false when the attribute has a type the column cannot hold;
// the attribute then stays in attributes.log and the column stays NULL.
type column struct {
	name  string
	attr  string
	parse func(*commonpb.AnyValue) (any, bool)
}

// columns are the attribute-backed columns, in the order the Collector's
// transform/trino processor sets their attributes.
var columns = []column{
	{"db_system", "db.system.name", parseText},
	{"query_text", "db.query.text", parseText},
	{"operation", "db.operation.name", parseText},
	{"namespace", "db.namespace", parseText},
	{"query_id", "trino.query.id", parseText},
	{"query_state", "trino.query.state", parseText},
	{"query_type", "trino.query.type", parseText},
	{"user_name", "user.name", parseText},
	{"user_id", "user.id", parseText},
	{"warehouse_id", "allodium.warehouse.id", parseText},
	{"started_at", "trino.query.start_time", parseTime},
	{"ended_at", "trino.query.end_time", parseTime},
	{"error_type", "error.type", parseText},
	{"status_code", "db.response.status_code", parseText},
	{"error_message", "trino.error.message", parseText},
	{"returned_rows", "db.response.returned_rows", parseInt},
	{"output_bytes", "trino.query.output_bytes", parseInt},
	{"read_rows", "trino.query.read_rows", parseInt},
	{"read_bytes", "trino.query.read_bytes", parseInt},
	{"written_rows", "trino.query.written_rows", parseInt},
	{"written_bytes", "trino.query.written_bytes", parseInt},
	{"tables_written", "trino.query.tables_written", parseStrings},
	{"tables_read", "trino.query.tables_read", parseStrings},
	{"tables_read_truncated", "trino.query.tables_read_truncated", parseBool},
}

// columnsByAttr finds a log attribute's column.
var columnsByAttr = func() map[string]column {
	m := make(map[string]column, len(columns))
	for _, c := range columns {
		m[c.attr] = c
	}
	return m
}()

// Rows maps every log record in an export request to one row, in request
// order.
func Rows(req *collogspb.ExportLogsServiceRequest) []Row {
	var rows []Row
	for _, rl := range req.GetResourceLogs() {
		resource := jsonAttributes(rl.GetResource().GetAttributes())
		for _, sl := range rl.GetScopeLogs() {
			for _, lr := range sl.GetLogRecords() {
				rows = append(rows, rowFrom(lr, resource))
			}
		}
	}
	return rows
}

// rowFrom maps one log record. Its body is never read: the Collector empties
// it, and anything left in it is not part of the record.
func rowFrom(lr *logspb.LogRecord, resource map[string]any) Row {
	unmapped := map[string]any{}
	row := Row{"tables_read_truncated": false}
	for _, kv := range lr.GetAttributes() {
		if c, ok := columnsByAttr[kv.GetKey()]; ok {
			if v, ok := c.parse(kv.GetValue()); ok {
				row[c.name] = v
				delete(unmapped, kv.GetKey())
				continue
			}
		}
		unmapped[clean(kv.GetKey())] = jsonValue(kv.GetValue())
	}
	if s := lr.GetSeverityText(); s != "" {
		row["severity"] = clean(s)
	}
	row["attributes"] = map[string]any{attributesLog: unmapped, attributesResource: resource}
	return row
}

func parseText(v *commonpb.AnyValue) (any, bool) {
	s, ok := v.GetValue().(*commonpb.AnyValue_StringValue)
	if !ok {
		return nil, false
	}
	return clean(s.StringValue), true
}

func parseInt(v *commonpb.AnyValue) (any, bool) {
	i, ok := v.GetValue().(*commonpb.AnyValue_IntValue)
	if !ok {
		return nil, false
	}
	return i.IntValue, true
}

func parseBool(v *commonpb.AnyValue) (any, bool) {
	b, ok := v.GetValue().(*commonpb.AnyValue_BoolValue)
	if !ok {
		return nil, false
	}
	return b.BoolValue, true
}

// parseTime reads an ISO-8601 instant with an offset, the way Trino writes
// createTime and endTime.
func parseTime(v *commonpb.AnyValue) (any, bool) {
	s, ok := v.GetValue().(*commonpb.AnyValue_StringValue)
	if !ok {
		return nil, false
	}
	t, err := time.Parse(time.RFC3339Nano, s.StringValue)
	if err != nil {
		return nil, false
	}
	return t.UTC(), true
}

// parseStrings reads an array whose elements are all strings. An empty
// array is an empty text[], not NULL.
func parseStrings(v *commonpb.AnyValue) (any, bool) {
	a, ok := v.GetValue().(*commonpb.AnyValue_ArrayValue)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(a.ArrayValue.GetValues()))
	for _, e := range a.ArrayValue.GetValues() {
		s, ok := e.GetValue().(*commonpb.AnyValue_StringValue)
		if !ok {
			return nil, false
		}
		out = append(out, clean(s.StringValue))
	}
	return out, true
}

// jsonAttributes turns attributes into a JSON object's members.
func jsonAttributes(kvs []*commonpb.KeyValue) map[string]any {
	m := make(map[string]any, len(kvs))
	for _, kv := range kvs {
		m[clean(kv.GetKey())] = jsonValue(kv.GetValue())
	}
	return m
}

// jsonValue turns an attribute value into one JSON can carry: bytes as
// base64, a NaN or infinite double as its name, an unset value as null.
func jsonValue(v *commonpb.AnyValue) any {
	switch x := v.GetValue().(type) {
	case *commonpb.AnyValue_DoubleValue:
		return jsonDouble(x.DoubleValue)
	case *commonpb.AnyValue_BytesValue:
		return base64.StdEncoding.EncodeToString(x.BytesValue)
	case *commonpb.AnyValue_ArrayValue:
		return jsonArray(x.ArrayValue.GetValues())
	case *commonpb.AnyValue_KvlistValue:
		return jsonAttributes(x.KvlistValue.GetValues())
	}
	return jsonScalar(v)
}

// jsonScalar is jsonValue for strings, integers, booleans and unset values.
func jsonScalar(v *commonpb.AnyValue) any {
	switch x := v.GetValue().(type) {
	case *commonpb.AnyValue_StringValue:
		return clean(x.StringValue)
	case *commonpb.AnyValue_IntValue:
		return x.IntValue
	case *commonpb.AnyValue_BoolValue:
		return x.BoolValue
	}
	return nil
}

func jsonDouble(f float64) any {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return strconv.FormatFloat(f, 'g', -1, 64)
	}
	return f
}

func jsonArray(vs []*commonpb.AnyValue) []any {
	out := make([]any, len(vs))
	for i, e := range vs {
		out[i] = jsonValue(e)
	}
	return out
}

// clean replaces NUL characters, which Postgres refuses in text and jsonb,
// with U+FFFD. One NUL in a query's text would otherwise fail its batch on
// every retry, and the Collector, which retries a failed batch forever,
// would never deliver another record.
func clean(s string) string {
	return strings.ReplaceAll(s, "\x00", "\uFFFD")
}
