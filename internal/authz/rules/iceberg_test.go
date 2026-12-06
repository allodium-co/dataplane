package rules

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// The expected Iceberg expressions are written out as the spec's JSON, with
// these helpers for the parts that repeat.

func ref(id int) string { return fmt.Sprintf(`{"type":"reference","id":%d}`, id) }

func lit(value string) string { return `{"type":"literal","value":` + value + `}` }

func bin(typ, left, right string) string {
	return `{"type":"` + typ + `","left":` + left + `,"right":` + right + `}`
}

func un(typ string, id int) string { return `{"type":"` + typ + `","child":` + ref(id) + `}` }

// guarded is a column test held to the rows where the column is not null.
func guarded(id int, test string) string { return bin("and", un("not-null", id), test) }

func cmpLit(typ string, id int, value string) string { return bin(typ, ref(id), lit(value)) }

// eu and big are two guarded tests, for the boolean connectives.
var (
	eu       = guarded(1, cmpLit("eq", 1, `"EU"`))
	notEU    = guarded(1, cmpLit("not-eq", 1, `"EU"`))
	big      = guarded(3, cmpLit("gt", 3, "5"))
	notBig   = guarded(3, cmpLit("lt-eq", 3, "5"))
	inEUUS   = `{"type":"in","child":` + ref(1) + `,"values":[` + lit(`"EU"`) + `,` + lit(`"US"`) + `]}`
	notInEU  = `{"type":"not-in","child":` + ref(1) + `,"values":[` + lit(`"EU"`) + `]}`
	between  = bin("and", cmpLit("gt-eq", 3, "1"), cmpLit("lt-eq", 3, "10"))
	outside  = bin("or", cmpLit("lt", 3, "1"), cmpLit("gt", 3, "10"))
	prefixEU = cmpLit("starts-with", 1, `"EU"`)
)

func TestIcebergRowFilter(t *testing.T) {
	cases := []struct {
		filter, want string
	}{
		{"region = 'EU'", eu},
		{"'EU' = region", eu},
		{"region <> 'EU'", notEU},
		{"region != 'EU'", notEU},
		{"NOT region = 'EU'", notEU},
		{"qty < 5", guarded(3, cmpLit("lt", 3, "5"))},
		{"qty <= 5", guarded(3, cmpLit("lt-eq", 3, "5"))},
		{"qty > 5", big},
		{"qty >= 5", guarded(3, cmpLit("gt-eq", 3, "5"))},
		{"5 < qty", big},
		{"5 >= qty", guarded(3, cmpLit("lt-eq", 3, "5"))},
		{"NOT qty < 5", guarded(3, cmpLit("gt-eq", 3, "5"))},
		{"NOT qty <= 5", big},
		{"NOT qty > 5", notBig},
		{"NOT qty >= 5", guarded(3, cmpLit("lt", 3, "5"))},
		{"region IN ('EU', 'US')", guarded(1, inEUUS)},
		{"region NOT IN ('EU')", guarded(1, notInEU)},
		{"NOT region IN ('EU')", guarded(1, notInEU)},
		{"qty BETWEEN 1 AND 10", guarded(3, between)},
		{"qty NOT BETWEEN 1 AND 10", guarded(3, outside)},
		{"region IS NULL", un("is-null", 1)},
		{"region IS NOT NULL", un("not-null", 1)},
		{"NOT region IS NULL", un("not-null", 1)},
		{"NOT region IS NOT NULL", un("is-null", 1)},
		{"region LIKE 'EU%'", guarded(1, prefixEU)},
		{"starts_with(region, 'EU')", guarded(1, prefixEU)},
		{"NOT region LIKE 'EU%'", guarded(1, cmpLit("not-starts-with", 1, `"EU"`))},
		{"region = 'EU' AND qty > 5", bin("and", eu, big)},
		{"region = 'EU' OR qty > 5", bin("or", eu, big)},
		{"NOT (region = 'EU' AND qty > 5)", bin("or", notEU, notBig)},
		{"NOT (region = 'EU' OR qty > 5)", bin("and", notEU, notBig)},
		{"NOT NOT region = 'EU'", eu},
		{"(region = 'EU')", eu},
		{"region = 'EU' AND qty > 5 AND region IS NULL", bin("and", bin("and", eu, big), un("is-null", 1))},
		{"region = 'EU' OR qty > 5 AND region IS NULL", bin("or", eu, bin("and", big, un("is-null", 1)))},
		{"score > 1.5", guarded(5, bin("and", un("not-nan", 5), cmpLit("gt", 5, "1.5")))},
		{"NOT score > 1.5", guarded(5, bin("or", un("is-nan", 5), cmpLit("lt-eq", 5, "1.5")))},
		{"score <> 1.5", guarded(5, bin("or", un("is-nan", 5), cmpLit("not-eq", 5, "1.5")))},
		{"ratio IN (0.25)", guarded(6, bin("and", un("not-nan", 6), `{"type":"in","child":`+ref(6)+`,"values":[`+lit("0.25")+`]}`))},
	}
	for _, tc := range cases {
		t.Run(tc.filter, func(t *testing.T) {
			label, got, err := Classify(rowFilter(tc.filter), testSchema)
			if err != nil || label != LabelPortable {
				t.Fatalf("Classify = %s, %v; want portable", label, err)
			}
			assertJSON(t, got, tc.want)
		})
	}
}

// assertJSON compares got, encoded, with the JSON want.
func assertJSON(t *testing.T, got any, want string) {
	t.Helper()
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var g, w any
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("bad want %s: %v", want, err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("got  %s\nwant %s", data, want)
	}
}

// Each literal fits its column's type or is a type mismatch, and is
// serialized as the spec's PrimitiveTypeValue for that type.
func TestIcebergLiteralTypes(t *testing.T) {
	cases := []struct {
		filter string
		id     int
		value  string // the serialized value; "" means a type mismatch
	}{
		{"region = 'EU'", 1, `"EU"`},
		{"region = 'O''Brien'", 1, `"O'Brien"`},
		{"region = 1", 1, ""},
		{"region = true", 1, ""},
		{"qty = 5", 3, "5"},
		{"qty = -5", 3, "-5"},
		{"qty = 2147483647", 3, "2147483647"},
		{"qty = 2147483648", 3, ""},
		{"qty = 1.5", 3, ""},
		{"qty = '5'", 3, ""},
		{"id = 9223372036854775807", 4, "9223372036854775807"},
		{"id = -9223372036854775808", 4, "-9223372036854775808"},
		{"id = 9223372036854775808", 4, ""},
		{"amount = 12.5", 2, `"12.50"`},
		{"amount = 12", 2, `"12.00"`},
		{"amount = 12.500", 2, `"12.50"`},
		{"amount = -0.10", 2, `"-0.10"`},
		{"amount = -0.00", 2, `"0.00"`},
		{"amount = .5", 2, `"0.50"`},
		{"amount = 12345678", 2, `"12345678.00"`},
		{"amount = 123456789", 2, ""},
		{"amount = 12.345", 2, ""},
		{"amount = '12'", 2, ""},
		{"active = TRUE", 7, "true"},
		{"active = false", 7, "false"},
		{"active = 1", 7, ""},
		{"day = DATE '2026-02-28'", 8, `"2026-02-28"`},
		{"day = DATE '2026-02-30'", 8, ""},
		{"day = DATE '2026-2-1'", 8, ""},
		{"day = '2026-02-28'", 8, ""},
		{"day = TIMESTAMP '2026-02-28'", 8, ""},
		{"ts = TIMESTAMP '2026-01-02 03:04:05.123'", 9, `"2026-01-02T03:04:05.123000"`},
		{"ts = TIMESTAMP '2026-01-02 03:04:05.123456000'", 9, `"2026-01-02T03:04:05.123456"`},
		{"ts = TIMESTAMP '2026-01-02'", 9, `"2026-01-02T00:00:00.000000"`},
		{"ts = TIMESTAMP '2026-01-02 03:04'", 9, `"2026-01-02T03:04:00.000000"`},
		{"ts = TIMESTAMP '2026-01-02 03:04:05.1234567'", 9, ""},
		{"ts = TIMESTAMP '2026-01-02 03:04:05 UTC'", 9, ""},
		{"ts = TIMESTAMP '2026-01-02 25:00:00'", 9, ""},
		{"ts = TIMESTAMP '2026-01-02T03:04:05'", 9, ""},
		{"ts = DATE '2026-01-02'", 9, ""},
		{"tstz = TIMESTAMP '2026-01-02 03:04:05 +02:00'", 10, `"2026-01-02T01:04:05.000000+00:00"`},
		{"tstz = TIMESTAMP '2026-01-02 03:04:05-01:30'", 10, `"2026-01-02T04:34:05.000000+00:00"`},
		{"tstz = TIMESTAMP '2026-01-02 03:04:05.5 UTC'", 10, `"2026-01-02T03:04:05.500000+00:00"`},
		{"tstz = TIMESTAMP '2026-01-02 UTC'", 10, `"2026-01-02T00:00:00.000000+00:00"`},
		{"tstz = TIMESTAMP '2026-01-02 03:04:05'", 10, ""},
		{"tstz = TIMESTAMP '2026-01-02 03:04:05 Europe/Stockholm'", 10, ""},
		{"tsns = TIMESTAMP '2026-01-02 03:04:05.123456789'", 14, `"2026-01-02T03:04:05.123456789"`},
		{"tsns = TIMESTAMP '2026-01-02 03:04:05.1234567891'", 14, ""},
		{"tstzns = TIMESTAMP '2026-01-02 03:04:05.1+00:00'", 15, `"2026-01-02T03:04:05.100000000+00:00"`},
		{"score = 1.5", 5, "1.5"},
		{"score = 2", 5, "2"},
		{"score = -0", 5, "0"},
		{"score = 'x'", 5, ""},
		{"ratio = 0.25", 6, "0.25"},
		{"blob = 'x'", 16, ""},
		{"uid = 'x'", 17, ""},
		{"at = 'x'", 20, ""},
		{"hash = 'x'", 22, ""},
	}
	for _, tc := range cases {
		t.Run(tc.filter, func(t *testing.T) {
			_, got, err := Classify(rowFilter(tc.filter), testSchema)
			if tc.value == "" {
				if CodeOf(err) != CodeTypeMismatch {
					t.Fatalf("Classify = %v, want %s", err, CodeTypeMismatch)
				}
				return
			}
			if err != nil {
				t.Fatalf("Classify = %v", err)
			}
			test := cmpLit("eq", tc.id, tc.value)
			if tc.id == 5 || tc.id == 6 {
				test = bin("and", un("not-nan", tc.id), test)
			}
			assertJSON(t, got, guarded(tc.id, test))
		})
	}
}

// The tests other than comparisons are type-checked too.
func TestIcebergTypeCheckOtherTests(t *testing.T) {
	cases := []struct {
		filter string
		code   Code
	}{
		{"qty LIKE '1%'", CodeTypeMismatch},
		{"starts_with(qty, '1')", CodeTypeMismatch},
		{"region IN ('EU', 1)", CodeTypeMismatch},
		{"qty BETWEEN 1 AND 'x'", CodeTypeMismatch},
		{"payload IS NULL", CodeTypeMismatch},
		{"tags IS NOT NULL", CodeTypeMismatch},
		{"doc IS NULL", CodeTypeMismatch},
		{"payload = 'x'", CodeTypeMismatch},
		{"nosuch IN ('a')", CodeUnknownColumn},
		{"region = 'EU' OR nosuch LIKE 'a%'", CodeUnknownColumn},
		{"nosuch = 1 AND region = 'EU'", CodeUnknownColumn},
		{"score > 1" + strings.Repeat("0", 400), CodeTypeMismatch},
		{"amount = 1", ""},
	}
	for _, tc := range cases {
		t.Run(tc.filter, func(t *testing.T) {
			_, _, err := Classify(rowFilter(tc.filter), testSchema)
			if CodeOf(err) != tc.code {
				t.Fatalf("Classify = %v, want code %q", err, tc.code)
			}
		})
	}
}

// A decimal column whose type does not parse takes no literal.
func TestIcebergMalformedDecimalType(t *testing.T) {
	s := Schema{Fields: []Field{{ID: 1, Name: "d", Type: "decimal(x)"}}}
	if _, _, err := Classify(rowFilter("d = 1"), s); CodeOf(err) != CodeTypeMismatch {
		t.Fatalf("Classify = %v, want %s", err, CodeTypeMismatch)
	}
}

func columnMask(column string, m Mask) Rule {
	return Rule{
		Catalog: "acme", Namespace: []string{"sales"}, Table: "orders",
		Kind: KindColumnMask, Column: column, Mask: m,
	}
}

// Each standard mask converts to the spec's column action on the columns
// its "Applicable to" lists, and is a type mismatch on the others.
func TestIcebergStandardMasks(t *testing.T) {
	cases := []struct {
		action, column string
		id             int // 0 means a type mismatch
	}{
		{"mask-alphanum", "region", 1},
		{"mask-alphanum", "qty", 0},
		{"mask-to-fixed-value", "amount", 2},
		{"mask-to-fixed-value", "payload", 12},
		{"mask-to-fixed-value", "hash", 22},
		{"mask-to-fixed-value", "at", 20},
		{"replace-with-null", "region", 1},
		{"replace-with-null", "email", 0},
		{"show-first-4", "region", 1},
		{"show-first-4", "id", 0},
		{"show-last-4", "Mixed Case", 19},
		{"show-last-4", "day", 0},
		{"truncate-to-year", "day", 8},
		{"truncate-to-year", "tstzns", 15},
		{"truncate-to-year", "region", 0},
		{"truncate-to-month", "ts", 9},
		{"truncate-to-month", "at", 0},
		{"sha-256-global", "id", 4},
		{"sha-256-global", "blob", 16},
		{"sha-256-global", "score", 0},
		{"sha-256-query-local", "qty", 3},
		{"sha-256-query-local", "uid", 0},
	}
	for _, tc := range cases {
		t.Run(tc.action+" on "+tc.column, func(t *testing.T) {
			label, got, err := Classify(columnMask(tc.column, Mask{Standard: tc.action}), testSchema)
			if tc.id == 0 {
				if CodeOf(err) != CodeTypeMismatch {
					t.Fatalf("Classify = %v, want %s", err, CodeTypeMismatch)
				}
				return
			}
			if err != nil || label != LabelPortable {
				t.Fatalf("Classify = %s, %v; want portable", label, err)
			}
			assertJSON(t, got, fmt.Sprintf(`{"action":%q,"field-id":%d}`, tc.action, tc.id))
		})
	}
}

// mask-to-fixed-value has no value for a type the spec does not list.
func TestIcebergFixedValueUnlistedType(t *testing.T) {
	s := Schema{Fields: []Field{{ID: 1, Name: "g", Type: "geometry(srid:4326)"}}}
	if _, _, err := Classify(columnMask("g", Mask{Standard: "mask-to-fixed-value"}), s); CodeOf(err) != CodeTypeMismatch {
		t.Fatalf("Classify = %v, want %s", err, CodeTypeMismatch)
	}
}

func TestClassifyMasks(t *testing.T) {
	cases := []struct {
		name   string
		rule   Rule
		label  Label
		code   Code
		hasIce bool
	}{
		{"expression mask", columnMask("email", Mask{Expression: "regexp_replace(email, '.+@', '***@')"}), LabelTrinoEvaluated, "", false},
		{"expression mask column ignoring case", columnMask("EMAIL", Mask{Expression: "NULL"}), LabelTrinoEvaluated, "", false},
		{"expression mask on an unknown column", columnMask("nosuch", Mask{Expression: "NULL"}), "", CodeUnknownColumn, false},
		{"standard mask on an unknown column", columnMask("nosuch", Mask{Standard: "replace-with-null"}), "", CodeUnknownColumn, false},
		{"standard mask column ignoring case", columnMask("Region", Mask{Standard: "show-last-4"}), LabelPortable, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			label, ice, err := Classify(tc.rule, testSchema)
			if CodeOf(err) != tc.code || label != tc.label || (ice != nil) != tc.hasIce {
				t.Fatalf("Classify = %s, %v, %v; want %q, iceberg %v, code %q", label, ice, err, tc.label, tc.hasIce, tc.code)
			}
		})
	}
}
