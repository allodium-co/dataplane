package rules

import (
	"strings"
	"testing"
)

// testSchema has one top-level field of each type the tests need.
var testSchema = Schema{Fields: []Field{
	{ID: 1, Name: "region", Type: "string"},
	{ID: 2, Name: "amount", Type: "decimal(10,2)"},
	{ID: 3, Name: "qty", Type: "int"},
	{ID: 4, Name: "id", Type: "long"},
	{ID: 5, Name: "score", Type: "double"},
	{ID: 6, Name: "ratio", Type: "float"},
	{ID: 7, Name: "active", Type: "boolean"},
	{ID: 8, Name: "day", Type: "date"},
	{ID: 9, Name: "ts", Type: "timestamp"},
	{ID: 10, Name: "tstz", Type: "timestamptz"},
	{ID: 11, Name: "email", Type: "string", Required: true},
	{ID: 12, Name: "payload", Type: "struct"},
	{ID: 14, Name: "tsns", Type: "timestamp_ns"},
	{ID: 15, Name: "tstzns", Type: "timestamptz_ns"},
	{ID: 16, Name: "blob", Type: "binary"},
	{ID: 17, Name: "uid", Type: "uuid"},
	{ID: 18, Name: "tags", Type: "list"},
	{ID: 19, Name: "Mixed Case", Type: "string"},
	{ID: 20, Name: "at", Type: "time"},
	{ID: 21, Name: "doc", Type: "variant"},
	{ID: 22, Name: "hash", Type: "fixed[16]"},
	{ID: 23, Name: "date", Type: "date"},
}}

func rowFilter(filter string) Rule {
	return Rule{
		Catalog: "acme", Namespace: []string{"sales"}, Table: "orders",
		Kind: KindRowFilter, AllReaders: true, Filter: filter,
	}
}

func classifyFilterLabel(t *testing.T, filter string) Label {
	t.Helper()
	label, _, err := Classify(rowFilter(filter), testSchema)
	if err != nil {
		t.Fatalf("Classify(%q) = %v", filter, err)
	}
	return label
}

func TestClassifyPortableFilters(t *testing.T) {
	for _, filter := range []string{
		"region = 'EU'",
		"'EU' = region",
		"region <> 'EU'",
		"region != 'EU'",
		"qty < 5", "qty <= 5", "qty > 5", "qty >= 5", "5 > qty",
		"qty = -5",
		"-5 < qty",
		"amount = 12.5",
		"amount > .5",
		"active = true",
		"active = FALSE",
		"day = DATE '2026-01-01'",
		"date = DATE '2026-01-01'",
		"ts >= TIMESTAMP '2026-01-01 10:00:00'",
		"region IN ('EU', 'US')",
		"region NOT IN ('EU')",
		"qty BETWEEN 1 AND 10",
		"qty NOT BETWEEN 1 AND 10",
		"region IS NULL",
		"region IS NOT NULL",
		"region LIKE 'EU%'",
		"region LIKE '%'",
		"starts_with(region, 'EU')",
		"STARTS_WITH(region, 'EU')",
		"region = 'EU' AND qty > 1 OR NOT active = false",
		"((region = 'EU'))",
		"NOT (region = 'a' OR region = 'b')",
		`"region" = 'EU'`,
		`"Mixed Case" = 'x'`,
		"REGION = 'EU'",
		"region = 'EU' and qty between 1 and 2 and active = true",
		"qty BETWEEN 1 AND 2 AND region = 'EU'",
		"blob IS NULL",
	} {
		t.Run(filter, func(t *testing.T) {
			if got := classifyFilterLabel(t, filter); got != LabelPortable {
				t.Fatalf("label = %s, want %s", got, LabelPortable)
			}
		})
	}
}

func TestClassifyTrinoEvaluatedFilters(t *testing.T) {
	for _, filter := range []string{
		"EXISTS (SELECT 1 FROM entitlements e WHERE e.region = orders.region AND e.user_email = current_user)",
		"region = current_user",
		"current_user = 'alice'",
		"email = CURRENT_USER",
		"lower(region) = 'eu'",
		"regexp_like(region, '^E')",
		"region = 'EU' AND regexp_like(region, '^E')",
		"qty + 1 > 5",
		"qty > id",
		"CASE WHEN qty > 1 THEN true ELSE false END",
		"CAST(qty AS varchar) = '1'",
		"region LIKE '%EU'",
		"region LIKE 'E_%'",
		"region LIKE 'E%U%'",
		"region LIKE 'EU'",
		"region LIKE 'EU%' ESCAPE '!'",
		"region NOT LIKE 'EU%'",
		"region = U&'EU'",
		"blob = X'00'",
		"t.region = 'EU'",
		"qty = 1e3",
		"qty = 1_000",
		"qty = 0x10",
		"qty = - - 1",
		"region = NULL",
		"active",
		"true",
		"(region) = 'EU'",
		"'a' = 'b'",
		"region IN ('EU', current_user)",
		"region IN ()",
		"region IN 'EU'",
		"qty BETWEEN 1 AND id",
		"qty BETWEEN 1 OR 2",
		"starts_with(region, 'EU', 'x')",
		"starts_with(region, prefix)",
		"starts_with('EU', region)",
		"region IS 'EU'",
		"region NOT 'EU'",
		"nosuch = lower('x')",
		"region = 'EU' AND",
		"region = DATE",
		"date = 'x' || 'y'",
		"region IN ('EU'",
		"(region = 'EU'",
	} {
		t.Run(filter, func(t *testing.T) {
			if err := Lex(filter); err != nil {
				return // the unbalanced ones are the lexer's; see TestLexRefuses
			}
			if got := classifyFilterLabel(t, filter); got != LabelTrinoEvaluated {
				t.Fatalf("label = %s, want %s", got, LabelTrinoEvaluated)
			}
		})
	}
}

// A Trino-evaluated filter has no Iceberg form, and its columns are left to
// Trino's dry run.
func TestClassifyTrinoEvaluatedHasNoIceberg(t *testing.T) {
	label, iceberg, err := Classify(rowFilter("nosuch = current_user"), testSchema)
	if err != nil || label != LabelTrinoEvaluated || iceberg != nil {
		t.Fatalf("Classify = %s, %v, %v; want trino-evaluated, nil, nil", label, iceberg, err)
	}
}

func TestClassifyColumnResolution(t *testing.T) {
	cases := []struct {
		name   string
		schema Schema
		filter string
		code   Code // "" means portable
	}{
		{"unquoted matches ignoring case", testSchema, "REGION = 'EU'", ""},
		{"quoted matches exactly", testSchema, `"region" = 'EU'`, ""},
		{"quoted does not ignore case", testSchema, `"REGION" = 'EU'`, CodeUnknownColumn},
		{"unknown column", testSchema, "nosuch = 'EU'", CodeUnknownColumn},
		{"unknown column inside NOT", testSchema, "NOT (region = 'a' AND nosuch IS NULL)", CodeUnknownColumn},
		{"exact name wins over case variants", caseSchema, "name = 'x'", ""},
		{"case variants with no exact match are ambiguous", caseSchema, "NAME = 'x'", CodeUnknownColumn},
		{"quoted picks one case variant", caseSchema, `"Name" = 'x'`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			label, _, err := Classify(rowFilter(tc.filter), tc.schema)
			if CodeOf(err) != tc.code {
				t.Fatalf("Classify = %v, want code %q", err, tc.code)
			}
			if tc.code == "" && label != LabelPortable {
				t.Fatalf("label = %s, want portable", label)
			}
		})
	}
}

var caseSchema = Schema{Fields: []Field{
	{ID: 1, Name: "Name", Type: "string"},
	{ID: 2, Name: "name", Type: "string"},
	{ID: 3, Name: "nAme", Type: "string"},
}}

// Type-check errors name the offset, not the column or the literal.
func TestClassifyErrorDoesNotEchoTheExpression(t *testing.T) {
	for _, filter := range []string{"secret_column = 'x'", "qty = 'secret_value'"} {
		_, _, err := Classify(rowFilter(filter), testSchema)
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("Classify(%q) = %v, want an error that does not quote the filter", filter, err)
		}
	}
}

// Classify validates the rule's shape first.
func TestClassifyValidatesTheRule(t *testing.T) {
	r := rowFilter("region = 'EU'")
	r.Groups = []string{"hr"}
	if _, _, err := Classify(r, testSchema); CodeOf(err) != CodeInvalidRule {
		t.Fatalf("Classify = %v, want %s", err, CodeInvalidRule)
	}
}

// Column resolves a mask's column as Classify does: exactly, else the one
// field equal to it ignoring case.
func TestSchemaColumn(t *testing.T) {
	cases := []struct {
		schema Schema
		name   string
		wantID int // 0 means no match
	}{
		{testSchema, "region", 1},
		{testSchema, "REGION", 1},
		{testSchema, "nosuch", 0},
		{caseSchema, "name", 2},
		{caseSchema, "Name", 1},
		{caseSchema, "NAME", 0},
	}
	for _, tc := range cases {
		f, ok := tc.schema.Column(tc.name)
		if ok != (tc.wantID != 0) || f.ID != tc.wantID {
			t.Errorf("Column(%q) = %+v, %v; want field %d", tc.name, f, ok, tc.wantID)
		}
	}
}
