package rules

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseRule(t *testing.T) {
	cases := []struct {
		name, body string
		want       Rule
	}{
		{
			"all-readers row filter",
			`{"namespace":["sales"],"table":"orders","kind":"row_filter","all_readers":true,"groups":null,"filter":"region = 'EU'"}`,
			rowFilter("region = 'EU'"),
		},
		{
			"group row filter, multi-level namespace",
			`{"namespace":["sales","eu"],"table":"orders","kind":"row_filter","groups":["hr","eu-sales"],"filter":"true"}`,
			Rule{Catalog: "acme", Namespace: []string{"sales", "eu"}, Table: "orders", Kind: KindRowFilter, Groups: []string{"hr", "eu-sales"}, Filter: "true"},
		},
		{
			"standard mask",
			`{"namespace":["sales"],"table":"orders","kind":"column_mask","column":"email","mask":{"standard":"sha-256-global"},"unmasked_for":["hr"]}`,
			Rule{Catalog: "acme", Namespace: []string{"sales"}, Table: "orders", Kind: KindColumnMask, Column: "email", Mask: Mask{Standard: "sha-256-global"}, UnmaskedFor: []string{"hr"}},
		},
		{
			"expression mask, empty unmasked_for",
			`{"namespace":["sales"],"table":"orders","kind":"column_mask","column":"email","mask":{"expression":"NULL"},"unmasked_for":[]}`,
			columnMask("email", Mask{Expression: "NULL"}),
		},
		{
			"mask without unmasked_for",
			`{"namespace":["sales"],"table":"orders","kind":"column_mask","column":"email","mask":{"expression":"NULL"},"unmasked_for":null}`,
			columnMask("email", Mask{Expression: "NULL"}),
		},
		{
			"output fields accepted and ignored",
			`{"id":"6f1c","namespace":["sales"],"table":"orders","kind":"row_filter","all_readers":true,"filter":"region = 'EU'",` +
				`"label":"trino-evaluated","iceberg":{"anything":[1,{"x":null}]},"version":3,"updated_at":"2026-12-06T10:00:00Z","updated_by":"alice@example.com"}`,
			rowFilter("region = 'EU'"),
		},
		{
			"the other kind's fields as null",
			`{"namespace":["sales"],"table":"orders","kind":"column_mask","column":"email","mask":{"standard":"replace-with-null"},` +
				`"all_readers":null,"groups":null,"filter":null}`,
			columnMask("email", Mask{Standard: "replace-with-null"}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseRule("acme", []byte(tc.body))
			if err != nil {
				t.Fatalf("ParseRule = %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseRule = %#v\nwant %#v", got, tc.want)
			}
		})
	}
}

const (
	okHead   = `"namespace":["sales"],"table":"orders",`
	okFilter = okHead + `"kind":"row_filter","all_readers":true,"filter":"region = 'EU'"`
	okMask   = okHead + `"kind":"column_mask","column":"email","mask":{"standard":"replace-with-null"}`
)

func TestParseRuleRefuses(t *testing.T) {
	cases := []struct {
		name, catalog, body string
		code                Code
		detail              string
	}{
		{"not JSON", "acme", `{`, CodeInvalidRule, "not a single JSON value"},
		{"trailing value", "acme", `{` + okFilter + `} {}`, CodeInvalidRule, "not a single JSON value"},
		{"not an object", "acme", `[]`, CodeInvalidRule, "must be an object"},
		{"repeated key", "acme", `{` + okFilter + `,"table":"other"}`, CodeInvalidRule, `repeats the key "table"`},
		{"repeated key in mask", "acme", `{` + okHead + `"kind":"column_mask","column":"c","mask":{"standard":"replace-with-null","standard":"show-last-4"}}`, CodeInvalidRule, "repeats the key"},
		{"no kind", "acme", `{` + okHead + `"filter":"true"}`, CodeInvalidRule, "kind is required"},
		{"kind not a string", "acme", `{` + okHead + `"kind":1}`, CodeInvalidRule, "kind must be a string"},
		{"unknown kind", "acme", `{` + okHead + `"kind":"row_mask"}`, CodeInvalidRule, "kind must be row_filter or column_mask"},
		{"unknown field", "acme", `{` + okFilter + `,"Filter":"x"}`, CodeInvalidRule, `unknown field "Filter"`},
		{"long unknown field", "acme", `{` + okFilter + `,"` + strings.Repeat("k", 100) + `":1}`, CodeInvalidRule, `"...`},
		{"catalog field", "acme", `{` + okFilter + `,"catalog":"acme"}`, CodeInvalidRule, `unknown field "catalog"`},
		{"unknown mask field", "acme", `{` + okHead + `"kind":"column_mask","column":"c","mask":{"standard":"show-last-4","param":1}}`, CodeInvalidRule, `unknown field mask."param"`},
		{"filter on a mask", "acme", `{` + okMask + `,"filter":""}`, CodeInvalidRule, "filter does not apply to a column_mask"},
		{"all_readers false on a mask", "acme", `{` + okMask + `,"all_readers":false}`, CodeInvalidRule, "all_readers does not apply"},
		{"column on a row filter", "acme", `{` + okFilter + `,"column":"email"}`, CodeInvalidRule, "column does not apply to a row_filter"},
		{"mask on a row filter", "acme", `{` + okFilter + `,"mask":{}}`, CodeInvalidRule, "mask does not apply"},
		{"unmasked_for on a row filter", "acme", `{` + okFilter + `,"unmasked_for":[]}`, CodeInvalidRule, "unmasked_for does not apply"},
		{"all_readers and groups", "acme", `{` + okFilter + `,"groups":["hr"]}`, CodeInvalidRule, "groups must be null when all_readers is true"},
		{"all_readers and empty groups", "acme", `{` + okFilter + `,"groups":[]}`, CodeInvalidRule, "groups must be null"},
		{"neither all_readers nor groups", "acme", `{` + okHead + `"kind":"row_filter","filter":"true"}`, CodeInvalidRule, "needs all_readers true or a non-empty groups list"},
		{"empty groups", "acme", `{` + okHead + `"kind":"row_filter","all_readers":false,"groups":[],"filter":"true"}`, CodeInvalidRule, "non-empty groups"},
		{"invalid group", "acme", `{` + okHead + `"kind":"row_filter","groups":["hr","-bad"],"filter":"true"}`, CodeInvalidRule, "groups[1] is not a valid group name"},
		{"reserved group", "acme", `{` + okHead + `"kind":"row_filter","groups":["service_admin"],"filter":"true"}`, CodeInvalidRule, "groups[0] is not a valid group name"},
		{"repeated group", "acme", `{` + okHead + `"kind":"row_filter","groups":["hr","hr"],"filter":"true"}`, CodeInvalidRule, "groups[1] repeats a group"},
		{"group not a string", "acme", `{` + okHead + `"kind":"row_filter","groups":[1],"filter":"true"}`, CodeInvalidRule, "groups[0] must be a string"},
		{"groups not a list", "acme", `{` + okHead + `"kind":"row_filter","groups":"hr","filter":"true"}`, CodeInvalidRule, "groups must be a list of strings"},
		{"all_readers not a boolean", "acme", `{` + okHead + `"kind":"row_filter","all_readers":"true","filter":"true"}`, CodeInvalidRule, "all_readers must be a boolean"},
		{"all_readers null", "acme", `{` + okHead + `"kind":"row_filter","all_readers":null,"filter":"true"}`, CodeInvalidRule, "all_readers must be a boolean"},
		{"no filter", "acme", `{` + okHead + `"kind":"row_filter","all_readers":true}`, CodeInvalidExpression, "filter: the expression is empty"},
		{"filter not a string", "acme", `{` + okHead + `"kind":"row_filter","all_readers":true,"filter":true}`, CodeInvalidRule, "filter must be a string"},
		{"filter the lexer refuses", "acme", `{` + okHead + `"kind":"row_filter","all_readers":true,"filter":"` + injection + `"}`, CodeInvalidExpression, "filter: a closing parenthesis"},
		{"no namespace", "acme", `{"table":"orders","kind":"row_filter","all_readers":true,"filter":"true"}`, CodeInvalidRule, "namespace must have at least one level"},
		{"empty namespace", "acme", `{"namespace":[],"table":"orders","kind":"row_filter","all_readers":true,"filter":"true"}`, CodeInvalidRule, "at least one level"},
		{"empty namespace level", "acme", `{"namespace":["sales",""],"table":"orders","kind":"row_filter","all_readers":true,"filter":"true"}`, CodeInvalidRule, "namespace[1] must be a non-empty name"},
		{"namespace level with a unit separator", "acme", `{"namespace":["a\u001fb"],"table":"orders","kind":"row_filter","all_readers":true,"filter":"true"}`, CodeInvalidRule, "namespace[0]"},
		{"namespace null", "acme", `{"namespace":null,"table":"orders","kind":"row_filter","all_readers":true,"filter":"true"}`, CodeInvalidRule, "namespace must be a list of strings"},
		{"no table", "acme", `{"namespace":["sales"],"kind":"row_filter","all_readers":true,"filter":"true"}`, CodeInvalidRule, "table must be a non-empty name"},
		{"table not a string", "acme", `{"namespace":["sales"],"table":1,"kind":"row_filter","all_readers":true,"filter":"true"}`, CodeInvalidRule, "table must be a string"},
		{"no catalog", "", `{` + okFilter + `}`, CodeInvalidRule, "catalog must be a non-empty name"},
		{"no column", "acme", `{` + okHead + `"kind":"column_mask","mask":{"standard":"replace-with-null"}}`, CodeInvalidRule, "column must be a non-empty name"},
		{"column not a string", "acme", `{` + okHead + `"kind":"column_mask","column":[],"mask":{"standard":"replace-with-null"}}`, CodeInvalidRule, "column must be a string"},
		{"no mask", "acme", `{` + okHead + `"kind":"column_mask","column":"email"}`, CodeInvalidRule, "mask needs exactly one of standard and expression"},
		{"mask not an object", "acme", `{` + okHead + `"kind":"column_mask","column":"email","mask":"replace-with-null"}`, CodeInvalidRule, "mask must be an object"},
		{"mask with both", "acme", `{` + okHead + `"kind":"column_mask","column":"email","mask":{"standard":"replace-with-null","expression":"NULL"}}`, CodeInvalidRule, "exactly one"},
		{"mask standard not a string", "acme", `{` + okHead + `"kind":"column_mask","column":"email","mask":{"standard":1}}`, CodeInvalidRule, "mask.standard must be a string"},
		{"mask expression not a string", "acme", `{` + okHead + `"kind":"column_mask","column":"email","mask":{"expression":null}}`, CodeInvalidRule, "mask.expression must be a string"},
		{"unknown standard mask", "acme", `{` + okHead + `"kind":"column_mask","column":"email","mask":{"standard":"show-last-5"}}`, CodeUnknownMask, "not an Iceberg column action"},
		{"mask expression the lexer refuses", "acme", `{` + okHead + `"kind":"column_mask","column":"email","mask":{"expression":"NULL; DROP TABLE t"}}`, CodeInvalidExpression, "mask.expression: a semicolon"},
		{"invalid unmasked_for group", "acme", `{` + okMask + `,"unmasked_for":["ALL"]}`, CodeInvalidRule, "unmasked_for[0] is not a valid group name"},
		{"unmasked_for not a list", "acme", `{` + okMask + `,"unmasked_for":{}}`, CodeInvalidRule, "unmasked_for must be a list of strings"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseRule(tc.catalog, []byte(tc.body))
			if CodeOf(err) != tc.code {
				t.Fatalf("ParseRule = %#v, %v; want code %s", got, err, tc.code)
			}
			if !strings.Contains(err.Error(), tc.detail) {
				t.Fatalf("ParseRule = %q, want it to say %q", err, tc.detail)
			}
			if !reflect.DeepEqual(got, Rule{}) {
				t.Fatalf("ParseRule returned %#v with its error, want the zero Rule", got)
			}
		})
	}
}

// Validate refuses a rule built in Go with fields of the other kind, which
// MarshalJSON would otherwise drop.
func TestValidateForeignFields(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Rule)
		base Rule
	}{
		{"row filter with a column", func(r *Rule) { r.Column = "c" }, rowFilter("true")},
		{"row filter with a mask", func(r *Rule) { r.Mask = Mask{Expression: "NULL"} }, rowFilter("true")},
		{"row filter with unmasked_for", func(r *Rule) { r.UnmaskedFor = []string{} }, rowFilter("true")},
		{"mask with all_readers", func(r *Rule) { r.AllReaders = true }, columnMask("c", Mask{Expression: "NULL"})},
		{"mask with groups", func(r *Rule) { r.Groups = []string{} }, columnMask("c", Mask{Expression: "NULL"})},
		{"mask with a filter", func(r *Rule) { r.Filter = "true" }, columnMask("c", Mask{Expression: "NULL"})},
		{"no kind", func(r *Rule) { r.Kind = "" }, rowFilter("true")},
		{"table with a newline", func(r *Rule) { r.Table = "a\nb" }, rowFilter("true")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.base
			tc.edit(&r)
			if err := r.Validate(); CodeOf(err) != CodeInvalidRule {
				t.Fatalf("Validate = %v, want %s", err, CodeInvalidRule)
			}
		})
	}
}

var updatedAt = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func TestMarshalJSON(t *testing.T) {
	stored := rowFilter("amount < 5 AND region = 'EU' & 'x'")
	stored.ID, stored.Label, stored.Version, stored.UpdatedAt, stored.UpdatedBy = "6f1c", LabelTrinoEvaluated, 3, updatedAt, "alice@example.com"

	groupFilter := rowFilter("true")
	groupFilter.AllReaders, groupFilter.Groups = false, []string{"hr"}

	mask := columnMask("email", Mask{Standard: "sha-256-global"})
	mask.UnmaskedFor, mask.Label, mask.Iceberg = []string{"hr"}, LabelPortable, map[string]any{"action": "sha-256-global", "field-id": 11}

	cases := []struct {
		name string
		rule Rule
		want string
	}{
		{
			"stored all-readers row filter",
			stored,
			`{"id":"6f1c","namespace":["sales"],"table":"orders","kind":"row_filter","all_readers":true,"groups":null,` +
				`"filter":"amount < 5 AND region = 'EU' & 'x'","label":"trino-evaluated","version":3,` +
				`"updated_at":"2026-12-06T10:00:00Z","updated_by":"alice@example.com"}`,
		},
		{
			"group row filter, no output fields",
			groupFilter,
			`{"namespace":["sales"],"table":"orders","kind":"row_filter","all_readers":false,"groups":["hr"],"filter":"true"}`,
		},
		{
			"standard mask with its Iceberg action",
			mask,
			`{"namespace":["sales"],"table":"orders","kind":"column_mask","column":"email","mask":{"standard":"sha-256-global"},` +
				`"unmasked_for":["hr"],"label":"portable","iceberg":{"action":"sha-256-global","field-id":11}}`,
		},
		{
			"expression mask unmasked for no one",
			columnMask("email", Mask{Expression: "NULL"}),
			`{"namespace":["sales"],"table":"orders","kind":"column_mask","column":"email","mask":{"expression":"NULL"},"unmasked_for":[]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.rule.MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("MarshalJSON =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// An Iceberg value JSON cannot carry fails the encoding instead of
// producing something that does not decode.
func TestMarshalJSONUnencodable(t *testing.T) {
	r := rowFilter("true")
	r.Iceberg = math.NaN()
	if _, err := r.MarshalJSON(); err == nil {
		t.Fatal("MarshalJSON succeeded with a NaN, want an error")
	}
	if _, err := EncodeDocument(Document{Catalog: "acme", Rules: []Rule{r}}, FormatJSON); err == nil {
		t.Fatal("EncodeDocument succeeded with a NaN, want an error")
	}
}

func TestMarshalJSONUnknownKind(t *testing.T) {
	r := rowFilter("true")
	r.Kind = "other"
	if _, err := r.MarshalJSON(); CodeOf(err) != CodeInvalidRule {
		t.Fatalf("MarshalJSON = %v, want %s", err, CodeInvalidRule)
	}
}

func TestCodeOf(t *testing.T) {
	if got := CodeOf(errors.New("plain")); got != "" {
		t.Fatalf("CodeOf(plain error) = %q, want empty", got)
	}
	wrapped := errors.Join(errors.New("context"), ruleError(CodeDuplicateMask, "x"))
	if got := CodeOf(wrapped); got != CodeDuplicateMask {
		t.Fatalf("CodeOf(wrapped) = %q, want %s", got, CodeDuplicateMask)
	}
	if got := within("where", errors.New("plain")); got.Error() != "plain" {
		t.Fatalf("within(plain) = %v, want it unchanged", got)
	}
}
