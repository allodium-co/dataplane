package rules

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// fullDocument has a rule of every shape, output fields set, and strings
// that YAML would read as another type unless quoted.
func fullDocument(t *testing.T) Document {
	t.Helper()
	portable := rowFilter("region = 'EU' AND qty < 5 AND score > 1.5")
	label, ice, err := Classify(portable, testSchema)
	if err != nil {
		t.Fatal(err)
	}
	portable.ID, portable.Label, portable.Iceberg = "a", label, ice
	portable.Version, portable.UpdatedAt, portable.UpdatedBy = 3, updatedAt, "alice@example.com"

	subquery := rowFilter("EXISTS (SELECT 1 FROM entitlements e WHERE e.region = orders.region AND e.user_email = current_user)")
	subquery.AllReaders, subquery.Groups, subquery.Label = false, []string{"eu-sales", "hr"}, LabelTrinoEvaluated

	tricky := rowFilter("note = 'a: b # c' OR note = 'true'\n  OR note = ''''")
	tricky.Namespace, tricky.Table = []string{"1", "null", "yes"}, "2026-12-06"

	standard := columnMask("email", Mask{Standard: "sha-256-global"})
	standard.UnmaskedFor, standard.Label = []string{"hr"}, LabelPortable
	standard.Iceberg = map[string]any{"action": "sha-256-global", "field-id": 11}

	return Document{Catalog: "acme", Rules: []Rule{
		portable, subquery, tricky, standard,
		columnMask("ssn", Mask{Expression: "concat('***-', substr(ssn, 8))"}),
	}}
}

// stripped is doc as decoding returns it: the output fields cleared.
func stripped(doc Document) Document {
	out := Document{Catalog: doc.Catalog}
	for _, r := range doc.Rules {
		r.ID, r.Label, r.Iceberg, r.Version, r.UpdatedAt, r.UpdatedBy = "", "", nil, 0, time.Time{}, ""
		out.Rules = append(out.Rules, r)
	}
	return out
}

func TestDocumentRoundTrip(t *testing.T) {
	doc := fullDocument(t)
	for _, f := range []Format{FormatJSON, FormatYAML} {
		t.Run(string(f), func(t *testing.T) {
			data, err := EncodeDocument(doc, f)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeDocument(data, f)
			if err != nil {
				t.Fatalf("DecodeDocument = %v\n%s", err, data)
			}
			if want := stripped(doc); !reflect.DeepEqual(got, want) {
				t.Fatalf("round trip =\n%#v\nwant\n%#v\nencoded:\n%s", got, want, data)
			}
			again, err := EncodeDocument(got, f)
			if err != nil {
				t.Fatal(err)
			}
			if back, _ := DecodeDocument(again, f); !reflect.DeepEqual(back, got) {
				t.Fatalf("second round trip differs:\n%s", again)
			}
		})
	}
}

func TestDocumentEmptyRoundTrip(t *testing.T) {
	for _, f := range []Format{FormatJSON, FormatYAML} {
		data, err := EncodeDocument(Document{Catalog: "acme"}, f)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeDocument(data, f)
		if err != nil || !reflect.DeepEqual(got, Document{Catalog: "acme"}) {
			t.Fatalf("%s: DecodeDocument = %#v, %v\n%s", f, got, err, data)
		}
	}
}

// The encodings are the rule JSON shape under version and catalog, in that
// order, with filters left readable.
func TestEncodeDocumentShape(t *testing.T) {
	doc := Document{Catalog: "acme", Rules: []Rule{rowFilter("qty < 5 AND region = 'EU'")}}
	cases := map[Format]string{
		FormatJSON: `{
  "version": 1,
  "catalog": "acme",
  "rules": [
    {
      "namespace": [
        "sales"
      ],
      "table": "orders",
      "kind": "row_filter",
      "all_readers": true,
      "groups": null,
      "filter": "qty < 5 AND region = 'EU'"
    }
  ]
}
`,
		FormatYAML: `version: 1
catalog: acme
rules:
  - namespace:
      - sales
    table: orders
    kind: row_filter
    all_readers: true
    groups: null
    filter: qty < 5 AND region = 'EU'
`,
	}
	for f, want := range cases {
		got, err := EncodeDocument(doc, f)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("%s:\n%s\nwant\n%s", f, got, want)
		}
	}
}

func TestDecodeDocumentRefuses(t *testing.T) {
	const rule = `{"namespace":["sales"],"table":"orders","kind":"row_filter","all_readers":true,"filter":"true"}`
	const mask = `{"namespace":["sales"],"table":"orders","kind":"column_mask","column":"email","mask":{"standard":"replace-with-null"}}`
	const maskUpper = `{"namespace":["sales"],"table":"orders","kind":"column_mask","column":"EMAIL","mask":{"expression":"NULL"}}`
	cases := []struct {
		name   string
		format Format
		data   string
		code   Code
		detail string
	}{
		{"json unknown top-level field", FormatJSON, `{"version":1,"catalog":"acme","rules":[],"tenant":"x"}`, CodeInvalidRule, `unknown field "tenant"`},
		{"yaml unknown top-level field", FormatYAML, "version: 1\ncatalog: acme\nrules: []\ntenant: x\n", CodeInvalidRule, `unknown field "tenant"`},
		{"json unknown rule field", FormatJSON, `{"version":1,"catalog":"acme","rules":[` + rule + `,{"x":1,"kind":"row_filter"}]}`, CodeInvalidRule, `rules[1]: unknown field "x"`},
		{"yaml unknown rule field", FormatYAML, "version: 1\ncatalog: acme\nrules:\n  - kind: row_filter\n    x: 1\n", CodeInvalidRule, `rules[0]: unknown field "x"`},
		{"json repeated top-level key", FormatJSON, `{"version":1,"catalog":"acme","catalog":"other","rules":[]}`, CodeInvalidRule, `repeats the key "catalog"`},
		{"yaml repeated top-level key", FormatYAML, "version: 1\ncatalog: acme\ncatalog: other\nrules: []\n", CodeInvalidRule, `repeats the key "catalog"`},
		{"json repeated rule key", FormatJSON, `{"version":1,"catalog":"acme","rules":[{"kind":"row_filter","kind":"column_mask"}]}`, CodeInvalidRule, `repeats the key "kind"`},
		{"yaml repeated rule key", FormatYAML, "version: 1\ncatalog: acme\nrules:\n  - kind: row_filter\n    kind: column_mask\n", CodeInvalidRule, `repeats the key "kind"`},
		{"json duplicate mask", FormatJSON, `{"version":1,"catalog":"acme","rules":[` + mask + `,` + rule + `,` + mask + `]}`, CodeDuplicateMask, "rules[0] and rules[2] mask the same column"},
		{"yaml duplicate mask ignoring case", FormatYAML, "version: 1\ncatalog: acme\nrules: [" + mask + ", " + maskUpper + "]\n", CodeDuplicateMask, "rules[0] and rules[1]"},
		{"invalid rule", FormatJSON, `{"version":1,"catalog":"acme","rules":[` + rule + `,{"kind":"row_filter","namespace":["s"],"table":"t","all_readers":true,"filter":"a;"}]}`, CodeInvalidExpression, "rules[1]: filter: a semicolon"},
		{"version 2", FormatJSON, `{"version":2,"catalog":"acme","rules":[]}`, CodeInvalidRule, "version must be 1"},
		{"version as a string", FormatJSON, `{"version":"1","catalog":"acme","rules":[]}`, CodeInvalidRule, "version must be 1"},
		{"version 1.0", FormatJSON, `{"version":1.0,"catalog":"acme","rules":[]}`, CodeInvalidRule, "version must be 1"},
		{"yaml version as hex", FormatYAML, "version: 0x1\ncatalog: acme\nrules: []\n", CodeInvalidRule, "version must be 1"},
		{"no version", FormatJSON, `{"catalog":"acme","rules":[]}`, CodeInvalidRule, "version is required"},
		{"no catalog", FormatJSON, `{"version":1,"rules":[]}`, CodeInvalidRule, "catalog is required"},
		{"empty catalog", FormatJSON, `{"version":1,"catalog":"","rules":[` + rule + `]}`, CodeInvalidRule, "rules[0]: catalog must be a non-empty name"},
		{"catalog not a string", FormatJSON, `{"version":1,"catalog":7,"rules":[]}`, CodeInvalidRule, "catalog must be a string"},
		{"no rules", FormatJSON, `{"version":1,"catalog":"acme"}`, CodeInvalidRule, "rules is required"},
		{"rules null", FormatJSON, `{"version":1,"catalog":"acme","rules":null}`, CodeInvalidRule, "rules must be a list"},
		{"not an object", FormatJSON, `[]`, CodeInvalidRule, "a document must be an object"},
		{"json syntax", FormatJSON, `{"version":1,`, CodeInvalidRule, "not a single JSON value"},
		{"json truncated value", FormatJSON, `{"version":`, CodeInvalidRule, "not a single JSON value"},
		{"json nests too deeply", FormatJSON, strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1), CodeInvalidRule, "nests too deeply"},
		{"yaml syntax", FormatYAML, "version: [1\n", CodeInvalidRule, "not a single YAML value"},
		{"yaml empty", FormatYAML, "", CodeInvalidRule, "not a single YAML value"},
		{"yaml two documents", FormatYAML, "version: 1\ncatalog: acme\nrules: []\n---\nversion: 1\n", CodeInvalidRule, "more than one YAML document"},
		{"yaml alias", FormatYAML, "version: 1\ncatalog: &c acme\nrules: []\nx: *c\n", CodeInvalidRule, "alias"},
		{"yaml merge key", FormatYAML, "version: 1\ncatalog: acme\nrules:\n  - <<: {kind: row_filter}\n", CodeInvalidRule, "key that is not a string"},
		{"yaml non-string key", FormatYAML, "version: 1\ncatalog: acme\nrules: []\n1: x\n", CodeInvalidRule, "key that is not a string"},
		{"yaml custom tag", FormatYAML, "version: 1\ncatalog: !secret acme\nrules: []\n", CodeInvalidRule, "tag outside the core schema"},
		{"yaml binary tag", FormatYAML, "version: 1\ncatalog: !!binary YWNtZQ==\nrules: []\n", CodeInvalidRule, "tag outside the core schema"},
		{"yaml explicit bool tag on a non-boolean", FormatYAML, "version: 1\ncatalog: acme\nrules:\n  - kind: row_filter\n    all_readers: !!bool yes\n", CodeInvalidRule, "boolean that is not true or false"},
		{"yaml number for a string", FormatYAML, "version: 1\ncatalog: acme\nrules:\n  - kind: row_filter\n    table: 123\n", CodeInvalidRule, "table must be a string"},
		{"yaml yes for a boolean", FormatYAML, "version: 1\ncatalog: acme\nrules:\n  - kind: row_filter\n    all_readers: yes\n", CodeInvalidRule, "all_readers must be a boolean"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeDocument([]byte(tc.data), tc.format)
			if CodeOf(err) != tc.code {
				t.Fatalf("DecodeDocument = %#v, %v; want code %s", got, err, tc.code)
			}
			if !strings.Contains(err.Error(), tc.detail) {
				t.Fatalf("DecodeDocument = %q, want it to say %q", err, tc.detail)
			}
		})
	}
}

// YAML's own ways of writing the same values decode like JSON's.
func TestDecodeDocumentYAMLScalars(t *testing.T) {
	data := "version: 1\ncatalog: acme\nrules:\n" +
		"  - {kind: row_filter, namespace: [sales], table: orders, all_readers: True, groups: ~, filter: 'true',\n" +
		"     updated_at: 2026-12-06T10:00:00Z, version: 3, iceberg: {x: 1.5, y: [false, null]}}\n"
	got, err := DecodeDocument([]byte(data), FormatYAML)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Document{Catalog: "acme", Rules: []Rule{rowFilter("true")}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("DecodeDocument = %#v, want %#v", got, want)
	}
}

func TestEncodeDocumentRefuses(t *testing.T) {
	other := rowFilter("true")
	other.Catalog = "other"
	invalid := rowFilter("true")
	invalid.Filter = ""
	twice := columnMask("email", Mask{Expression: "NULL"})
	cases := []struct {
		name string
		doc  Document
		code Code
	}{
		{"rule of another catalog", Document{Catalog: "acme", Rules: []Rule{other}}, CodeInvalidRule},
		{"invalid rule", Document{Catalog: "acme", Rules: []Rule{invalid}}, CodeInvalidExpression},
		{"duplicate mask", Document{Catalog: "acme", Rules: []Rule{twice, twice}}, CodeDuplicateMask},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EncodeDocument(tc.doc, FormatYAML); CodeOf(err) != tc.code {
				t.Fatalf("EncodeDocument = %v, want %s", err, tc.code)
			}
		})
	}
}

func TestUnknownFormat(t *testing.T) {
	if _, err := DecodeDocument([]byte(`{}`), "toml"); err == nil || CodeOf(err) != "" {
		t.Fatalf("DecodeDocument = %v, want a plain error", err)
	}
	if _, err := EncodeDocument(Document{Catalog: "acme"}, "toml"); err == nil || CodeOf(err) != "" {
		t.Fatalf("EncodeDocument = %v, want a plain error", err)
	}
}

func TestCheckUnique(t *testing.T) {
	mask := func(ns, table, column string) Rule {
		r := columnMask(column, Mask{Expression: "NULL"})
		r.Namespace, r.Table = strings.Split(ns, "."), table
		return r
	}
	otherCatalog := mask("sales", "orders", "email")
	otherCatalog.Catalog = "other"
	cases := []struct {
		name  string
		rules []Rule
		dup   bool
	}{
		{"one mask per column", []Rule{mask("sales", "orders", "email"), mask("sales", "orders", "ssn")}, false},
		{"same column, other table", []Rule{mask("sales", "orders", "email"), mask("sales", "customers", "email")}, false},
		{"same column, other namespace", []Rule{mask("sales", "orders", "email"), mask("sales.eu", "orders", "email")}, false},
		{"namespace levels are not joined", []Rule{mask("a.b", "orders", "email"), mask("a b", "orders", "email")}, false},
		{"same column, other catalog", []Rule{mask("sales", "orders", "email"), otherCatalog}, false},
		{"row filters never clash", []Rule{rowFilter("true"), rowFilter("true")}, false},
		{"same column", []Rule{mask("sales", "orders", "email"), mask("sales", "orders", "email")}, true},
		{"same column but for case", []Rule{mask("sales", "orders", "Email"), mask("sales", "orders", "eMAIL")}, true},
		{"same column but for Unicode case", []Rule{mask("sales", "orders", "straße"), mask("sales", "orders", "STRASSE"), mask("sales", "orders", "K"), mask("sales", "orders", "\u212a")}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckUnique(tc.rules)
			if got := CodeOf(err) == CodeDuplicateMask; got != tc.dup {
				t.Fatalf("CheckUnique = %v, want duplicate %v", err, tc.dup)
			}
		})
	}
}

// ColumnKey is what CheckUnique and the store's one-mask-per-column index
// both key on, so two names clash in one exactly when they do in the other.
func TestColumnKey(t *testing.T) {
	cases := []struct {
		a, b  string
		clash bool
	}{
		{"email", "email", true},
		{"Email", "eMAIL", true},
		{"straße", "STRASSE", false},
		{"K", "K", true},
		{"email", "e-mail", false},
	}
	for _, tc := range cases {
		if got := ColumnKey(tc.a) == ColumnKey(tc.b); got != tc.clash {
			t.Errorf("ColumnKey(%q) == ColumnKey(%q) is %v, want %v", tc.a, tc.b, got, tc.clash)
		}
		r1, r2 := columnMask(tc.a, Mask{Expression: "NULL"}), columnMask(tc.b, Mask{Expression: "NULL"})
		if dup := CodeOf(CheckUnique([]Rule{r1, r2})) == CodeDuplicateMask; dup != tc.clash {
			t.Errorf("CheckUnique(%q, %q) duplicate = %v, want %v", tc.a, tc.b, dup, tc.clash)
		}
	}
}
