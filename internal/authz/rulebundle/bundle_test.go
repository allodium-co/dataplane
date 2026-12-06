package rulebundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/authz/rulestore"
)

const testCatalog = "lakehouse"

var testToken = []byte("s3cret-bundle-token")

// testSaltKey is HMAC-SHA256(key "s3cret-bundle-token", "allodium sha-256-query-local"),
// computed with openssl dgst -sha256 -hmac.
const testSaltKey = "9cfa166a5b488de9932862fea57b5009c4f2dde85404203df2a0bc0ef5ff6aba"

// record is a stored rule as the rules API writes it: the body names the
// table and kind its columns do.
func record(id string, ns []string, table, body string) rulestore.Record {
	var head struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal([]byte(body), &head)
	return rulestore.Record{
		ID:   id,
		Key:  rulestore.Key{Catalog: testCatalog, Namespace: ns, Table: table},
		Kind: head.Kind,
		Body: json.RawMessage(body),
	}
}

func filterBody(ns, table, audience, filter string) string {
	return `{"namespace":` + ns + `,"table":"` + table + `","kind":"row_filter",` + audience + `,"filter":"` + filter + `"}`
}

func maskBody(ns, table, column, mask, unmasked string) string {
	return `{"namespace":` + ns + `,"table":"` + table + `","kind":"column_mask","column":"` + column +
		`","mask":` + mask + `,"unmasked_for":` + unmasked + `,"label":"portable"}`
}

func TestBuildDocument(t *testing.T) {
	recs := []rulestore.Record{
		record("3", []string{"Sales", "EU"}, "Orders", maskBody(`["Sales","EU"]`, "Orders", "Email", `{"standard":"mask-alphanum"}`, `["support"]`)),
		record("2", []string{"Sales", "EU"}, "Orders", filterBody(`["Sales","EU"]`, "Orders", `"all_readers":false,"groups":["eu-sales","emea"]`, "region = 'EU' AND amount < 100")),
		record("1", []string{"Sales", "EU"}, "Orders", filterBody(`["Sales","EU"]`, "Orders", `"all_readers":true,"groups":null`, "deleted = false")),
		record("4", []string{"Sales", "EU"}, "Orders", maskBody(`["Sales","EU"]`, "Orders", "SSN", `{"expression":"'***'"}`, `[]`)),
		record("5", []string{"hr"}, "people", maskBody(`["hr"]`, "people", "salary", `{"standard":"replace-with-null"}`, `null`)),
	}
	doc := Build(recs, testToken)

	want := map[string]map[string]Table{
		"sales.eu": {"orders": {
			Filters: []Filter{
				{Expression: "deleted = false", AllReaders: true},
				{Expression: "region = 'EU' AND amount < 100", Groups: []string{"eu-sales", "emea"}},
			},
			Masks: map[string]Mask{
				"email": {Standard: "mask-alphanum", UnmaskedFor: []string{"support"}},
				"ssn":   {Expression: "'***'", UnmaskedFor: []string{}},
			},
		}},
		"hr": {"people": {Masks: map[string]Mask{"salary": {Standard: "replace-with-null", UnmaskedFor: []string{}}}}},
	}
	if !reflect.DeepEqual(doc.Tables, want) {
		t.Fatalf("tables =\n%+v\nwant\n%+v", doc.Tables, want)
	}
	if doc.SaltKey != testSaltKey {
		t.Fatalf("salt_key = %s, want %s", doc.SaltKey, testSaltKey)
	}
	if len(doc.Revision) != 64 || strings.ToLower(doc.Revision) != doc.Revision {
		t.Fatalf("revision = %q, want 64 lower-case hex", doc.Revision)
	}
}

// The JSON the policy reads: exactly one audience per filter, unmasked_for
// always a list, and no broken, filters or masks where there are none.
func TestDocumentJSONShape(t *testing.T) {
	recs := []rulestore.Record{
		record("1", []string{"s"}, "t", filterBody(`["s"]`, "t", `"all_readers":true,"groups":null`, "a > 1")),
		record("2", []string{"s"}, "t", maskBody(`["s"]`, "t", "c", `{"standard":"show-last-4"}`, `null`)),
	}
	got := string(marshal(Build(recs, testToken).Tables))
	want := `{"s":{"t":{"filters":[{"expression":"a > 1","all_readers":true}],"masks":{"c":{"standard":"show-last-4","unmasked_for":[]}}}}}`
	if got != want {
		t.Fatalf("tables JSON =\n%s\nwant\n%s", got, want)
	}
	if got := string(marshal(Build(nil, testToken).Tables)); got != `{}` {
		t.Fatalf("no rules = %s, want {}", got)
	}
}

func TestBuildMarksBrokenTables(t *testing.T) {
	good := record("9", []string{"ok"}, "fine", filterBody(`["ok"]`, "fine", `"all_readers":true,"groups":null`, "a = 1"))
	tests := []struct {
		name   string
		recs   []rulestore.Record
		schema string
		table  string
	}{
		{
			name: "a body that does not parse",
			recs: []rulestore.Record{
				record("1", []string{"s"}, "t", filterBody(`["s"]`, "t", `"all_readers":true,"groups":null`, "a = 1")),
				record("2", []string{"s"}, "t", `{"kind":"row_filter","namespace":["s"],"table":"t","bogus":1}`),
			},
			schema: "s", table: "t",
		},
		{
			name: "a body that fails validation",
			recs: []rulestore.Record{
				record("1", []string{"s"}, "t", filterBody(`["s"]`, "t", `"all_readers":false,"groups":[]`, "a = 1")),
			},
			schema: "s", table: "t",
		},
		{
			name: "a body naming another table than its columns",
			recs: []rulestore.Record{
				record("1", []string{"s"}, "t", filterBody(`["s"]`, "other", `"all_readers":true,"groups":null`, "a = 1")),
			},
			schema: "s", table: "t",
		},
		{
			name: "a body of another kind than its column",
			recs: []rulestore.Record{func() rulestore.Record {
				r := record("1", []string{"s"}, "t", filterBody(`["s"]`, "t", `"all_readers":true,"groups":null`, "a = 1"))
				r.Kind = rulestore.KindColumnMask
				return r
			}()},
			schema: "s", table: "t",
		},
		{
			name: "two stored tables that differ only in case",
			recs: []rulestore.Record{
				record("1", []string{"Sales"}, "orders", filterBody(`["Sales"]`, "orders", `"all_readers":true,"groups":null`, "a = 1")),
				record("2", []string{"sales"}, "ORDERS", filterBody(`["sales"]`, "ORDERS", `"all_readers":true,"groups":null`, "a = 2")),
			},
			schema: "sales", table: "orders",
		},
		{
			name: "two namespaces that join alike",
			recs: []rulestore.Record{
				record("1", []string{"a.b"}, "t", filterBody(`["a.b"]`, "t", `"all_readers":true,"groups":null`, "a = 1")),
				record("2", []string{"a", "b"}, "t", filterBody(`["a","b"]`, "t", `"all_readers":true,"groups":null`, "a = 2")),
			},
			schema: "a.b", table: "t",
		},
		{
			name: "two masks on columns that lower-case alike",
			recs: []rulestore.Record{
				record("1", []string{"s"}, "t", maskBody(`["s"]`, "t", "Email", `{"standard":"mask-alphanum"}`, `[]`)),
				record("2", []string{"s"}, "t", maskBody(`["s"]`, "t", "EMAIL", `{"standard":"show-last-4"}`, `[]`)),
			},
			schema: "s", table: "t",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := Build(append(tc.recs, good), testToken)
			if got := doc.Tables[tc.schema][tc.table]; !reflect.DeepEqual(got, Table{Broken: true}) {
				t.Fatalf("table = %+v, want broken and nothing else", got)
			}
			if got := doc.Tables["ok"]["fine"]; got.Broken || len(got.Filters) != 1 {
				t.Fatalf("a broken table broke another: %+v", got)
			}
			if b := string(marshal(doc.Tables[tc.schema][tc.table])); b != `{"broken":true}` {
				t.Fatalf("broken table JSON = %s", b)
			}
		})
	}
}

func TestRevision(t *testing.T) {
	a := record("a", []string{"s"}, "t", filterBody(`["s"]`, "t", `"all_readers":true,"groups":null`, "x = 1"))
	b := record("b", []string{"s"}, "t", filterBody(`["s"]`, "t", `"all_readers":false,"groups":["g1"]`, "x = 2"))
	base := Build([]rulestore.Record{a, b}, testToken).Revision

	if got := Build([]rulestore.Record{b, a}, testToken).Revision; got != base {
		t.Fatalf("the store's row order moved the revision: %s != %s", got, base)
	}
	changed := b
	changed.Body = json.RawMessage(filterBody(`["s"]`, "t", `"all_readers":false,"groups":["g1"]`, "x = 3"))
	if got := Build([]rulestore.Record{a, changed}, testToken).Revision; got == base {
		t.Fatal("a changed filter kept the revision")
	}
	if got := Build([]rulestore.Record{a, b}, []byte("another-token")).Revision; got == base {
		t.Fatal("a rotated token, and so salt key, kept the revision")
	}
	restamped := b
	restamped.Version, restamped.UpdatedBy = 7, "bob"
	if got := Build([]rulestore.Record{a, restamped}, testToken).Revision; got != base {
		t.Fatal("a new version stamp without a change moved the revision")
	}
}

// readArchive returns the bundle's files by name, in archive order.
func readArchive(t *testing.T, body []byte) ([]string, map[string][]byte) {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	tr := tar.NewReader(gz)
	var names []string
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		files[h.Name] = b
	}
	return names, files
}

func TestArchive(t *testing.T) {
	doc := Build([]rulestore.Record{
		record("1", []string{"s"}, "t", filterBody(`["s"]`, "t", `"all_readers":true,"groups":null`, "a < 1 AND b > 2")),
	}, testToken)
	body, err := Archive(doc)
	if err != nil {
		t.Fatal(err)
	}
	names, files := readArchive(t, body)
	if !reflect.DeepEqual(names, []string{"/.manifest", "/data.json"}) {
		t.Fatalf("archive holds %q, want exactly /.manifest and /data.json", names)
	}
	var manifest struct {
		Revision string   `json:"revision"`
		Roots    []string `json:"roots"`
	}
	if err := json.Unmarshal(files["/.manifest"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Revision != doc.Revision || !reflect.DeepEqual(manifest.Roots, []string{"rules"}) {
		t.Fatalf("manifest = %s", files["/.manifest"])
	}
	var data map[string]Document
	if err := json.Unmarshal(files["/data.json"], &data); err != nil {
		t.Fatal(err)
	}
	if len(data) != 1 || !reflect.DeepEqual(data["rules"], doc) {
		t.Fatalf("data.json = %s", files["/data.json"])
	}
	if !bytes.Contains(files["/data.json"], []byte("a < 1 AND b > 2")) {
		t.Fatalf("data.json escapes the expression: %s", files["/data.json"])
	}
}

// OPA itself reads the archive as a bundle and finds the document at
// data.rules, when the opa binary is at hand, as it is in the gate.
func TestArchiveIsAnOPABundle(t *testing.T) {
	opa, err := exec.LookPath("opa")
	if err != nil {
		t.Skip("opa is not on PATH")
	}
	doc := Build([]rulestore.Record{
		record("1", []string{"s"}, "t", maskBody(`["s"]`, "t", "c", `{"standard":"sha-256-query-local"}`, `["g"]`)),
	}, testToken)
	body, err := Archive(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), opa, "eval", "--format=raw", "--bundle", path, "data.rules.revision").CombinedOutput()
	if err != nil {
		t.Fatalf("opa eval: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != doc.Revision {
		t.Fatalf("OPA read revision %q, want %q", got, doc.Revision)
	}
	out, err = exec.CommandContext(t.Context(), opa, "eval", "--format=raw", "--bundle", path,
		"data.rules.tables.s.t.masks.c.standard").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "sha-256-query-local" {
		t.Fatalf("OPA read the mask as %q (%v)", out, err)
	}
}
