package ruleapp

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/rules"
)

// document encodes rs as catalog's import document.
func document(t *testing.T, rs ...rules.Rule) []byte {
	t.Helper()
	data, err := rules.EncodeDocument(rules.Document{Catalog: catalog, Rules: rs}, rules.FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestImportStoresEveryRuleAtOnce(t *testing.T) {
	w := newWorld()
	w.dry.types = map[string]string{trinoMask: "varchar(4)"}
	data := document(t,
		filterRule(portableFilter),
		filterRule(trinoFilter, "analysts"),
		maskRule("email", rules.Mask{Expression: trinoMask}, "finance"),
		onTable(maskRule("email", rules.Mask{Standard: "show-last-4"}), "customers"),
	)
	res, err := w.service().Import(t.Context(), adminTok, catalog, warehouse, data, rules.FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	if res.Created != 4 || len(res.Rules) != 4 || strings.Join(w.store.calls, ",") != "Replace,ListCatalog" || w.store.actors[0] != alice {
		t.Fatalf("Import = %+v; store %v by %v", res, w.store.calls, w.store.actors)
	}
	labels := []rules.Label{rules.LabelPortable, rules.LabelTrinoEvaluated, rules.LabelTrinoEvaluated, rules.LabelPortable}
	for i, r := range res.Rules {
		if r.Label != labels[i] {
			t.Errorf("rules[%d] label = %s, want %s", i, r.Label, labels[i])
		}
	}
	if n := w.dry.count(); n != 2 {
		t.Errorf("%d dry runs, want 2: only the trino-evaluated rules", n)
	}
	if n := w.schemas.count(); n != 2 {
		t.Errorf("%d schema loads, want 2: one per table", n)
	}
	if w.groups.calls != 1 {
		t.Errorf("groups listed %d times, want once", w.groups.calls)
	}
}

// An empty document only removes rules, so a closed write gate lets it
// through without being asked.
func TestImportOfAnEmptyDocumentPassesAClosedGate(t *testing.T) {
	w := newWorld()
	w.store.rules = []rules.Rule{filterRule(portableFilter)}
	w.store.rules[0].ID = "rule-1"
	w.gate.err = closedBy(CodeSparkEnabled)
	res, err := w.service().Import(t.Context(), adminTok, catalog, "", document(t), rules.FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	if res.Deleted != 1 || len(res.Rules) != 0 || w.gate.calls != 0 {
		t.Fatalf("Import = %+v, gate asked %d times; want the rule deleted without the gate", res, w.gate.calls)
	}
}

// Exporting a catalog and importing the export changes nothing.
func TestReimportOfAnExportIsUnchanged(t *testing.T) {
	for _, f := range []rules.Format{rules.FormatJSON, rules.FormatYAML} {
		t.Run(string(f), func(t *testing.T) {
			w := newWorld()
			w.dry.types = map[string]string{trinoMask: "varchar(4)"}
			s := w.service()
			data := document(t, filterRule(portableFilter), filterRule(trinoFilter, "analysts"), maskRule("email", rules.Mask{Expression: trinoMask}))
			if _, err := s.Import(t.Context(), adminTok, catalog, warehouse, data, rules.FormatJSON); err != nil {
				t.Fatal(err)
			}
			export, err := s.Export(t.Context(), adminTok, catalog, f)
			if err != nil {
				t.Fatal(err)
			}
			res, err := s.Import(t.Context(), adminTok, catalog, warehouse, export, f)
			if err != nil || res.Unchanged != 3 || res.Created+res.Updated+res.Deleted != 0 {
				t.Fatalf("re-import = %+v, %v; want 3 unchanged", res, err)
			}
		})
	}
}

// One rule that fails leaves the catalog as it was: Replace is never
// called, and the error names the rule's index.
func TestImportIsAllOrNothing(t *testing.T) {
	good := filterRule(portableFilter)
	tests := []struct {
		name  string
		rules []rules.Rule
		edit  func(*world)
		index int
		want  error
		code  rules.Code
	}{
		{name: "unknown group", rules: []rules.Rule{good, filterRule(portableFilter, "nosuch")}, index: 1, want: ErrUnknownGroup},
		{name: "unknown column", rules: []rules.Rule{good, good, maskRule("nosuch", rules.Mask{Standard: "mask-alphanum"})}, index: 2, code: rules.CodeUnknownColumn},
		{name: "table not found", rules: []rules.Rule{good, onTable(good, "gone"), onTable(good, "gone")},
			edit: func(w *world) { w.schemas.errs = map[string]error{"gone": ErrTableNotFound} }, index: 1, want: ErrTableNotFound},
		{name: "filter not boolean", rules: []rules.Rule{good, filterRule(trinoFilter), filterRule("length(owner)")},
			edit: dryType("length(owner)", "bigint"), index: 2, want: ErrTypeMismatch},
		{name: "expression rejected", rules: []rules.Rule{filterRule(trinoFilter), good},
			edit: dryErr(&ExpressionRejectedError{Message: "no"}), index: 0, want: ErrExpressionRejected},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld()
			if tc.edit != nil {
				tc.edit(w)
			}
			_, err := w.service().Import(t.Context(), adminTok, catalog, warehouse, document(t, tc.rules...), rules.FormatJSON)
			var ie *IndexError
			if !errors.As(err, &ie) || ie.Index != tc.index {
				t.Fatalf("err = %v, want rules[%d]", err, tc.index)
			}
			checkErr(t, err, tc.want, tc.code, nil)
			if len(w.store.calls) != 0 {
				t.Fatalf("store called: %v", w.store.calls)
			}
		})
	}
}

func TestImportRefusesADocument(t *testing.T) {
	ruleJSON := `{"namespace":["sales"],"table":"orders","kind":"row_filter","all_readers":true,"groups":null,"filter":"region = 'eu'"}`
	tests := []struct {
		name  string
		data  string
		f     rules.Format
		want  error
		code  rules.Code
		index int // -1 means none
	}{
		{name: "not JSON", data: "{", f: rules.FormatJSON, code: rules.CodeInvalidRule, index: -1},
		{name: "not YAML", data: "version: [", f: rules.FormatYAML, code: rules.CodeInvalidRule, index: -1},
		{name: "bad rule", data: `{"version":1,"catalog":"lakehouse","rules":[` + ruleJSON + `,{"kind":"row_filter","x":1}]}`, f: rules.FormatJSON, code: rules.CodeInvalidRule, index: 1},
		{name: "duplicate mask", data: "version: 1\ncatalog: lakehouse\nrules:\n" +
			"  - {namespace: [sales], table: orders, kind: column_mask, column: email, mask: {standard: mask-alphanum}}\n" +
			"  - {namespace: [sales], table: orders, kind: column_mask, column: EMAIL, mask: {standard: show-last-4}}\n",
			f: rules.FormatYAML, code: rules.CodeDuplicateMask, index: 0},
		{name: "another catalog", data: `{"version":1,"catalog":"other","rules":[]}`, f: rules.FormatJSON, want: ErrCatalogMismatch, index: -1},
		{name: "unknown format", data: `{}`, f: "toml", index: -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld()
			_, err := w.service().Import(t.Context(), adminTok, catalog, warehouse, []byte(tc.data), tc.f)
			if err == nil {
				t.Fatal("Import accepted it")
			}
			if tc.want != nil || tc.code != "" {
				checkErr(t, err, tc.want, tc.code, nil)
			}
			var ie *IndexError
			if got := errors.As(err, &ie); got != (tc.index >= 0) || got && ie.Index != tc.index {
				t.Fatalf("err = %v, want index %d", err, tc.index)
			}
			if got := w.touched(); len(got) != 0 {
				t.Fatalf("a refused document touched %v", got)
			}
		})
	}
}

func TestImportCap(t *testing.T) {
	rs := []rules.Rule{filterRule(portableFilter), filterRule("region = 'us'"), filterRule("region = 'ap'")}
	for _, tc := range []struct {
		max  int
		want error
	}{{max: 2, want: ErrTooManyRules}, {max: 3}} {
		w := newWorld()
		w.cfg.MaxImportRules = tc.max
		_, err := w.service().Import(t.Context(), adminTok, catalog, "", document(t, rs...), rules.FormatJSON)
		if !errors.Is(err, tc.want) {
			t.Errorf("cap %d: err = %v, want %v", tc.max, err, tc.want)
		}
		if tc.want != nil && len(w.touched()) != 0 {
			t.Errorf("cap %d: an import over the cap touched %v", tc.max, w.touched())
		}
	}
}

// An import that runs past its deadline fails whole, whichever port was
// waiting, and stores nothing.
func TestImportDeadline(t *testing.T) {
	tests := map[string]func(*world){
		"dry run hangs":     func(w *world) { w.dry.hang = true },
		"schema load hangs": func(w *world) { w.schemas.hang = true },
	}
	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			w.cfg.ImportTimeout = 50 * time.Millisecond
			w.cfg.DryRunConcurrency = 1
			edit(w)
			rs := []rules.Rule{filterRule(trinoFilter), onTable(filterRule(trinoFilter), "customers"), onTable(filterRule(trinoFilter), "returns")}
			start := time.Now()
			_, err := w.service().Import(t.Context(), adminTok, catalog, warehouse, document(t, rs...), rules.FormatJSON)
			if !errors.Is(err, ErrImportTimeout) {
				t.Fatalf("err = %v, want ErrImportTimeout", err)
			}
			if time.Since(start) > 5*time.Second {
				t.Fatal("the import outlived its deadline")
			}
			if len(w.store.calls) != 0 {
				t.Fatalf("store called: %v", w.store.calls)
			}
		})
	}
}

// A token that stops verifying during the checks stores nothing.
func TestImportTokenExpiresMidImport(t *testing.T) {
	w := newWorld()
	w.identity.validFor = 1
	_, err := w.service().Import(t.Context(), adminTok, catalog, warehouse, document(t, filterRule(trinoFilter)), rules.FormatJSON)
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v, want ErrInvalidToken", err)
	}
	if w.dry.count() != 1 || len(w.store.calls) != 0 {
		t.Fatalf("dry runs %d, store %v; want the checks run and nothing stored", w.dry.count(), w.store.calls)
	}
}

func TestImportStoreFails(t *testing.T) {
	w := newWorld()
	w.store.err = errDown
	_, err := w.service().Import(t.Context(), adminTok, catalog, "", document(t, filterRule(portableFilter)), rules.FormatJSON)
	if !errors.Is(err, errDown) || errors.Is(err, ErrImportTimeout) {
		t.Fatalf("err = %v, want the store's failure", err)
	}
}

// Dry runs and schema loads run a few at a time, never more than the
// configured fan-out.
func TestImportBoundsItsDryRuns(t *testing.T) {
	w := newWorld()
	w.cfg.DryRunConcurrency = 3
	w.dry.gate = make(chan struct{})
	rs := make([]rules.Rule, 12)
	for i := range rs {
		rs[i] = filterRule(fmt.Sprintf("owner = current_user OR region = 'r%d'", i))
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.service().Import(t.Context(), adminTok, catalog, warehouse, document(t, rs...), rules.FormatJSON)
		done <- err
	}()
	for w.dryInFlight() < 3 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(w.dry.gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if w.dry.peak != 3 || w.dry.count() != len(rs) {
		t.Fatalf("peak %d of %d dry runs, want 3 at once", w.dry.peak, w.dry.count())
	}
}

func (w *world) dryInFlight() int {
	w.dry.mu.Lock()
	defer w.dry.mu.Unlock()
	return w.dry.inFlight
}

// An IndexError's text names the index and its cause, never the rule.
func TestIndexError(t *testing.T) {
	err := atIndex(3, &UnknownGroupError{Field: "groups", Index: 0})
	if err.Error() != "rules[3]: rules: unknown group: groups[0]" || !errors.Is(err, ErrUnknownGroup) {
		t.Fatalf("err = %q", err)
	}
	if atIndex(-1, errDown) != errDown || atIndex(2, nil) != nil {
		t.Fatal("atIndex wrapped what names no rule")
	}
	if ruleIndex(errDown) != -1 || ruleIndex(&rules.Error{Code: rules.CodeInvalidRule, Detail: "rules[99999999999]: x"}) != -1 {
		t.Fatal("ruleIndex read an index it should not have")
	}
	if ruleIndex(&rules.Error{Code: rules.CodeDuplicateMask, Detail: "rules[4] and rules[7] mask the same column"}) != 4 {
		t.Fatal("ruleIndex did not read the index")
	}
}

// The helpers' edges that a whole import cannot reach.
func TestCheckHelperEdges(t *testing.T) {
	if index([]int{4, 5}, -1) != -1 || index([]int{4, 5}, 1) != 5 {
		t.Fatal("index")
	}
	if _, err := expectedType(maskRule("nosuch", rules.Mask{Expression: "NULL"}), ordersSchema); rules.CodeOf(err) != rules.CodeUnknownColumn {
		t.Fatalf("expectedType of an unknown column = %v", err)
	}
	if got := (&TypeMismatchError{Expected: "boolean", Actual: "bigint"}).Error(); got != "rules: the expression is of the wrong type: expected boolean, got bigint" {
		t.Fatalf("TypeMismatchError = %q", got)
	}
	rejected := &ExpressionRejectedError{Message: "line 1:1: secret_column cannot be resolved"}
	if strings.Contains(rejected.Error(), "secret") {
		t.Fatalf("the error text carries Trino's message: %q", rejected.Error())
	}
}
