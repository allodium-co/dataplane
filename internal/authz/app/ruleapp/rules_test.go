package ruleapp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/rules"
)

const (
	portableFilter = "region = 'eu'"
	trinoFilter    = "owner = current_user"
	trinoMask      = "'****'"
)

func TestNewRuleService(t *testing.T) {
	w := newWorld()
	full := Config{Identity: w.identity, Access: w.access, Schemas: w.schemas, Groups: w.groups, DryRun: w.dry, Store: w.store, Enforcement: w.enforcement, Gate: w.gate}
	s, err := NewRuleService(full)
	if err != nil || s.maxImport != DefaultMaxImportRules || s.timeout != DefaultImportTimeout || s.concurrency != DefaultDryRunConcurrency {
		t.Fatalf("NewRuleService = %+v, %v; want the defaults", s, err)
	}
	broken := map[string]func(*Config){
		"no identity":      func(c *Config) { c.Identity = nil },
		"no access":        func(c *Config) { c.Access = nil },
		"no schemas":       func(c *Config) { c.Schemas = nil },
		"no groups":        func(c *Config) { c.Groups = nil },
		"no dry runner":    func(c *Config) { c.DryRun = nil },
		"no store":         func(c *Config) { c.Store = nil },
		"no enforcement":   func(c *Config) { c.Enforcement = nil },
		"no write gate":    func(c *Config) { c.Gate = nil },
		"negative cap":     func(c *Config) { c.MaxImportRules = -1 },
		"negative timeout": func(c *Config) { c.ImportTimeout = -time.Second },
		"negative fan-out": func(c *Config) { c.DryRunConcurrency = -1 },
	}
	for name, edit := range broken {
		cfg := full
		edit(&cfg)
		if _, err := NewRuleService(cfg); err == nil {
			t.Errorf("%s: NewRuleService accepted it", name)
		}
	}
}

// call runs one operation of the service as bearer on cat.
type call func(ctx context.Context, s *RuleService, bearer, cat string) error

var operations = map[string]call{
	"list": func(ctx context.Context, s *RuleService, bearer, cat string) error {
		_, err := s.List(ctx, bearer, cat, orders)
		return err
	},
	"create": func(ctx context.Context, s *RuleService, bearer, cat string) error {
		r := filterRule(trinoFilter, "analysts")
		r.Catalog = cat
		_, err := s.Create(ctx, bearer, warehouse, r)
		return err
	},
	"update": func(ctx context.Context, s *RuleService, bearer, cat string) error {
		r := filterRule(trinoFilter, "analysts")
		r.Catalog = cat
		_, err := s.Update(ctx, bearer, warehouse, "rule-1", 1, r)
		return err
	},
	"delete": func(ctx context.Context, s *RuleService, bearer, cat string) error {
		return s.Delete(ctx, bearer, cat, "rule-1", 1)
	},
	"export": func(ctx context.Context, s *RuleService, bearer, cat string) error {
		_, err := s.Export(ctx, bearer, cat, rules.FormatJSON)
		return err
	},
	"import": func(ctx context.Context, s *RuleService, bearer, cat string) error {
		doc := `{"version":1,"catalog":"` + cat + `","rules":[{"namespace":["sales"],"table":"orders","kind":"row_filter","all_readers":false,"groups":["analysts"],"filter":"owner = current_user"}]}`
		_, err := s.Import(ctx, bearer, cat, warehouse, []byte(doc), rules.FormatJSON)
		return err
	},
	"history": func(ctx context.Context, s *RuleService, bearer, cat string) error {
		_, err := s.History(ctx, bearer, cat, HistoryQuery{})
		return err
	},
	"status": func(ctx context.Context, s *RuleService, bearer, cat string) error {
		_, err := s.Status(ctx, bearer, cat)
		return err
	},
}

// gatedOperations are the writes that can leave a catalog with a rule it
// did not have; every other operation never asks the write gate.
var gatedOperations = map[string]bool{"create": true, "update": true, "import": true}

// A closed write gate refuses every write that can add a rule, before any
// schema, group list, dry run or store is touched, and leaves reads,
// exports, history and deletes alone.
func TestClosedGateRefusesOnlyRuleWrites(t *testing.T) {
	codes := []string{CodeSparkEnabled, CodeSparkPrincipalPresent, CodeSparkKeyLive, CodeSparkCheckFailed}
	for _, code := range codes {
		for op, run := range operations {
			if op == "status" {
				continue
			}
			t.Run(code+"/"+op, func(t *testing.T) {
				w := newWorld()
				w.store.rules = []rules.Rule{{ID: "rule-1", Catalog: catalog, Namespace: sales, Table: "orders", Kind: rules.KindRowFilter, AllReaders: true, Filter: portableFilter}}
				w.gate.err = closedBy(code)
				err := run(t.Context(), w.service(), adminTok, catalog)
				if !gatedOperations[op] {
					if err != nil || w.gate.calls != 0 {
						t.Fatalf("err = %v, gate asked %d times; want it to work without the gate", err, w.gate.calls)
					}
					return
				}
				var closed *UnavailableError
				if !errors.As(err, &closed) || !errors.Is(err, ErrRulesUnavailable) || closed.Code != code || closed.Detail == "" {
					t.Fatalf("err = %#v, want the gate's *UnavailableError with code %s", err, code)
				}
				if got := w.touched(); !slices.Equal(got, []string{"gate"}) {
					t.Fatalf("a refused write touched %v, want only the gate", got)
				}
			})
		}
	}
}

// A gate that cannot answer refuses the write as an unavailable port does:
// never as open, and never as one of the caller's own errors.
func TestFailingGateRefusesRuleWrites(t *testing.T) {
	for op := range gatedOperations {
		for name, gateErr := range map[string]error{
			"plain":            errors.New("polaris: HTTP 503"),
			"a caller's error": fmt.Errorf("adapter: %w", ErrForbidden),
			"wrapped refusal":  fmt.Errorf("gate: %w", closedBy(CodeSparkKeyLive)),
			"canceled":         context.Canceled,
			"bare sentinel":    ErrRulesUnavailable,
		} {
			t.Run(op+"/"+name, func(t *testing.T) {
				w := newWorld()
				w.store.rules = []rules.Rule{{ID: "rule-1", Catalog: catalog, Namespace: sales, Table: "orders", Kind: rules.KindRowFilter}}
				w.gate.err = gateErr
				err := operations[op](t.Context(), w.service(), adminTok, catalog)
				var closed *UnavailableError
				if errors.As(gateErr, &closed) {
					if !errors.As(err, &closed) || closed.Code != CodeSparkKeyLive {
						t.Fatalf("err = %v, want the wrapped *UnavailableError", err)
					}
				} else if err == nil || errors.Is(err, ErrForbidden) || errors.Is(err, ErrRulesUnavailable) || errors.Is(err, context.Canceled) {
					t.Fatalf("err = %v, want an opaque unavailable error", err)
				}
				if got := w.touched(); !slices.Equal(got, []string{"gate"}) {
					t.Fatalf("a refused write touched %v, want only the gate", got)
				}
			})
		}
	}
}

// An open gate is asked once per gated write, and the write goes on.
func TestOpenGateIsAskedOncePerWrite(t *testing.T) {
	for op := range gatedOperations {
		w := newWorld()
		w.store.rules = []rules.Rule{{ID: "rule-1", Catalog: catalog, Namespace: sales, Table: "orders", Kind: rules.KindRowFilter}}
		if err := operations[op](t.Context(), w.service(), adminTok, catalog); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		if w.gate.calls != 1 {
			t.Fatalf("%s: gate asked %d times, want once", op, w.gate.calls)
		}
	}
}

func TestUnavailableError(t *testing.T) {
	err := error(closedBy(CodeSparkKeyLive))
	if !errors.Is(err, ErrRulesUnavailable) || errors.Is(err, ErrForbidden) {
		t.Fatalf("errors.Is mismatch for %v", err)
	}
	if got := err.Error(); got != "rules: rules cannot be written on this data plane: spark_key_live" || strings.Contains(got, "admin") {
		t.Fatalf("Error() = %q: want the sentinel and code, not the detail", got)
	}
}

func TestStatus(t *testing.T) {
	tests := []struct {
		name     string
		gateErr  error
		unforced bool // the cluster is not known to enforce NetworkPolicy
		want     RulesStatus
		wantErr  bool
	}{
		{name: "open", want: RulesStatus{RulesAllowed: true}},
		{name: "open gate, not enforced", unforced: true, want: RulesStatus{Reason: ReasonNetworkPolicyNotEnforced}},
		{name: "spark on, not enforced", gateErr: closedBy(CodeSparkEnabled), unforced: true,
			want: RulesStatus{SparkEnabled: true, Reason: ReasonNetworkPolicyNotEnforced}},
		{name: "spark on", gateErr: closedBy(CodeSparkEnabled), want: RulesStatus{SparkEnabled: true, Reason: CodeSparkEnabled}},
		{name: "principal present", gateErr: closedBy(CodeSparkPrincipalPresent), want: RulesStatus{Reason: CodeSparkPrincipalPresent}},
		{name: "key live", gateErr: closedBy(CodeSparkKeyLive), want: RulesStatus{Reason: CodeSparkKeyLive}},
		{name: "check failed", gateErr: closedBy(CodeSparkCheckFailed), want: RulesStatus{Reason: CodeSparkCheckFailed}},
		{name: "gate fails", gateErr: errors.New("boom"), wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld()
			w.gate.err = tc.gateErr
			if tc.unforced {
				w.enforcement.err = errors.New("canary reached Polaris")
			}
			got, err := w.service().Status(t.Context(), adminTok, catalog)
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("Status = %+v, %v; want %+v, error %v", got, err, tc.want, tc.wantErr)
			}
			if errors.Is(err, ErrRulesUnavailable) {
				t.Fatalf("a failing gate reported as closed: %v", err)
			}
			if w.gate.calls != 1 || len(w.store.calls) != 0 {
				t.Fatalf("gate asked %d times, store %v; want the gate once and no store", w.gate.calls, w.store.calls)
			}
		})
	}
}

// A caller who is not a catalog admin, or whose token or authorization
// cannot be checked, is refused before any schema, group list, dry run or
// store is touched.
func TestRefusedCallerTouchesNothing(t *testing.T) {
	tests := []struct {
		name    string
		edit    func(*world)
		bearer  string
		catalog string
		want    error // nil means an unavailable error that is neither
	}{
		{name: "not a catalog admin", bearer: userTok, catalog: catalog, want: ErrForbidden},
		{name: "unknown catalog", bearer: adminTok, catalog: "other", want: ErrForbidden},
		{name: "token does not verify", bearer: "forged", catalog: catalog, want: ErrInvalidToken},
		{name: "no token", bearer: "", catalog: catalog, want: ErrInvalidToken},
		{name: "no subject", edit: func(w *world) { w.identity.noSub = true }, bearer: adminTok, catalog: catalog, want: ErrInvalidToken},
		{name: "key set down", edit: func(w *world) { w.identity.err = errors.New("jwks: HTTP 503") }, bearer: adminTok, catalog: catalog},
		{name: "catalog down", edit: func(w *world) { w.access.err = errDown }, bearer: adminTok, catalog: catalog},
	}
	for _, tc := range tests {
		for op, run := range operations {
			t.Run(tc.name+"/"+op, func(t *testing.T) {
				w := newWorld()
				w.store.rules = []rules.Rule{{ID: "rule-1", Catalog: catalog, Namespace: sales, Table: "orders", Kind: rules.KindRowFilter}}
				if tc.edit != nil {
					tc.edit(w)
				}
				err := run(t.Context(), w.service(), tc.bearer, tc.catalog)
				checkRefusal(t, err, tc.want)
				if got := w.touched(); len(got) != 0 {
					t.Fatalf("a refused caller touched %v", got)
				}
			})
		}
	}
}

func checkRefusal(t *testing.T, err, want error) {
	t.Helper()
	if want != nil {
		if !errors.Is(err, want) {
			t.Fatalf("err = %v, want %v", err, want)
		}
		return
	}
	if err == nil || errors.Is(err, ErrForbidden) || errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v, want an unavailable error", err)
	}
}

// On a cluster not known to enforce the NetworkPolicies rules depend on, a
// catalog admin cannot create a rule, alone or by import: the refusal comes
// before any schema, group list, dry run or store is touched, and says
// nothing of why enforcement is unknown.
func TestNewRulesRefusedWhileNetworkPolicyIsNotEnforced(t *testing.T) {
	for _, op := range []string{"create", "import"} {
		t.Run(op, func(t *testing.T) {
			w := newWorld()
			w.enforcement.err = errCanaryReached
			err := operations[op](t.Context(), w.service(), adminTok, catalog)
			if !errors.Is(err, ErrNetworkPolicyNotEnforced) {
				t.Fatalf("err = %v, want ErrNetworkPolicyNotEnforced", err)
			}
			if strings.Contains(err.Error(), "canary") {
				t.Fatalf("err = %q carries the port's cause", err)
			}
			if got := w.touched(); len(got) != 0 {
				t.Fatalf("a refused %s touched %v", op, got)
			}
			if len(w.store.rules) != 0 {
				t.Fatalf("stored %v", w.store.rules)
			}
		})
	}
}

// Once enforcement is known, create and import ask it and go on.
func TestNewRulesAskForEnforcement(t *testing.T) {
	for _, op := range []string{"create", "import"} {
		t.Run(op, func(t *testing.T) {
			w := newWorld()
			if err := operations[op](t.Context(), w.service(), adminTok, catalog); err != nil {
				t.Fatal(err)
			}
			if w.enforcement.calls != 1 || len(w.store.rules) != 1 {
				t.Fatalf("enforcement asked %d times, %d rules stored; want 1 and 1", w.enforcement.calls, len(w.store.rules))
			}
		})
	}
}

// Who may not manage access learns nothing of the cluster: the catalog
// refuses them before enforcement is asked.
func TestRefusedCallerIsNotToldOfEnforcement(t *testing.T) {
	for _, op := range []string{"create", "import"} {
		t.Run(op, func(t *testing.T) {
			w := newWorld()
			w.enforcement.err = errCanaryReached
			err := operations[op](t.Context(), w.service(), userTok, catalog)
			if !errors.Is(err, ErrForbidden) || w.enforcement.calls != 0 {
				t.Fatalf("err = %v after %d enforcement questions, want ErrForbidden and none", err, w.enforcement.calls)
			}
		})
	}
}

// Changing, removing and reading rules never asks: on a cluster that does
// not enforce NetworkPolicy an admin must still be able to take rules
// away, fix them, and see what there is.
func TestExistingRulesStayManageableWhileNetworkPolicyIsNotEnforced(t *testing.T) {
	for _, op := range []string{"list", "update", "delete", "export", "history"} {
		t.Run(op, func(t *testing.T) {
			w := newWorld()
			w.enforcement.err = errCanaryReached
			stored := filterRule(portableFilter)
			stored.ID, stored.Version = "rule-1", 1
			w.store.rules = []rules.Rule{stored}
			if err := operations[op](t.Context(), w.service(), adminTok, catalog); err != nil {
				t.Fatalf("%s on a cluster without enforcement = %v, want it to work", op, err)
			}
			if w.enforcement.calls != 0 {
				t.Fatalf("%s asked for enforcement %d times, want never", op, w.enforcement.calls)
			}
		})
	}
}

// The catalog is asked with the caller's own token, about the catalog the
// request names.
func TestAuthorizesWithTheCallersToken(t *testing.T) {
	w := newWorld()
	if _, err := w.service().List(t.Context(), adminTok, catalog, orders); err != nil {
		t.Fatal(err)
	}
	if strings.Join(w.access.asked, ",") != catalog+" "+adminTok {
		t.Fatalf("access asked %v", w.access.asked)
	}
}

func TestCreatePortableRuleNeedsNoDryRun(t *testing.T) {
	tests := []struct {
		name      string
		rule      rules.Rule
		warehouse string
	}{
		{name: "row filter, no warehouse", rule: filterRule(portableFilter)},
		{name: "row filter, warehouse named", rule: filterRule(portableFilter, "analysts"), warehouse: warehouse},
		{name: "standard mask", rule: maskRule("email", rules.Mask{Standard: "mask-alphanum"}, "finance"), warehouse: warehouse},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld()
			got, err := w.service().Create(t.Context(), adminTok, tc.warehouse, tc.rule)
			if err != nil {
				t.Fatal(err)
			}
			if got.Label != rules.LabelPortable || got.Iceberg == nil || got.ID == "" || got.UpdatedBy != alice.Name {
				t.Fatalf("created %+v", got)
			}
			if w.dry.count() != 0 {
				t.Fatal("a portable rule was dry-run")
			}
			if w.store.actors[0] != alice {
				t.Fatalf("stored by %+v, want %+v", w.store.actors[0], alice)
			}
			if want := []string{catalog + " [sales] orders " + adminTok}; !slices.Equal(w.schemas.calls, want) {
				t.Fatalf("schema loads %v, want %v", w.schemas.calls, want)
			}
		})
	}
}

func TestCreateTrinoEvaluatedRuleIsDryRun(t *testing.T) {
	tests := []struct {
		name string
		rule rules.Rule
		typ  string
		expr string
	}{
		{name: "row filter", rule: filterRule(trinoFilter, "analysts"), typ: "boolean", expr: trinoFilter},
		{name: "row filter, type in capitals", rule: filterRule(trinoFilter), typ: "BOOLEAN", expr: trinoFilter},
		{name: "mask, unbounded varchar", rule: maskRule("email", rules.Mask{Expression: "lower(email)"}), typ: "varchar", expr: "lower(email)"},
		{name: "mask, string literal", rule: maskRule("email", rules.Mask{Expression: trinoMask}), typ: "varchar(4)", expr: trinoMask},
		{name: "mask, NULL", rule: maskRule("amount", rules.Mask{Expression: "NULL"}), typ: "unknown", expr: "NULL"},
		{name: "mask, decimal", rule: maskRule("amount", rules.Mask{Expression: "round(amount, -2)"}), typ: "decimal(10,2)", expr: "round(amount, -2)"},
		{name: "mask, decimal spaced", rule: maskRule("amount", rules.Mask{Expression: "amount * 0"}), typ: "decimal( 10, 2 )", expr: "amount * 0"},
		{name: "mask, column named ignoring case", rule: maskRule("ID", rules.Mask{Expression: "0"}), typ: "bigint", expr: "0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld()
			w.dry.types = map[string]string{tc.expr: tc.typ}
			got, err := w.service().Create(t.Context(), adminTok, warehouse, tc.rule)
			if err != nil {
				t.Fatal(err)
			}
			if got.Label != rules.LabelTrinoEvaluated || got.Iceberg != nil {
				t.Fatalf("created %+v", got)
			}
			want := DryRunRequest{Warehouse: warehouse, Catalog: catalog, Namespace: sales, Table: "orders", Expression: tc.expr, Bearer: adminTok}
			if len(w.dry.reqs) != 1 || fmt.Sprint(w.dry.reqs[0]) != fmt.Sprint(want) {
				t.Fatalf("dry runs %+v, want %+v", w.dry.reqs, want)
			}
		})
	}
}

// Each way a rule can fail to check maps to its error, and nothing is
// stored.
func TestCreateRefusesARuleThatDoesNotCheck(t *testing.T) {
	rejected := &ExpressionRejectedError{Message: "line 1:9: Column 'nosuch' cannot be resolved"}
	tests := []struct {
		name      string
		rule      rules.Rule
		warehouse string
		edit      func(*world)
		want      error
		code      rules.Code
		mismatch  *TypeMismatchError
		dryRuns   int
	}{
		{name: "invalid rule", rule: filterRule(""), warehouse: warehouse, code: rules.CodeInvalidExpression},
		{name: "unknown column", rule: maskRule("nosuch", rules.Mask{Standard: "mask-alphanum"}), code: rules.CodeUnknownColumn},
		{name: "portable type mismatch", rule: filterRule("id = 'x'"), code: rules.CodeTypeMismatch},
		{name: "unknown group", rule: filterRule(portableFilter, "analysts", "nosuch"), want: &UnknownGroupError{Field: "groups", Index: 1}},
		{name: "unknown unmasked_for group", rule: maskRule("email", rules.Mask{Standard: "mask-alphanum"}, "nosuch"), want: &UnknownGroupError{Field: "unmasked_for", Index: 0}},
		{name: "group list down", rule: filterRule(portableFilter, "analysts"), edit: func(w *world) { w.groups.err = errDown }, want: errDown},
		{name: "table not found", rule: filterRule(portableFilter), edit: schemaErr(fmt.Errorf("polaris: %w", ErrTableNotFound)), want: ErrTableNotFound},
		{name: "table forbidden", rule: filterRule(portableFilter), edit: schemaErr(fmt.Errorf("polaris: %w", ErrTableForbidden)), want: ErrTableForbidden},
		{name: "catalog down loading the table", rule: filterRule(portableFilter), edit: schemaErr(errDown), want: errDown},
		{name: "no warehouse", rule: filterRule(trinoFilter), want: ErrWarehouseRequired},
		{name: "filter not boolean", rule: filterRule("length(owner)"), warehouse: warehouse, edit: dryType("length(owner)", "bigint"),
			mismatch: &TypeMismatchError{Expected: "boolean", Actual: "bigint"}, dryRuns: 1},
		{name: "filter NULL", rule: filterRule("NULL"), warehouse: warehouse, edit: dryType("NULL", "unknown"),
			mismatch: &TypeMismatchError{Expected: "boolean", Actual: "unknown"}, dryRuns: 1},
		{name: "mask of another type", rule: maskRule("email", rules.Mask{Expression: "0"}), warehouse: warehouse, edit: dryType("0", "integer"),
			mismatch: &TypeMismatchError{Expected: "varchar", Actual: "integer"}, dryRuns: 1},
		{name: "mask of another decimal", rule: maskRule("amount", rules.Mask{Expression: "0.5"}), warehouse: warehouse, edit: dryType("0.5", "decimal(1,1)"),
			mismatch: &TypeMismatchError{Expected: "decimal(10,2)", Actual: "decimal(1,1)"}, dryRuns: 1},
		{name: "mask of a bounded varchar for a bigint", rule: maskRule("id", rules.Mask{Expression: trinoMask}), warehouse: warehouse, edit: dryType(trinoMask, "varchar(4)"),
			mismatch: &TypeMismatchError{Expected: "bigint", Actual: "varchar(4)"}, dryRuns: 1},
		{name: "mask expression on a nested column", rule: maskRule("payload", rules.Mask{Expression: "NULL"}), warehouse: warehouse,
			mismatch: &TypeMismatchError{Expected: "a column of a primitive type", Actual: "struct"}},
		{name: "warehouse unavailable", rule: filterRule(trinoFilter), warehouse: warehouse, edit: dryErr(fmt.Errorf("trino: %w", ErrWarehouseUnavailable)), want: ErrWarehouseUnavailable, dryRuns: 1},
		{name: "catalog not queryable", rule: filterRule(trinoFilter), warehouse: warehouse, edit: dryErr(ErrCatalogNotQueryable), want: ErrCatalogNotQueryable, dryRuns: 1},
		{name: "dry run refused", rule: filterRule(trinoFilter), warehouse: warehouse, edit: dryErr(ErrDryRunRefused), want: ErrDryRunRefused, dryRuns: 1},
		{name: "expression rejected", rule: filterRule(trinoFilter), warehouse: warehouse, edit: dryErr(rejected), want: rejected, dryRuns: 1},
		{name: "dry run fails", rule: filterRule(trinoFilter), warehouse: warehouse, edit: dryErr(errDown), want: errDown, dryRuns: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld()
			if tc.edit != nil {
				tc.edit(w)
			}
			_, err := w.service().Create(t.Context(), adminTok, tc.warehouse, tc.rule)
			checkErr(t, err, tc.want, tc.code, tc.mismatch)
			if len(w.store.calls) != 0 {
				t.Fatalf("store called: %v", w.store.calls)
			}
			if w.dry.count() != tc.dryRuns {
				t.Fatalf("%d dry runs, want %d", w.dry.count(), tc.dryRuns)
			}
		})
	}
}

func schemaErr(err error) func(*world) {
	return func(w *world) { w.schemas.errs = map[string]error{"orders": err} }
}

func dryType(expr, typ string) func(*world) {
	return func(w *world) { w.dry.types = map[string]string{expr: typ} }
}

func dryErr(err error) func(*world) {
	return func(w *world) { w.dry.errs = map[string]error{trinoFilter: err} }
}

// checkErr checks err against the one expectation set: a sentinel or
// error value, a model code, or a type mismatch.
func checkErr(t *testing.T, err, want error, code rules.Code, mismatch *TypeMismatchError) {
	t.Helper()
	switch {
	case code != "":
		if rules.CodeOf(err) != code {
			t.Fatalf("err = %v, want code %s", err, code)
		}
	case mismatch != nil:
		var got *TypeMismatchError
		if !errors.As(err, &got) || *got != *mismatch || !errors.Is(err, ErrTypeMismatch) {
			t.Fatalf("err = %v, want %v", err, mismatch)
		}
	default:
		checkWant(t, err, want)
	}
}

func checkWant(t *testing.T, err, want error) {
	t.Helper()
	var group *UnknownGroupError
	var rejected *ExpressionRejectedError
	switch w := want.(type) {
	case *UnknownGroupError:
		if !errors.As(err, &group) || *group != *w || !errors.Is(err, ErrUnknownGroup) || strings.Contains(err.Error(), "nosuch") {
			t.Fatalf("err = %v, want %v naming no group", err, w)
		}
	case *ExpressionRejectedError:
		if !errors.As(err, &rejected) || rejected.Message != w.Message || !errors.Is(err, ErrExpressionRejected) || strings.Contains(err.Error(), "nosuch") {
			t.Fatalf("err = %v, want Trino's message kept out of the error text", err)
		}
	default:
		if !errors.Is(err, want) {
			t.Fatalf("err = %v, want %v", err, want)
		}
	}
}

// Every Iceberg primitive type has the Trino type a mask on it must have.
func TestMaskTypeOfEveryIcebergType(t *testing.T) {
	tests := map[string]string{
		"string": "varchar", "int": "integer", "long": "bigint", "float": "real", "double": "double",
		"boolean": "boolean", "date": "date", "time": "time(6)", "timestamp": "timestamp(6)",
		"timestamptz": "timestamp(6) with time zone", "timestamp_ns": "timestamp(9)",
		"timestamptz_ns": "timestamp(9) with time zone", "decimal(38, 0)": "decimal(38,0)", "decimal(5,5)": "decimal(5,5)",
		"binary": "varbinary", "fixed[16]": "varbinary", "uuid": "uuid",
	}
	for iceberg, trino := range tests {
		got, ok := trinoType(iceberg)
		if !ok || got != trino {
			t.Errorf("trinoType(%q) = %q, %v; want %q", iceberg, got, ok, trino)
		}
		if !fits(rules.KindColumnMask, got, strings.ToUpper(trino)) {
			t.Errorf("a %s mask does not fit a %s column", trino, iceberg)
		}
	}
	for _, nested := range []string{"struct", "list", "map", "variant", "geometry", "decimal(x,2)"} {
		if got, ok := trinoType(nested); ok {
			t.Errorf("trinoType(%q) = %q, want none", nested, got)
		}
	}
}

func TestFits(t *testing.T) {
	tests := []struct {
		kind          rules.Kind
		expected, got string
		want          bool
	}{
		{rules.KindRowFilter, "boolean", "boolean", true},
		{rules.KindRowFilter, "boolean", "unknown", false},
		{rules.KindRowFilter, "boolean", "varchar", false},
		{rules.KindColumnMask, "varchar", "varchar(10)", true},
		{rules.KindColumnMask, "varchar", "varchar(x)", false},
		{rules.KindColumnMask, "varchar", "char(4)", false},
		{rules.KindColumnMask, "bigint", "integer", false},
		{rules.KindColumnMask, "timestamp(6) with time zone", "timestamp(6)  WITH TIME ZONE", true},
		{rules.KindColumnMask, "timestamp(6) with time zone", "timestamp(3) with time zone", false},
		{rules.KindColumnMask, "uuid", "unknown", true},
	}
	for _, tc := range tests {
		if got := fits(tc.kind, tc.expected, tc.got); got != tc.want {
			t.Errorf("fits(%s, %q, %q) = %v, want %v", tc.kind, tc.expected, tc.got, got, tc.want)
		}
	}
}

func TestCreateStoreErrors(t *testing.T) {
	for _, want := range []error{ErrDuplicateMask, errDown} {
		w := newWorld()
		w.store.err = want
		_, err := w.service().Create(t.Context(), adminTok, "", maskRule("email", rules.Mask{Standard: "mask-alphanum"}))
		if !errors.Is(err, want) {
			t.Errorf("err = %v, want %v", err, want)
		}
	}
}

func TestList(t *testing.T) {
	w := newWorld()
	s := w.service()
	created, err := s.Create(t.Context(), adminTok, "", filterRule(portableFilter))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(t.Context(), adminTok, "", onTable(filterRule(portableFilter), "customers")); err != nil {
		t.Fatal(err)
	}
	got, err := s.List(t.Context(), adminTok, catalog, orders)
	if err != nil || len(got) != 1 || got[0].ID != created.ID || got[0].Label != rules.LabelPortable {
		t.Fatalf("List = %+v, %v", got, err)
	}
}

func TestUpdate(t *testing.T) {
	stored := maskRule("email", rules.Mask{Standard: "mask-alphanum"})
	stored.ID, stored.Version = "rule-1", 3
	tests := []struct {
		name string
		rule rules.Rule
		id   string
		want error
		code rules.Code
	}{
		{name: "new mask", rule: maskRule("email", rules.Mask{Expression: trinoMask}), id: "rule-1"},
		{name: "another column", rule: maskRule("region", rules.Mask{Standard: "show-first-4"}), id: "rule-1"},
		{name: "no such rule", rule: maskRule("email", rules.Mask{Expression: trinoMask}), id: "rule-2", want: ErrRuleNotFound},
		{name: "another table", rule: onTable(maskRule("email", rules.Mask{Expression: trinoMask}), "customers"), id: "rule-1", code: rules.CodeInvalidRule},
		{name: "another namespace", rule: func() rules.Rule {
			r := maskRule("email", rules.Mask{Expression: trinoMask})
			r.Namespace = []string{"sales", "eu"}
			return r
		}(), id: "rule-1", code: rules.CodeInvalidRule},
		{name: "another kind", rule: filterRule(portableFilter), id: "rule-1", code: rules.CodeInvalidRule},
		{name: "does not check", rule: maskRule("nosuch", rules.Mask{Standard: "mask-alphanum"}), id: "rule-1", code: rules.CodeUnknownColumn},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld()
			w.store.rules = []rules.Rule{stored}
			w.dry.types = map[string]string{trinoMask: "varchar(4)"}
			got, err := w.service().Update(t.Context(), adminTok, warehouse, tc.id, 3, tc.rule)
			if tc.want != nil || tc.code != "" {
				checkErr(t, err, tc.want, tc.code, nil)
				if slices.ContainsFunc(w.store.calls, func(c string) bool { return strings.HasPrefix(c, "Update") }) {
					t.Fatal("the store was asked to update")
				}
				return
			}
			if err != nil || got.Version != 4 || got.Label == "" || w.store.calls[1] != "Update rule-1 3" || w.store.actors[1] != alice {
				t.Fatalf("Update = %+v, %v; store %v by %v", got, err, w.store.calls, w.store.actors)
			}
		})
	}
}

func TestUpdateVersionConflict(t *testing.T) {
	w := newWorld()
	s := w.service()
	created, err := s.Create(t.Context(), adminTok, "", filterRule(portableFilter))
	if err != nil {
		t.Fatal(err)
	}
	w.store.err = ErrVersionConflict
	w.store.calls = nil
	// The fake fails every call; Get is first and carries the conflict too,
	// which is enough to see it passed through untouched.
	if _, err := s.Update(t.Context(), adminTok, "", created.ID, 9, filterRule(portableFilter)); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("err = %v, want ErrVersionConflict", err)
	}
}

func TestDelete(t *testing.T) {
	w := newWorld()
	if err := w.service().Delete(t.Context(), adminTok, catalog, "rule-7", 2); err != nil {
		t.Fatal(err)
	}
	if strings.Join(w.store.calls, ",") != "Delete lakehouse rule-7 2" || w.store.actors[0] != alice {
		t.Fatalf("store %v by %v", w.store.calls, w.store.actors)
	}
	w.store.err = ErrRuleNotFound
	if err := w.service().Delete(t.Context(), adminTok, catalog, "rule-7", 2); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestHistoryPages(t *testing.T) {
	changes := make([]Change, 5)
	for i := range changes {
		changes[i] = Change{Seq: int64(50 - i), RuleID: "rule-1", Action: ActionUpdate}
	}
	tests := []struct {
		name      string
		limit     int
		wantLimit int
		wantN     int
		wantNext  int64
	}{
		{name: "default limit, last page", limit: 0, wantLimit: DefaultHistoryLimit, wantN: 5},
		{name: "full page", limit: 3, wantLimit: 3, wantN: 3, wantNext: 48},
		{name: "exactly the rest", limit: 5, wantLimit: 5, wantN: 5, wantNext: 46},
		{name: "capped", limit: 10_000, wantLimit: MaxHistoryLimit, wantN: 5},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld()
			w.store.changes = changes
			q := HistoryQuery{Table: &orders, RuleID: "rule-1", Before: 51, Limit: tc.limit}
			page, err := w.service().History(t.Context(), adminTok, catalog, q)
			if err != nil || len(page.Changes) != tc.wantN || page.NextBefore != tc.wantNext {
				t.Fatalf("History = %+v, %v", page, err)
			}
			got := w.store.queries[0]
			if got.Limit != tc.wantLimit || got.Table != &orders || got.RuleID != "rule-1" || got.Before != 51 {
				t.Fatalf("store queried with %+v", got)
			}
		})
	}
	w := newWorld()
	w.store.err = errDown
	if _, err := w.service().History(t.Context(), adminTok, catalog, HistoryQuery{}); !errors.Is(err, errDown) {
		t.Fatalf("err = %v", err)
	}
}

func TestExport(t *testing.T) {
	for _, f := range []rules.Format{rules.FormatJSON, rules.FormatYAML} {
		t.Run(string(f), func(t *testing.T) {
			w := newWorld()
			s := w.service()
			for _, r := range []rules.Rule{filterRule(portableFilter), maskRule("email", rules.Mask{Expression: trinoMask})} {
				w.dry.types = map[string]string{trinoMask: "varchar(4)"}
				if _, err := s.Create(t.Context(), adminTok, warehouse, r); err != nil {
					t.Fatal(err)
				}
			}
			data, err := s.Export(t.Context(), adminTok, catalog, f)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := rules.DecodeDocument(data, f)
			if err != nil || doc.Catalog != catalog || len(doc.Rules) != 2 {
				t.Fatalf("export decodes to %+v, %v", doc, err)
			}
			for _, want := range []string{"portable", "trino-evaluated", "rule-1"} {
				if !strings.Contains(string(data), want) {
					t.Errorf("export lacks %q:\n%s", want, data)
				}
			}
		})
	}
}

func TestExportErrors(t *testing.T) {
	w := newWorld()
	w.store.err = errDown
	if _, err := w.service().Export(t.Context(), adminTok, catalog, rules.FormatJSON); !errors.Is(err, errDown) {
		t.Fatalf("err = %v", err)
	}
	w = newWorld()
	w.store.rules = []rules.Rule{{Catalog: catalog, Kind: "bogus"}}
	if _, err := w.service().Export(t.Context(), adminTok, catalog, rules.FormatJSON); err == nil || rules.CodeOf(err) != "" {
		t.Fatalf("err = %v, want an unavailable error", err)
	}
}
