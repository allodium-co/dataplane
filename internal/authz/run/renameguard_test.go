package run

import (
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
)

// renameGuardSpy records the rule tables it is given.
type renameGuardSpy struct {
	tables app.RuleTables
	calls  int
}

func (s *renameGuardSpy) EnableRenameGuard(tables app.RuleTables) error {
	s.calls++
	s.tables = tables
	return nil
}

// The rename guard is on exactly when there is a rule store, and enabling
// it never dials Postgres.
func TestEnableRenameGuard(t *testing.T) {
	t.Run("off without a rule store", func(t *testing.T) {
		spy := &renameGuardSpy{}
		if err := enableRenameGuard(spy, nil); err != nil || spy.calls != 0 {
			t.Fatalf("enableRenameGuard = %v after %d calls, want nothing enabled", err, spy.calls)
		}
	})
	t.Run("on the rule store, without dialling", func(t *testing.T) {
		db := newRefusingDB(t)
		store, closeStore, err := openRuleStore(rulesConfig(t, db.addr()))
		if err != nil {
			t.Fatal(err)
		}
		defer closeStore()
		spy := &renameGuardSpy{}
		if err := enableRenameGuard(spy, store); err != nil || spy.calls != 1 {
			t.Fatalf("enableRenameGuard = %v after %d calls, want it enabled once", err, spy.calls)
		}
		if rt, ok := spy.tables.(ruleTables); !ok || rt.rules != store {
			t.Fatalf("rule tables = %#v, want the rule store", spy.tables)
		}
		if n := db.count(); n != 0 {
			t.Fatalf("enabling the guard dialled Postgres %d times, want none", n)
		}
	})
	t.Run("accepted by the real checker", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(baseEnv()))
		if err != nil {
			t.Fatal(err)
		}
		keys, err := newKeySource(cfg, os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		checker, err := app.NewChecker(cfg.Policy, keys, fakeReplay{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		store, closeStore, err := openRuleStore(rulesConfig(t, newRefusingDB(t).addr()))
		if err != nil {
			t.Fatal(err)
		}
		defer closeStore()
		if err := enableRenameGuard(checker, store); err != nil {
			t.Fatalf("enableRenameGuard = %v", err)
		}
	})
}

// fakeCatalogRules answers ListCatalog with records or err.
type fakeCatalogRules struct {
	records []rulestore.Record
	err     error
	asked   []string
}

func (f *fakeCatalogRules) ListCatalog(_ context.Context, catalog string) ([]rulestore.Record, error) {
	f.asked = append(f.asked, catalog)
	return f.records, f.err
}

// ruleTables names each table a catalog's rules are stored under once, as
// the store spells it; matching names the way Trino does is the checker's.
func TestRuleTables(t *testing.T) {
	rec := func(id string, ns []string, table string) rulestore.Record {
		return rulestore.Record{ID: id, Key: rulestore.Key{Catalog: "acme", Namespace: ns, Table: table}}
	}
	t.Run("distinct tables", func(t *testing.T) {
		rules := &fakeCatalogRules{records: []rulestore.Record{
			rec("r1", []string{"sales"}, "orders"),
			rec("r2", []string{"sales"}, "orders"),
			rec("r3", []string{"Sales"}, "Orders"),
			rec("r4", []string{"a", "b"}, "t"),
			rec("r5", []string{"a.b"}, "t"),
		}}
		got, err := ruleTables{rules}.RuleTables(t.Context(), "acme")
		if err != nil {
			t.Fatal(err)
		}
		want := []domain.TableName{
			{Namespace: []string{"sales"}, Name: "orders"},
			{Namespace: []string{"Sales"}, Name: "Orders"},
			{Namespace: []string{"a", "b"}, Name: "t"},
			{Namespace: []string{"a.b"}, Name: "t"},
		}
		if !reflect.DeepEqual(got, want) || !slices.Equal(rules.asked, []string{"acme"}) {
			t.Fatalf("RuleTables = %v after asking %q, want %v for acme", got, rules.asked, want)
		}
	})
	t.Run("a catalog without rules", func(t *testing.T) {
		got, err := ruleTables{&fakeCatalogRules{}}.RuleTables(t.Context(), "acme")
		if err != nil || len(got) != 0 {
			t.Fatalf("RuleTables = %v, %v; want none", got, err)
		}
	})
	t.Run("the store's error passes on", func(t *testing.T) {
		storeErr := errors.New("rulestore: list catalog: connection refused")
		if _, err := (ruleTables{&fakeCatalogRules{err: storeErr}}).RuleTables(t.Context(), "acme"); !errors.Is(err, storeErr) {
			t.Fatalf("err = %v, want the store's", err)
		}
	})
}
