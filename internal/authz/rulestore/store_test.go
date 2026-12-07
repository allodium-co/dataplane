package rulestore

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/allodium-co/dataplane/internal/pgtest"
)

const catalog = "lakehouse"

var (
	alice = Actor{Subject: "sub-alice", Name: "alice@example.com"}
	bob   = Actor{Subject: "sub-bob", Name: "bob@example.com"}

	orders    = Key{Catalog: catalog, Namespace: []string{"sales", "eu"}, Table: "orders"}
	customers = Key{Catalog: catalog, Namespace: []string{"sales"}, Table: "customers"}
)

// writePassword writes the verifier's password to a file, as the Secret
// mount holds it, with the trailing newline a hand-made Secret has.
func writePassword(t *testing.T, path, password string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(password+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// openStore opens a Store as the verifier against the test server.
func openStore(t *testing.T, passwordFile string) *Store {
	t.Helper()
	cfg := pgtest.Admin(t)
	s, err := Open(Config{Host: cfg.Host, Port: int(cfg.Port), Database: Database, User: VerifierRole, PasswordFile: passwordFile})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

// freshStore is the store as the verifier sees it: installed by the real
// Setup, emptied, and opened as access_rules_verifier with its password
// read from a file.
func freshStore(t *testing.T) *Store {
	t.Helper()
	if err := Setup(t.Context(), pgtest.Admin(t), verifierPassword); err != nil {
		t.Fatalf("setup: %v", err)
	}
	admin := pgtest.AdminConn(t, Database)
	if _, err := admin.Exec(t.Context(), "TRUNCATE access_rules.rules, access_rules.history RESTART IDENTITY"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "password")
	writePassword(t, path, verifierPassword)
	return openStore(t, path)
}

func rowFilter(k Key, body string) Record {
	return Record{Key: k, Kind: KindRowFilter, Body: json.RawMessage(body)}
}

func mask(k Key, column, body string) Record {
	return Record{Key: k, Kind: KindColumnMask, MaskKey: column, Body: json.RawMessage(body)}
}

func mustCreate(t *testing.T, s *Store, r Record) Record {
	t.Helper()
	out, err := s.Create(t.Context(), r, alice)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return out
}

func history(t *testing.T, s *Store, q HistoryQuery) []Change {
	t.Helper()
	changes, err := s.History(t.Context(), catalog, q)
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	return changes
}

func ids(recs []Record) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = r.ID
	}
	return out
}

func requireErr(t *testing.T, err, want error, what string) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: got %v, want %v", what, err, want)
	}
}

func requireJSON(t *testing.T, got json.RawMessage, want, what string) {
	t.Helper()
	if want == "" {
		if got != nil {
			t.Errorf("%s = %s, want NULL", what, got)
		}
		return
	}
	if string(got) != want {
		t.Errorf("%s = %s, want %s", what, got, want)
	}
}

// requireChange checks a history row's action, rule, actor and bodies; an
// empty previous or next is NULL.
func requireChange(t *testing.T, c Change, action, ruleID string, a Actor, previous, next string) {
	t.Helper()
	if c.Action != action || c.RuleID != ruleID || c.Actor != a {
		t.Errorf("change %d = %s of %s by %+v, want %s of %s by %+v", c.Seq, c.Action, c.RuleID, c.Actor, action, ruleID, a)
	}
	requireJSON(t, c.Previous, previous, "previous")
	requireJSON(t, c.New, next, "new")
}

func TestCreateGetList(t *testing.T) {
	s := freshStore(t)
	ctx := t.Context()
	// Postgres normalizes a body: key order and whitespace do not survive.
	filter := mustCreate(t, s, rowFilter(orders, `{"expr": "region = 'eu'",  "applies_to": "all"}`))
	m := mustCreate(t, s, mask(orders, "card", `{"expr":"'****'"}`))
	other := mustCreate(t, s, rowFilter(customers, `{"expr":"true"}`))
	elsewhere, err := s.Create(ctx, rowFilter(Key{Catalog: "other", Namespace: orders.Namespace, Table: "orders"}, `{}`), alice)
	if err != nil {
		t.Fatal(err)
	}

	if filter.Version != 1 || filter.UpdatedBy != alice.Name || filter.UpdatedAt.IsZero() || !validID(filter.ID) {
		t.Errorf("created %+v", filter)
	}
	requireJSON(t, filter.Body, `{"expr": "region = 'eu'", "applies_to": "all"}`, "normalized body")

	got, err := s.Get(ctx, catalog, m.ID)
	if err != nil || got.MaskKey != "card" || got.Kind != KindColumnMask || got.Table != "orders" || len(got.Namespace) != 2 {
		t.Errorf("get = %+v, %v", got, err)
	}
	for _, id := range []string{elsewhere.ID, "00000000-0000-4000-8000-000000000000", "not-a-uuid", strings.ToUpper(m.ID) + "x"} {
		_, err := s.Get(ctx, catalog, id)
		requireErr(t, err, ErrNotFound, "get "+id)
	}

	list, err := s.List(ctx, orders)
	if err != nil || strings.Join(ids(list), ",") != filter.ID+","+m.ID {
		t.Errorf("list orders = %v, %v; want the filter, then the mask", ids(list), err)
	}
	all, err := s.ListCatalog(ctx, catalog)
	if err != nil || strings.Join(ids(all), ",") != other.ID+","+filter.ID+","+m.ID {
		t.Errorf("list catalog = %v, %v", ids(all), err)
	}
	if list, err := s.List(ctx, Key{Catalog: catalog, Table: "orders"}); err != nil || len(list) != 0 {
		t.Errorf("list of orders in the root namespace = %v, %v", ids(list), err)
	}

	changes := history(t, s, HistoryQuery{})
	if len(changes) != 3 {
		t.Fatalf("history has %d changes, want 3", len(changes))
	}
	requireChange(t, changes[0], ActionCreate, other.ID, alice, "", `{"expr": "true"}`)
	requireChange(t, changes[2], ActionCreate, filter.ID, alice, "", string(filter.Body))
	// The rule's updated_at and its history row's time are one statement_timestamp().
	if !changes[2].At.Equal(filter.UpdatedAt) || changes[2].Key.Table != "orders" || changes[2].Key.Catalog != catalog {
		t.Errorf("first change = %+v", changes[2])
	}
}

func TestCreateRefusesASecondMaskForAColumn(t *testing.T) {
	s := freshStore(t)
	mustCreate(t, s, mask(orders, "card", `{"v":1}`))
	_, err := s.Create(t.Context(), mask(orders, "card", `{"v":2}`), alice)
	requireErr(t, err, ErrDuplicateMask, "second mask on orders.card")
	mustCreate(t, s, mask(customers, "card", `{"v":3}`))
	mustCreate(t, s, mask(orders, "iban", `{"v":4}`))
	if n := len(history(t, s, HistoryQuery{})); n != 3 {
		t.Errorf("history has %d changes, want 3: the refused create left one", n)
	}
}

func TestCreateRefusesInvalidInput(t *testing.T) {
	s := freshStore(t)
	for _, tc := range []struct {
		name  string
		r     Record
		actor Actor
	}{
		{"no catalog", rowFilter(Key{Table: "t"}, `{}`), alice},
		{"no table", rowFilter(Key{Catalog: catalog}, `{}`), alice},
		{"unknown kind", Record{Key: orders, Kind: "row_mask", Body: json.RawMessage(`{}`)}, alice},
		{"row filter with a mask key", Record{Key: orders, Kind: KindRowFilter, MaskKey: "c", Body: json.RawMessage(`{}`)}, alice},
		{"mask without a mask key", Record{Key: orders, Kind: KindColumnMask, Body: json.RawMessage(`{}`)}, alice},
		{"body not JSON", rowFilter(orders, `{`), alice},
		{"no body", rowFilter(orders, ``), alice},
		{"no actor", rowFilter(orders, `{}`), Actor{Name: "anonymous"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Create(t.Context(), tc.r, tc.actor)
			requireErr(t, err, errInvalid, tc.name)
		})
	}
}

// An error the store returns is logged, so it never quotes a body, a
// catalog or a table, even when Postgres's own message would.
func TestErrorsQuoteNoRuleContent(t *testing.T) {
	s := freshStore(t)
	// Valid JSON that jsonb refuses.
	_, err := s.Create(t.Context(), rowFilter(Key{Catalog: "secret-catalog", Table: "secret-table"}, `{"secret-body":"\u0000"}`), alice)
	if err == nil {
		t.Fatal("create with a NUL in the body succeeded")
	}
	for _, leak := range []string{"secret", `\u0000`} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error quotes %q: %v", leak, err)
		}
	}
	if !strings.Contains(err.Error(), "SQLSTATE 22") {
		t.Errorf("error lacks the SQLSTATE: %v", err)
	}
}

func TestUpdate(t *testing.T) {
	s := freshStore(t)
	ctx := t.Context()
	m := mustCreate(t, s, mask(orders, "card", `{"v":1}`))
	mustCreate(t, s, mask(orders, "iban", `{"v":1}`))
	filter := mustCreate(t, s, rowFilter(orders, `{"f":1}`))

	got, err := s.Update(ctx, catalog, m.ID, 1, json.RawMessage(`{"v": 2}`), "card_number", bob)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if got.ID != m.ID || got.Version != 2 || got.MaskKey != "card_number" || got.UpdatedBy != bob.Name || got.UpdatedAt.Before(m.UpdatedAt) ||
		got.Kind != KindColumnMask || got.Table != "orders" {
		t.Errorf("updated = %+v", got)
	}
	requireJSON(t, got.Body, `{"v": 2}`, "updated body")
	changes := history(t, s, HistoryQuery{RuleID: m.ID})
	if len(changes) != 2 {
		t.Fatalf("rule history has %d changes, want 2", len(changes))
	}
	requireChange(t, changes[0], ActionUpdate, m.ID, bob, `{"v": 1}`, `{"v": 2}`)
	if !changes[0].At.Equal(got.UpdatedAt) {
		t.Errorf("update recorded at %s, rule updated at %s", changes[0].At, got.UpdatedAt)
	}

	for _, tc := range []struct {
		name    string
		catalog string
		id      string
		version int64
		maskKey string
		want    error
	}{
		{"stale version", catalog, m.ID, 1, "card_number", ErrVersionConflict},
		{"future version", catalog, m.ID, 3, "card_number", ErrVersionConflict},
		{"another catalog", "other", m.ID, 2, "card_number", ErrNotFound},
		{"no such rule", catalog, "00000000-0000-4000-8000-000000000000", 1, "c", ErrNotFound},
		{"malformed id", catalog, "1; DROP TABLE x", 1, "c", ErrNotFound},
		{"onto a column with a mask", catalog, m.ID, 2, "iban", ErrDuplicateMask},
		{"a mask without a mask key", catalog, m.ID, 2, "", errInvalid},
		{"a row filter with a mask key", catalog, filter.ID, 1, "c", errInvalid},
	} {
		_, err := s.Update(ctx, tc.catalog, tc.id, tc.version, json.RawMessage(`{"v":3}`), tc.maskKey, bob)
		requireErr(t, err, tc.want, tc.name)
	}
	_, err = s.Update(ctx, catalog, m.ID, 2, json.RawMessage(`not json`), "card_number", bob)
	requireErr(t, err, errInvalid, "a body that is not JSON")
	if n := len(history(t, s, HistoryQuery{})); n != 4 {
		t.Errorf("history has %d changes, want 4: a refused update left one", n)
	}
}

func TestDelete(t *testing.T) {
	s := freshStore(t)
	ctx := t.Context()
	r := mustCreate(t, s, rowFilter(orders, `{"f":1}`))
	requireErr(t, s.Delete(ctx, catalog, r.ID, 2, bob), ErrVersionConflict, "delete at a stale version")
	requireErr(t, s.Delete(ctx, "other", r.ID, 1, bob), ErrNotFound, "delete from another catalog")
	requireErr(t, s.Delete(ctx, catalog, "nope", 1, bob), ErrNotFound, "delete a malformed id")
	requireErr(t, s.Delete(ctx, catalog, r.ID, 1, Actor{}), errInvalid, "delete with no actor")
	if err := s.Delete(ctx, catalog, r.ID, 1, bob); err != nil {
		t.Fatalf("delete: %v", err)
	}
	_, err := s.Get(ctx, catalog, r.ID)
	requireErr(t, err, ErrNotFound, "get after delete")
	requireErr(t, s.Delete(ctx, catalog, r.ID, 1, bob), ErrNotFound, "delete again")
	changes := history(t, s, HistoryQuery{})
	if len(changes) != 2 {
		t.Fatalf("history has %d changes, want 2", len(changes))
	}
	requireChange(t, changes[0], ActionDelete, r.ID, bob, `{"f": 1}`, "")
}

// HasAnyRule sees a rule of any catalog, and none once the last is gone.
func TestHasAnyRule(t *testing.T) {
	s := freshStore(t)
	ctx := t.Context()
	requireAnyRule := func(want bool, what string) {
		t.Helper()
		got, err := s.HasAnyRule(ctx)
		if err != nil || got != want {
			t.Fatalf("%s: HasAnyRule = %v, %v; want %v", what, got, err, want)
		}
	}
	requireAnyRule(false, "an empty store")
	other := customers
	other.Catalog = "other"
	r := mustCreate(t, s, mask(other, "email", `{"m":1}`))
	requireAnyRule(true, "a mask in another catalog")
	if err := s.Delete(ctx, other.Catalog, r.ID, 1, bob); err != nil {
		t.Fatalf("delete: %v", err)
	}
	requireAnyRule(false, "after its delete")
	mustCreate(t, s, rowFilter(orders, `{"f":1}`))
	requireAnyRule(true, "a row filter")
}

func TestHasAnyRuleStoreDown(t *testing.T) {
	s := freshStore(t)
	s.Close()
	if got, err := s.HasAnyRule(t.Context()); got || err == nil || !strings.HasPrefix(err.Error(), "rulestore: has any rule: ") {
		t.Fatalf("HasAnyRule on a closed pool = %v, %v; want an error", got, err)
	}
}

// Editors racing on one rule at the same version: exactly one wins, and
// every other gets a version conflict rather than overwriting it.
func TestConcurrentUpdatesOneWins(t *testing.T) {
	s := freshStore(t)
	r := mustCreate(t, s, mask(orders, "card", `{"v":0}`))
	const editors = 8
	var wins, conflicts atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range editors {
		wg.Go(func() {
			<-start
			_, err := s.Update(t.Context(), catalog, r.ID, 1, json.RawMessage(`{"v":`+strconv.Itoa(i)+`}`), "card", bob)
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, ErrVersionConflict):
				conflicts.Add(1)
			default:
				t.Errorf("update: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != editors-1 {
		t.Errorf("%d wins and %d conflicts, want 1 and %d", wins.Load(), conflicts.Load(), editors-1)
	}
	got, err := s.Get(t.Context(), catalog, r.ID)
	if err != nil || got.Version != 2 {
		t.Errorf("rule after the race = %+v, %v; want version 2", got, err)
	}
	if n := len(history(t, s, HistoryQuery{RuleID: r.ID})); n != 2 {
		t.Errorf("rule history has %d changes, want a create and one update", n)
	}
}

func TestReplaceCatalog(t *testing.T) {
	s := freshStore(t)
	ctx := t.Context()
	keptMask := mustCreate(t, s, mask(orders, "card", `{"a":1,"b":2}`))
	changedMask := mustCreate(t, s, mask(orders, "iban", `{"v":1}`))
	keptFilter := mustCreate(t, s, rowFilter(orders, `{"f":"p"}`))
	goneFilter := mustCreate(t, s, rowFilter(orders, `{"f":"q"}`))
	elsewhere, err := s.Create(ctx, rowFilter(Key{Catalog: "other", Table: "orders"}, `{"f":"q"}`), alice)
	if err != nil {
		t.Fatal(err)
	}
	before := len(history(t, s, HistoryQuery{}))

	desired := []Record{
		mask(orders, "card", `{ "b": 2, "a": 1 }`), // the same body, written differently
		mask(orders, "iban", `{"v":2}`),
		rowFilter(orders, `{"f": "p"}`),
		rowFilter(orders, `{"f":"r"}`),
		mask(customers, "email", `{"m":1}`),
	}
	res, err := s.ReplaceCatalog(ctx, catalog, desired, bob)
	if err != nil {
		t.Fatalf("replace: %v", err)
	}
	if res.Created != 2 || res.Updated != 1 || res.Deleted != 1 || res.Unchanged != 2 || len(res.Rules) != 5 {
		t.Errorf("replace = %+v, want 2 created, 1 updated, 1 deleted, 2 unchanged and 5 rules", res)
	}
	for _, kept := range []Record{keptMask, keptFilter} {
		got, err := s.Get(ctx, catalog, kept.ID)
		if err != nil || got.Version != 1 || !got.UpdatedAt.Equal(kept.UpdatedAt) {
			t.Errorf("kept rule = %+v, %v; want it untouched", got, err)
		}
	}
	if got, err := s.Get(ctx, catalog, changedMask.ID); err != nil || got.Version != 2 || got.UpdatedBy != bob.Name {
		t.Errorf("changed mask = %+v, %v; want version 2 by bob", got, err)
	}
	_, err = s.Get(ctx, catalog, goneFilter.ID)
	requireErr(t, err, ErrNotFound, "the filter left out of the import")
	if _, err := s.Get(ctx, "other", elsewhere.ID); err != nil {
		t.Errorf("another catalog's rule: %v", err)
	}

	changes := history(t, s, HistoryQuery{})
	if added := len(changes) - before; added != 4 {
		t.Fatalf("replace added %d history rows, want 4", added)
	}
	actions := map[string]int{}
	for _, c := range changes[:4] {
		actions[c.Action]++
		if c.Actor != bob {
			t.Errorf("change by %+v, want bob", c.Actor)
		}
	}
	if actions[ActionCreate] != 2 || actions[ActionUpdate] != 1 || actions[ActionDelete] != 1 {
		t.Errorf("replace recorded %v", actions)
	}

	// Importing the catalog's own export changes and records nothing.
	again, err := s.ReplaceCatalog(ctx, catalog, res.Rules, alice)
	if err != nil {
		t.Fatalf("second replace: %v", err)
	}
	if again.Unchanged != 5 || again.Created+again.Updated+again.Deleted != 0 {
		t.Errorf("second replace = %+v, want 5 unchanged", again)
	}
	if n := len(history(t, s, HistoryQuery{})); n != len(changes) {
		t.Errorf("second replace added %d history rows", n-len(changes))
	}

	// Replacing with nothing empties the catalog.
	empty, err := s.ReplaceCatalog(ctx, catalog, nil, alice)
	if err != nil || empty.Deleted != 5 || len(empty.Rules) != 0 {
		t.Errorf("replace with nothing = %+v, %v", empty, err)
	}
}

// A replace that fails partway leaves the catalog and its history as they
// were.
func TestReplaceCatalogIsAllOrNothing(t *testing.T) {
	s := freshStore(t)
	ctx := t.Context()
	mustCreate(t, s, mask(orders, "card", `{"v":1}`))
	mustCreate(t, s, rowFilter(orders, `{"f":1}`))
	before, err := s.ListCatalog(ctx, catalog)
	if err != nil {
		t.Fatal(err)
	}
	historyBefore := len(history(t, s, HistoryQuery{}))

	for _, tc := range []struct {
		name    string
		desired []Record
		want    error
	}{
		{"two masks for one column", []Record{
			mask(orders, "card", `{"v":2}`),
			rowFilter(customers, `{"f":2}`),
			mask(customers, "email", `{"m":1}`),
			mask(customers, "email", `{"m":2}`),
		}, ErrDuplicateMask},
		{"a rule for another catalog", []Record{rowFilter(Key{Catalog: "other", Table: "t"}, `{}`)}, errInvalid},
		{"an invalid rule", []Record{rowFilter(customers, `{}`), {Key: orders, Kind: KindColumnMask, Body: json.RawMessage(`{}`)}}, errInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.ReplaceCatalog(ctx, catalog, tc.desired, bob)
			requireErr(t, err, tc.want, "replace")
			after, err := s.ListCatalog(ctx, catalog)
			if err != nil || strings.Join(ids(after), ",") != strings.Join(ids(before), ",") || after[0].Version != 1 {
				t.Errorf("catalog after a failed replace = %+v, %v", after, err)
			}
			if n := len(history(t, s, HistoryQuery{})); n != historyBefore {
				t.Errorf("a failed replace left %d history rows", n-historyBefore)
			}
		})
	}
	_, err = s.ReplaceCatalog(ctx, catalog, nil, Actor{})
	requireErr(t, err, errInvalid, "replace with no actor")
}

func TestHistoryFilters(t *testing.T) {
	s := freshStore(t)
	ctx := t.Context()
	a := mustCreate(t, s, rowFilter(orders, `{"n":1}`))
	b := mustCreate(t, s, rowFilter(customers, `{"n":2}`))
	if _, err := s.Update(ctx, catalog, a.ID, 1, json.RawMessage(`{"n":3}`), "", bob); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, rowFilter(Key{Catalog: "other", Namespace: orders.Namespace, Table: "orders"}, `{}`), alice); err != nil {
		t.Fatal(err)
	}

	seqs := func(changes []Change) []int64 {
		out := make([]int64, len(changes))
		for i, c := range changes {
			out[i] = c.Seq
		}
		return out
	}
	all := history(t, s, HistoryQuery{})
	if len(all) != 3 || all[0].Seq <= all[1].Seq || all[1].Seq <= all[2].Seq {
		t.Fatalf("catalog history = %v, want three changes newest first", seqs(all))
	}
	for _, tc := range []struct {
		name string
		q    HistoryQuery
		want []int64
	}{
		{"one table", HistoryQuery{Key: &orders}, []int64{all[0].Seq, all[2].Seq}},
		{"one table, root namespace", HistoryQuery{Key: &Key{Table: "orders"}}, []int64{}},
		{"one rule", HistoryQuery{RuleID: b.ID}, []int64{all[1].Seq}},
		{"a malformed rule id", HistoryQuery{RuleID: "x"}, []int64{}},
		{"a page", HistoryQuery{Limit: 2}, []int64{all[0].Seq, all[1].Seq}},
		{"the next page", HistoryQuery{Limit: 2, Before: all[1].Seq}, []int64{all[2].Seq}},
		{"a table and a rule", HistoryQuery{Key: &orders, RuleID: b.ID}, []int64{}},
	} {
		got := seqs(history(t, s, tc.q))
		if len(got) != len(tc.want) || (len(got) > 0 && got[0] != tc.want[0]) || (len(got) > 1 && got[1] != tc.want[1]) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestHistoryLimit(t *testing.T) {
	for _, tc := range []struct{ in, want int }{
		{0, DefaultHistoryLimit}, {-1, DefaultHistoryLimit}, {7, 7}, {MaxHistoryLimit, MaxHistoryLimit}, {MaxHistoryLimit + 1, MaxHistoryLimit},
	} {
		if got := historyLimit(tc.in); got != tc.want {
			t.Errorf("historyLimit(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// The verifier starts with Postgres down: Open neither dials nor reads the
// password file, and the first query fails rather than hangs.
func TestOpenDoesNotConnect(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %v", ln.Addr())
	}
	password := filepath.Join(t.TempDir(), "password")
	s, err := Open(Config{Host: "127.0.0.1", Port: addr.Port, Database: Database, User: VerifierRole, PasswordFile: password})
	if err != nil {
		t.Fatalf("open with Postgres down: %v", err)
	}
	defer s.Close()
	time.Sleep(200 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("open dialed Postgres %d times", n)
	}

	writePassword(t, password, "x")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := s.ListCatalog(ctx, catalog); err == nil {
		t.Error("a query with Postgres down succeeded")
	}
	if accepted.Load() == 0 {
		t.Error("the first query never dialed")
	}

	unreachable, err := Open(Config{Host: "127.0.0.1", Port: 1, Database: Database, User: VerifierRole, PasswordFile: "/nonexistent"})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer unreachable.Close()
	if _, err := unreachable.Get(ctx, catalog, "00000000-0000-4000-8000-000000000000"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("get with Postgres unreachable = %v, want a connection error", err)
	}
}

func TestOpenRefusesAnIncompleteConfig(t *testing.T) {
	full := Config{Host: "db", Port: 5432, Database: Database, User: VerifierRole, PasswordFile: "/pw"}
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"no host", func(c *Config) { c.Host = "" }},
		{"no database", func(c *Config) { c.Database = "" }},
		{"no user", func(c *Config) { c.User = "" }},
		{"no password file", func(c *Config) { c.PasswordFile = "" }},
		{"no port", func(c *Config) { c.Port = 0 }},
		{"port too high", func(c *Config) { c.Port = 65536 }},
	} {
		cfg := full
		tc.change(&cfg)
		if s, err := Open(cfg); err == nil {
			s.Close()
			t.Errorf("%s: open succeeded", tc.name)
		}
	}
}

// A rotated Secret takes effect on the next connection, with no restart.
func TestPasswordFileIsReadOnEveryConnect(t *testing.T) {
	freshStore(t)
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "password")
	writePassword(t, path, verifierPassword)
	s := openStore(t, path)
	if _, err := s.ListCatalog(ctx, catalog); err != nil {
		t.Fatalf("list: %v", err)
	}

	rotated := "rotated-pw"
	if err := Setup(ctx, pgtest.Admin(t), rotated); err != nil {
		t.Fatal(err)
	}
	s.pool.Reset()
	if _, err := s.ListCatalog(ctx, catalog); err == nil {
		t.Error("list with the old password in the file succeeded")
	}
	writePassword(t, path, rotated)
	s.pool.Reset()
	if _, err := s.ListCatalog(ctx, catalog); err != nil {
		t.Errorf("list after the file was rotated: %v", err)
	}

	if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.pool.Reset()
	if _, err := s.ListCatalog(ctx, catalog); err == nil || !strings.Contains(err.Error(), "password file is empty") {
		t.Errorf("list with an empty password file = %v", err)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s.pool.Reset()
	_, err := s.ListCatalog(ctx, catalog)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("list with the password file missing = %v, want not-exist", err)
	} else if strings.Contains(err.Error(), path) {
		t.Errorf("error %q names the password file's path", err)
	}
}

func TestDBError(t *testing.T) {
	plain := errors.New("connection reset")
	for _, tc := range []struct {
		name     string
		err      error
		is       error
		contains string
		hides    string
	}{
		{"nil", nil, nil, "", ""},
		{"a sentinel", ErrNotFound, ErrNotFound, "", ""},
		{"the mask index", &pgconn.PgError{Code: "23505", ConstraintName: maskIndex}, ErrDuplicateMask, "", ""},
		{"another unique index", &pgconn.PgError{Code: "23505", ConstraintName: "rules_pkey", Message: "duplicate key", Detail: "Key (id)=(x)"},
			nil, "duplicate key (SQLSTATE 23505)", "Key (id)"},
		{"a data exception", &pgconn.PgError{Code: "22P02", Message: `invalid input syntax for type uuid: "secret"`},
			nil, "invalid value (SQLSTATE 22P02)", "secret"},
		{"not from Postgres", plain, plain, "rulestore: op: connection reset", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := dbError("op", tc.err)
			if tc.err == nil {
				if got != nil {
					t.Errorf("dbError(nil) = %v", got)
				}
				return
			}
			if tc.is != nil && !errors.Is(got, tc.is) {
				t.Errorf("dbError = %v, want it to be %v", got, tc.is)
			}
			if !strings.Contains(got.Error(), tc.contains) || (tc.hides != "" && strings.Contains(got.Error(), tc.hides)) {
				t.Errorf("dbError = %q, want %q and not %q", got, tc.contains, tc.hides)
			}
		})
	}
}

func TestValidID(t *testing.T) {
	for id, want := range map[string]bool{
		"0b6f2a52-6c1e-4f43-9b5e-0e7f0f6f1a2b":   true,
		"0B6F2A52-6C1E-4F43-9B5E-0E7F0F6F1A2B":   true,
		"0b6f2a52x6c1e-4f43-9b5e-0e7f0f6f1a2b":   false,
		"0b6f2a52-6c1e-4f43-9b5e-0e7f0f6f1a2g":   false,
		"0b6f2a526c1e4f439b5e0e7f0f6f1a2b":       false,
		"{0b6f2a52-6c1e-4f43-9b5e-0e7f0f6f1a2b}": false,
		"":                                       false,
	} {
		if got := validID(id); got != want {
			t.Errorf("validID(%q) = %v, want %v", id, got, want)
		}
	}
}
