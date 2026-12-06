package ruleadapter

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
	"github.com/allodium-co/dataplane/internal/authz/rules"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
	"github.com/allodium-co/dataplane/internal/pgtest"
)

func TestMain(m *testing.M) {
	os.Exit(pgtest.Main(m))
}

const (
	catalog          = "lakehouse"
	verifierPassword = "adapter-test-pw" //nolint:gosec // a throwaway test server's password
)

var (
	carol  = ruleapp.Actor{Subject: "sub-carol", Name: "carol@example.com"}
	orders = rulestore.Key{Catalog: catalog, Namespace: []string{"sales", "eu"}, Table: "orders"}

	ordersRef    = ruleapp.TableRef{Namespace: orders.Namespace, Table: orders.Table}
	ordersSchema = rules.Schema{Fields: []rules.Field{
		{ID: 1, Name: "region", Type: "string"},
		{ID: 2, Name: "id", Type: "long"},
		{ID: 3, Name: "Email", Type: "string"},
	}}
)

// labelled is r of the orders table, labelled as the use case labels it
// before storing.
func labelled(t *testing.T, r rules.Rule) rules.Rule {
	t.Helper()
	r.Catalog, r.Namespace, r.Table = catalog, orders.Namespace, orders.Table
	label, iceberg, err := rules.Classify(r, ordersSchema)
	if err != nil {
		t.Fatal(err)
	}
	r.Label, r.Iceberg = label, iceberg
	return r
}

// A row filter on a long whose literal a float64 cannot hold: its
// restriction must come back with the exact integer.
func portableFilter(t *testing.T) rules.Rule {
	return labelled(t, rules.Rule{Kind: rules.KindRowFilter, AllReaders: true, Filter: "id = 9007199254740993 AND region = 'eu'"})
}

func trinoMask(t *testing.T, column string) rules.Rule {
	return labelled(t, rules.Rule{Kind: rules.KindColumnMask, Column: column, Mask: rules.Mask{Expression: "'****'"}, UnmaskedFor: []string{"finance"}})
}

// freshRules is the adapter over the store as the verifier sees it:
// installed by the real Setup, emptied, and opened as the verifier role.
func freshRules(t *testing.T) (*Rules, *rulestore.Store) {
	t.Helper()
	admin := pgtest.Admin(t)
	if err := rulestore.Setup(t.Context(), admin, verifierPassword); err != nil {
		t.Fatalf("setup: %v", err)
	}
	conn := pgtest.AdminConn(t, rulestore.Database)
	if _, err := conn.Exec(t.Context(), "TRUNCATE access_rules.rules, access_rules.history RESTART IDENTITY"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte(verifierPassword), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := rulestore.Open(rulestore.Config{Host: admin.Host, Port: int(admin.Port), Database: rulestore.Database, User: rulestore.VerifierRole, PasswordFile: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return New(s), s
}

func requireErr(t *testing.T, err, want error, what string) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: got %v, want %v", what, err, want)
	}
}

// sameJSON compares two values by their JSON.
func sameJSON(t *testing.T, got, want any) bool {
	t.Helper()
	norm := func(v any) any {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var out any
		dec := json.NewDecoder(strings.NewReader(string(b)))
		dec.UseNumber()
		if err := dec.Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	return reflect.DeepEqual(norm(got), norm(want))
}

// requireRule checks a rule read back from the store is want, label and
// Iceberg restriction included, with the store's stamp.
func requireRule(t *testing.T, got, want rules.Rule, version int64, by string) {
	t.Helper()
	if got.ID == "" || got.Version != version || got.UpdatedBy != by || got.UpdatedAt.IsZero() || got.Catalog != catalog {
		t.Errorf("stamp = %q v%d by %q at %v in %q", got.ID, got.Version, got.UpdatedBy, got.UpdatedAt, got.Catalog)
	}
	got.ID, got.Version, got.UpdatedAt, got.UpdatedBy = want.ID, want.Version, want.UpdatedAt, want.UpdatedBy
	if !sameJSON(t, got, want) || got.Label != want.Label {
		g, _ := json.Marshal(got)
		w, _ := json.Marshal(want)
		t.Errorf("rule = %s\nwant %s", g, w)
	}
}

func TestRulesRoundTripWithLabels(t *testing.T) {
	r, s := freshRules(t)
	ctx := t.Context()
	filter, mask := portableFilter(t), trinoMask(t, "email")
	if filter.Label != rules.LabelPortable || filter.Iceberg == nil || mask.Label != rules.LabelTrinoEvaluated {
		t.Fatalf("fixtures are not one portable and one trino-evaluated rule: %s, %s", filter.Label, mask.Label)
	}
	createdFilter, err := r.Create(ctx, filter, carol)
	if err != nil {
		t.Fatal(err)
	}
	createdMask, err := r.Create(ctx, mask, carol)
	if err != nil {
		t.Fatal(err)
	}
	requireRule(t, createdFilter, filter, 1, carol.Name)
	requireRule(t, createdMask, mask, 1, carol.Name)
	if raw, _ := json.Marshal(createdFilter.Iceberg); !strings.Contains(string(raw), "9007199254740993") {
		t.Errorf("restriction lost the literal's precision: %s", raw)
	}

	got, err := r.Get(ctx, catalog, createdMask.ID)
	if err != nil {
		t.Fatal(err)
	}
	requireRule(t, got, mask, 1, carol.Name)
	list, err := r.List(ctx, catalog, ordersRef)
	if err != nil || len(list) != 2 || list[0].ID != createdFilter.ID || list[1].ID != createdMask.ID {
		t.Fatalf("List = %v, %v", list, err)
	}
	requireRule(t, list[0], filter, 1, carol.Name)
	all, err := r.ListCatalog(ctx, catalog)
	if err != nil || len(all) != 2 {
		t.Fatalf("ListCatalog = %v, %v", all, err)
	}

	// The body keeps the label and restriction, the columns the rest.
	rec, err := s.Get(ctx, catalog, createdMask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.MaskKey != rules.ColumnKey("email") || rec.Kind != rulestore.KindColumnMask || rec.UpdatedBy != carol.Name {
		t.Errorf("record = %+v", rec)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body, &body); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"id", "version", "updated_at", "updated_by"} {
		if _, ok := body[k]; ok {
			t.Errorf("body carries %s: %s", k, rec.Body)
		}
	}
	if body["label"] != "trino-evaluated" {
		t.Errorf("body = %s, want its label", rec.Body)
	}
}

// Masks clash on their column's ColumnKey, as the model's check does.
func TestRulesMasksClashIgnoringCase(t *testing.T) {
	r, _ := freshRules(t)
	if _, err := r.Create(t.Context(), trinoMask(t, "email"), carol); err != nil {
		t.Fatal(err)
	}
	_, err := r.Create(t.Context(), trinoMask(t, "EMAIL"), carol)
	if !errors.Is(err, ruleapp.ErrDuplicateMask) {
		t.Fatalf("err = %v, want ruleapp.ErrDuplicateMask", err)
	}
}

func TestRulesUpdateAndDelete(t *testing.T) {
	r, _ := freshRules(t)
	ctx := t.Context()
	created, err := r.Create(ctx, trinoMask(t, "email"), carol)
	if err != nil {
		t.Fatal(err)
	}
	next := labelled(t, rules.Rule{Kind: rules.KindColumnMask, Column: "email", Mask: rules.Mask{Standard: "show-last-4"}})
	updated, err := r.Update(ctx, created.ID, 1, next, ruleapp.Actor{Subject: "sub-dave", Name: "dave"})
	if err != nil {
		t.Fatal(err)
	}
	requireRule(t, updated, next, 2, "dave")
	if updated.ID != created.ID || updated.Label != rules.LabelPortable {
		t.Errorf("updated = %+v", updated)
	}

	_, err = r.Update(ctx, created.ID, 1, next, carol)
	requireErr(t, err, ruleapp.ErrVersionConflict, "update at a stale version")
	_, err = r.Update(ctx, "00000000-0000-4000-8000-000000000000", 1, next, carol)
	requireErr(t, err, ruleapp.ErrRuleNotFound, "update of no rule")
	_, err = r.Get(ctx, catalog, "nope")
	requireErr(t, err, ruleapp.ErrRuleNotFound, "get of no rule")

	requireErr(t, r.Delete(ctx, catalog, created.ID, 1, carol), ruleapp.ErrVersionConflict, "delete at a stale version")
	if err := r.Delete(ctx, catalog, created.ID, 2, carol); err != nil {
		t.Fatal(err)
	}
	requireErr(t, r.Delete(ctx, catalog, created.ID, 2, carol), ruleapp.ErrRuleNotFound, "delete again")
}

// Replacing a catalog with the labelled rules it already has changes
// nothing; history records each change with the actor and both sides.
func TestRulesReplaceAndHistory(t *testing.T) {
	r, _ := freshRules(t)
	ctx := t.Context()
	desired := []rules.Rule{portableFilter(t), trinoMask(t, "email")}
	res, err := r.Replace(ctx, catalog, desired, carol)
	if err != nil || res.Created != 2 || len(res.Rules) != 2 {
		t.Fatalf("Replace = %+v, %v", res, err)
	}
	requireRule(t, res.Rules[0], desired[0], 1, carol.Name)
	requireRule(t, res.Rules[1], desired[1], 1, carol.Name)

	again, err := r.Replace(ctx, catalog, []rules.Rule{trinoMask(t, "email"), portableFilter(t)}, carol)
	if err != nil || again.Unchanged != 2 || again.Created+again.Updated+again.Deleted != 0 {
		t.Fatalf("second Replace = %+v, %v; want all unchanged", again, err)
	}

	if _, err := r.Replace(ctx, catalog, []rules.Rule{portableFilter(t)}, ruleapp.Actor{Subject: "sub-dave", Name: "dave"}); err != nil {
		t.Fatal(err)
	}
	changes, err := r.History(ctx, catalog, ruleapp.HistoryQuery{Table: &ordersRef})
	if err != nil || len(changes) != 3 {
		t.Fatalf("History = %+v, %v; want 3 changes", changes, err)
	}
	del := changes[0]
	if del.Action != ruleapp.ActionDelete || del.Actor != (ruleapp.Actor{Subject: "sub-dave", Name: "dave"}) || del.New != nil || del.Previous == nil ||
		del.Previous.ID != del.RuleID || del.Previous.Label != rules.LabelTrinoEvaluated || del.Table != "orders" || len(del.Namespace) != 2 || del.At.IsZero() {
		t.Errorf("delete change = %+v", del)
	}
	created := changes[2]
	if created.Action != ruleapp.ActionCreate || created.Previous != nil || created.New == nil || created.New.Label != rules.LabelPortable ||
		!sameJSON(t, created.New.Iceberg, desired[0].Iceberg) {
		t.Errorf("create change = %+v", created)
	}
	one, err := r.History(ctx, catalog, ruleapp.HistoryQuery{RuleID: del.RuleID, Limit: 1})
	if err != nil || len(one) != 1 || one[0].Seq != del.Seq {
		t.Errorf("History of one rule = %+v, %v", one, err)
	}
	other, err := r.History(ctx, catalog, ruleapp.HistoryQuery{Table: &ruleapp.TableRef{Namespace: []string{"sales"}, Table: "orders"}})
	if err != nil || len(other) != 0 {
		t.Errorf("History of another table = %+v, %v", other, err)
	}
}

// A body that no longer parses is the store's failure: no rule error code,
// and no quote of the body.
func TestRulesStoredBodyThatDoesNotParse(t *testing.T) {
	r, s := freshRules(t)
	ctx := t.Context()
	for _, body := range []string{`{"kind":"bogus","secret":"x"}`, `{"namespace":["sales","eu"],"table":"orders","kind":"row_filter","all_readers":true,"groups":null,"filter":"true","label":7}`} {
		rec, err := s.Create(ctx, rulestore.Record{Key: orders, Kind: rulestore.KindRowFilter, Body: json.RawMessage(body)}, rulestore.Actor(carol))
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.List(ctx, catalog, ordersRef)
		if err == nil || rules.CodeOf(err) != "" || strings.Contains(err.Error(), "secret") {
			t.Errorf("List = %v, want a plain error naming no body", err)
		}
		if _, err := r.ListCatalog(ctx, catalog); err == nil {
			t.Error("ListCatalog read a body that does not parse")
		}
		if _, err := r.Get(ctx, catalog, rec.ID); err == nil {
			t.Error("Get read a body that does not parse")
		}
		if _, err := r.History(ctx, catalog, ruleapp.HistoryQuery{}); err == nil {
			t.Error("History read a body that does not parse")
		}
		if _, err := r.Replace(ctx, catalog, nil, carol); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRulesRefusesWhatDoesNotEncode(t *testing.T) {
	r, _ := freshRules(t)
	bogus := rules.Rule{Catalog: catalog, Namespace: orders.Namespace, Table: orders.Table, Kind: "bogus"}
	if _, err := r.Create(t.Context(), bogus, carol); err == nil {
		t.Error("Create stored a rule that does not encode")
	}
	if _, err := r.Update(t.Context(), "00000000-0000-4000-8000-000000000000", 1, bogus, carol); err == nil {
		t.Error("Update stored a rule that does not encode")
	}
	if _, err := r.Replace(t.Context(), catalog, []rules.Rule{bogus}, carol); err == nil {
		t.Error("Replace stored a rule that does not encode")
	}
}

// With Postgres gone, every call fails with the store's error, mapped to
// no sentinel of the use case.
func TestRulesStoreDown(t *testing.T) {
	r, s := freshRules(t)
	s.Close()
	ctx := t.Context()
	_, listErr := r.List(ctx, catalog, ordersRef)
	_, catErr := r.ListCatalog(ctx, catalog)
	_, getErr := r.Get(ctx, catalog, "00000000-0000-4000-8000-000000000000")
	_, createErr := r.Create(ctx, portableFilter(t), carol)
	_, updateErr := r.Update(ctx, "00000000-0000-4000-8000-000000000000", 1, portableFilter(t), carol)
	deleteErr := r.Delete(ctx, catalog, "00000000-0000-4000-8000-000000000000", 1, carol)
	_, replaceErr := r.Replace(ctx, catalog, nil, carol)
	_, historyErr := r.History(ctx, catalog, ruleapp.HistoryQuery{})
	for i, err := range []error{listErr, catErr, getErr, createErr, updateErr, deleteErr, replaceErr, historyErr} {
		if err == nil || errors.Is(err, ruleapp.ErrRuleNotFound) {
			t.Errorf("call %d: err = %v, want the store's failure", i, err)
		}
	}
}

// A change whose earlier side no longer parses fails the page too.
func TestRulesHistoryWithAPreviousThatDoesNotParse(t *testing.T) {
	r, s := freshRules(t)
	ctx := t.Context()
	rec, err := s.Create(ctx, rulestore.Record{Key: orders, Kind: rulestore.KindRowFilter, Body: json.RawMessage(`{"kind":"bogus"}`)}, rulestore.Actor(carol))
	if err != nil {
		t.Fatal(err)
	}
	good, err := recordOf(portableFilter(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(ctx, catalog, rec.ID, 1, good.Body, "", rulestore.Actor(carol)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.History(ctx, catalog, ruleapp.HistoryQuery{Limit: 1}); err == nil {
		t.Fatal("History read a previous side that does not parse")
	}
}
