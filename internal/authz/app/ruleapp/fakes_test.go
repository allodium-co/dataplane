package ruleapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/rules"
)

const (
	catalog   = "lakehouse"
	warehouse = "wh1"
	adminTok  = "admin-token"
	userTok   = "user-token"
)

var (
	sales  = []string{"sales"}
	orders = TableRef{Namespace: sales, Table: "orders"}
	alice  = Actor{Subject: "sub-alice", Name: "alice@example.com"}

	ordersSchema = rules.Schema{Fields: []rules.Field{
		{ID: 1, Name: "region", Type: "string"},
		{ID: 2, Name: "amount", Type: "decimal(10, 2)"},
		{ID: 3, Name: "owner", Type: "string"},
		{ID: 4, Name: "email", Type: "string"},
		{ID: 5, Name: "payload", Type: "struct"},
		{ID: 6, Name: "id", Type: "long"},
	}}
)

// fakeIdentity knows two tokens. After validFor calls, when set, every
// token stops verifying, as a token expiring mid-request does.
type fakeIdentity struct {
	err      error
	noSub    bool
	validFor int

	mu    sync.Mutex
	calls int
}

func (f *fakeIdentity) Identity(_ context.Context, bearer string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	switch {
	case f.err != nil:
		return "", "", f.err
	case f.validFor > 0 && f.calls > f.validFor:
		return "", "", fmt.Errorf("%w: expired", ErrInvalidToken)
	case f.noSub:
		return "", "someone", nil
	case bearer == adminTok:
		return alice.Subject, alice.Name, nil
	case bearer == userTok:
		return "sub-bob", "bob", nil
	}
	return "", "", fmt.Errorf("%w: bad signature", ErrInvalidToken)
}

// fakeAccess lets adminTok manage catalog and refuses everyone else.
type fakeAccess struct {
	err   error
	asked []string
}

func (f *fakeAccess) CanManageAccess(_ context.Context, cat, bearer string) (bool, error) {
	f.asked = append(f.asked, cat+" "+bearer)
	if f.err != nil {
		return false, f.err
	}
	return cat == catalog && bearer == adminTok, nil
}

// fakeSchemas serves ordersSchema for every table, or errs[table]. With
// hang set it waits for ctx to end.
type fakeSchemas struct {
	errs map[string]error
	hang bool

	mu    sync.Mutex
	calls []string
}

func (f *fakeSchemas) TableSchema(ctx context.Context, cat string, ns []string, table, bearer string) (rules.Schema, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fmt.Sprintf("%s %v %s %s", cat, ns, table, bearer))
	f.mu.Unlock()
	if f.hang {
		<-ctx.Done()
		return rules.Schema{}, ctx.Err()
	}
	if err := f.errs[table]; err != nil {
		return rules.Schema{}, err
	}
	return ordersSchema, nil
}

func (f *fakeSchemas) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type fakeGroups struct {
	roles []string
	err   error
	calls int
}

func (f *fakeGroups) ManagedRoles(context.Context) ([]string, error) {
	f.calls++
	return f.roles, f.err
}

// fakeDryRun types every expression as types[expr], "boolean" when absent,
// or fails with errs[expr]. hang makes it wait for ctx; gate, when set,
// holds each call until it is closed. It records the requests and the
// most calls in flight at once.
type fakeDryRun struct {
	types map[string]string
	errs  map[string]error
	hang  bool
	gate  chan struct{}

	mu       sync.Mutex
	reqs     []DryRunRequest
	inFlight int
	peak     int
}

func (f *fakeDryRun) DryRun(ctx context.Context, req DryRunRequest) (string, error) {
	f.enter(req)
	defer f.leave()
	if f.gate != nil {
		<-f.gate
	}
	if f.hang {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if err := f.errs[req.Expression]; err != nil {
		return "", err
	}
	if t, ok := f.types[req.Expression]; ok {
		return t, nil
	}
	return "boolean", nil
}

func (f *fakeDryRun) enter(req DryRunRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	f.inFlight++
	f.peak = max(f.peak, f.inFlight)
}

func (f *fakeDryRun) leave() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inFlight--
}

func (f *fakeDryRun) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

// fakeStore keeps rules in memory. Replace matches as the real store does:
// a mask by its column, a row filter by an equal body.
type fakeStore struct {
	rules   []rules.Rule
	err     error
	changes []Change
	next    int

	calls   []string
	queries []HistoryQuery
	actors  []Actor
}

func (f *fakeStore) call(name string, a Actor) error {
	f.calls = append(f.calls, name)
	f.actors = append(f.actors, a)
	return f.err
}

func (f *fakeStore) List(_ context.Context, cat string, t TableRef) ([]rules.Rule, error) {
	if err := f.call("List", Actor{}); err != nil {
		return nil, err
	}
	var out []rules.Rule
	for _, r := range f.rules {
		if r.Catalog == cat && r.Table == t.Table && slices.Equal(r.Namespace, t.Namespace) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeStore) ListCatalog(_ context.Context, cat string) ([]rules.Rule, error) {
	if err := f.call("ListCatalog", Actor{}); err != nil {
		return nil, err
	}
	var out []rules.Rule
	for _, r := range f.rules {
		if r.Catalog == cat {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeStore) Get(_ context.Context, cat, id string) (rules.Rule, error) {
	if err := f.call("Get", Actor{}); err != nil {
		return rules.Rule{}, err
	}
	for _, r := range f.rules {
		if r.Catalog == cat && r.ID == id {
			return r, nil
		}
	}
	return rules.Rule{}, ErrRuleNotFound
}

func (f *fakeStore) Create(_ context.Context, r rules.Rule, a Actor) (rules.Rule, error) {
	if err := f.call("Create", a); err != nil {
		return rules.Rule{}, err
	}
	return f.insert(r, a), nil
}

func (f *fakeStore) insert(r rules.Rule, a Actor) rules.Rule {
	f.next++
	r.ID, r.Version, r.UpdatedBy, r.UpdatedAt = fmt.Sprintf("rule-%d", f.next), 1, a.Name, time.Unix(1_800_000_000, 0).UTC()
	f.rules = append(f.rules, r)
	return r
}

func (f *fakeStore) Update(_ context.Context, id string, version int64, r rules.Rule, a Actor) (rules.Rule, error) {
	if err := f.call(fmt.Sprintf("Update %s %d", id, version), a); err != nil {
		return rules.Rule{}, err
	}
	for i, old := range f.rules {
		if old.ID == id {
			r.ID, r.Version, r.UpdatedBy = id, old.Version+1, a.Name
			f.rules[i] = r
			return r, nil
		}
	}
	return rules.Rule{}, ErrRuleNotFound
}

func (f *fakeStore) Delete(_ context.Context, cat, id string, version int64, a Actor) error {
	return f.call(fmt.Sprintf("Delete %s %s %d", cat, id, version), a)
}

func (f *fakeStore) Replace(_ context.Context, cat string, rs []rules.Rule, a Actor) (ReplaceResult, error) {
	if err := f.call("Replace", a); err != nil {
		return ReplaceResult{}, err
	}
	var res ReplaceResult
	stored := f.rules
	f.rules = nil
	matched := make([]bool, len(stored))
	for _, d := range rs {
		i := matchStored(stored, matched, d)
		switch {
		case i < 0:
			res.Created++
			f.insert(d, a)
			continue
		case storedBody(stored[i]) == storedBody(d):
			res.Unchanged++
			f.rules = append(f.rules, stored[i])
		default:
			res.Updated++
			d.ID, d.Version = stored[i].ID, stored[i].Version+1
			f.rules = append(f.rules, d)
		}
		matched[i] = true
	}
	for _, m := range matched {
		if !m {
			res.Deleted++
		}
	}
	res.Rules, _ = f.ListCatalog(context.Background(), cat)
	return res, nil
}

func matchStored(stored []rules.Rule, matched []bool, d rules.Rule) int {
	for i, r := range stored {
		if matched[i] || r.Kind != d.Kind || r.Table != d.Table || !slices.Equal(r.Namespace, d.Namespace) {
			continue
		}
		if d.Kind == rules.KindColumnMask && strings.EqualFold(r.Column, d.Column) || storedBody(r) == storedBody(d) {
			return i
		}
	}
	return -1
}

// storedBody is the rule as the store keeps it: its JSON, label and
// Iceberg restriction included, without the store's own fields.
func storedBody(r rules.Rule) string {
	r.ID, r.Version, r.UpdatedAt, r.UpdatedBy = "", 0, time.Time{}, ""
	b, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func (f *fakeStore) History(_ context.Context, _ string, q HistoryQuery) ([]Change, error) {
	f.queries = append(f.queries, q)
	if err := f.call("History", Actor{}); err != nil {
		return nil, err
	}
	return f.changes[:min(q.Limit, len(f.changes))], nil
}

// fakeEnforcement answers err, nil meaning the cluster enforces
// NetworkPolicy, and counts the questions.
type fakeEnforcement struct {
	err   error
	calls int
}

func (f *fakeEnforcement) NetworkPolicyEnforced(context.Context) error {
	f.calls++
	return f.err
}

// fakeGate is open unless err is set, and counts the times it was asked.
type fakeGate struct {
	err   error
	calls int
}

func (f *fakeGate) RulesAllowed(context.Context) error {
	f.calls++
	return f.err
}

// closedBy is an *UnavailableError of code, as a real gate returns one.
func closedBy(code string) *UnavailableError {
	return &UnavailableError{Code: code, Detail: "what the admin should do"}
}

// world is a service over fakes, each reachable from the test.
type world struct {
	identity    *fakeIdentity
	access      *fakeAccess
	schemas     *fakeSchemas
	groups      *fakeGroups
	dry         *fakeDryRun
	store       *fakeStore
	enforcement *fakeEnforcement
	gate        *fakeGate
	cfg         Config
}

func newWorld() *world {
	w := &world{
		identity:    &fakeIdentity{},
		access:      &fakeAccess{},
		schemas:     &fakeSchemas{},
		groups:      &fakeGroups{roles: []string{"analysts", "finance"}},
		dry:         &fakeDryRun{},
		store:       &fakeStore{},
		enforcement: &fakeEnforcement{},
		gate:        &fakeGate{},
	}
	return w
}

func (w *world) service() *RuleService {
	cfg := w.cfg
	cfg.Identity, cfg.Access, cfg.Schemas, cfg.Groups, cfg.DryRun, cfg.Store = w.identity, w.access, w.schemas, w.groups, w.dry, w.store
	cfg.Enforcement, cfg.Gate = w.enforcement, w.gate
	s, err := NewRuleService(cfg)
	if err != nil {
		panic(err)
	}
	return s
}

// touched lists the ports beyond identity and access that were used.
func (w *world) touched() []string {
	var out []string
	if w.schemas.count() > 0 {
		out = append(out, "schemas")
	}
	if w.groups.calls > 0 {
		out = append(out, "groups")
	}
	if w.dry.count() > 0 {
		out = append(out, "dry run")
	}
	if len(w.store.calls) > 0 {
		out = append(out, "store")
	}
	if w.gate.calls > 0 {
		out = append(out, "gate")
	}
	return out
}

func filterRule(filter string, groups ...string) rules.Rule {
	r := rules.Rule{Catalog: catalog, Namespace: sales, Table: "orders", Kind: rules.KindRowFilter, Filter: filter}
	if len(groups) == 0 {
		r.AllReaders = true
	} else {
		r.Groups = groups
	}
	return r
}

func maskRule(column string, m rules.Mask, unmaskedFor ...string) rules.Rule {
	return rules.Rule{Catalog: catalog, Namespace: sales, Table: "orders", Kind: rules.KindColumnMask, Column: column, Mask: m, UnmaskedFor: unmaskedFor}
}

func onTable(r rules.Rule, table string) rules.Rule {
	r.Table = table
	return r
}

var errDown = errors.New("polaris: HTTP 500")

// errCanaryReached is what an Enforcement port says on a cluster whose
// canary reached the catalog: its text must never reach the caller.
var errCanaryReached = errors.New("netcanary: not enforced: canary_reached_target")
