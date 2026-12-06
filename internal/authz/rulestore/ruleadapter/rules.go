// Package ruleadapter is the rules API's store: a rulestore.Store holding
// each rules.Rule as a rulestore.Record. It is apart from rulestore so the
// query-log binary, which installs the store's schema through rulestore,
// never builds from the rule model or the use case.
package ruleadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
	"github.com/allodium-co/dataplane/internal/authz/rules"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
)

// Rules is the rules API's store over a rulestore.Store.
//
// A record's body is the rule's JSON with its label and Iceberg read
// restriction, as they were computed when it was saved, and without its
// ID, version and update stamp, which are columns. So an export reports
// each rule's label without loading a schema, and an import that computes
// the same label and restriction again matches the stored body exactly.
type Rules struct {
	store *rulestore.Store
}

var _ ruleapp.Store = (*Rules)(nil)

// New returns the rules API's store over s.
func New(s *rulestore.Store) *Rules {
	return &Rules{store: s}
}

// List returns one table's rules.
func (r *Rules) List(ctx context.Context, catalog string, t ruleapp.TableRef) ([]rules.Rule, error) {
	recs, err := r.store.List(ctx, rulestore.Key{Catalog: catalog, Namespace: t.Namespace, Table: t.Table})
	if err != nil {
		return nil, appError(err)
	}
	return rulesOf(recs)
}

// ListCatalog returns every rule of a catalog.
func (r *Rules) ListCatalog(ctx context.Context, catalog string) ([]rules.Rule, error) {
	recs, err := r.store.ListCatalog(ctx, catalog)
	if err != nil {
		return nil, appError(err)
	}
	return rulesOf(recs)
}

// Get returns one rule of a catalog.
func (r *Rules) Get(ctx context.Context, catalog, id string) (rules.Rule, error) {
	rec, err := r.store.Get(ctx, catalog, id)
	if err != nil {
		return rules.Rule{}, appError(err)
	}
	return ruleOf(rec)
}

// Create stores rule as a new rule.
func (r *Rules) Create(ctx context.Context, rule rules.Rule, a ruleapp.Actor) (rules.Rule, error) {
	rec, err := recordOf(rule)
	if err != nil {
		return rules.Rule{}, err
	}
	out, err := r.store.Create(ctx, rec, rulestore.Actor(a))
	if err != nil {
		return rules.Rule{}, appError(err)
	}
	return ruleOf(out)
}

// Update makes rule the body of rule id of its catalog, if that rule is at
// expectedVersion.
func (r *Rules) Update(ctx context.Context, id string, expectedVersion int64, rule rules.Rule, a ruleapp.Actor) (rules.Rule, error) {
	rec, err := recordOf(rule)
	if err != nil {
		return rules.Rule{}, err
	}
	out, err := r.store.Update(ctx, rule.Catalog, id, expectedVersion, rec.Body, rec.MaskKey, rulestore.Actor(a))
	if err != nil {
		return rules.Rule{}, appError(err)
	}
	return ruleOf(out)
}

// Delete removes rule id of catalog, if it is at expectedVersion.
func (r *Rules) Delete(ctx context.Context, catalog, id string, expectedVersion int64, a ruleapp.Actor) error {
	return appError(r.store.Delete(ctx, catalog, id, expectedVersion, rulestore.Actor(a)))
}

// Replace makes rs catalog's rules in one transaction.
func (r *Rules) Replace(ctx context.Context, catalog string, rs []rules.Rule, a ruleapp.Actor) (ruleapp.ReplaceResult, error) {
	desired := make([]rulestore.Record, len(rs))
	for i, rule := range rs {
		rec, err := recordOf(rule)
		if err != nil {
			return ruleapp.ReplaceResult{}, err
		}
		desired[i] = rec
	}
	res, err := r.store.ReplaceCatalog(ctx, catalog, desired, rulestore.Actor(a))
	if err != nil {
		return ruleapp.ReplaceResult{}, appError(err)
	}
	after, err := rulesOf(res.Rules)
	if err != nil {
		return ruleapp.ReplaceResult{}, err
	}
	return ruleapp.ReplaceResult{Created: res.Created, Updated: res.Updated, Deleted: res.Deleted, Unchanged: res.Unchanged, Rules: after}, nil
}

// History returns a page of catalog's changes, newest first.
func (r *Rules) History(ctx context.Context, catalog string, q ruleapp.HistoryQuery) ([]ruleapp.Change, error) {
	hq := rulestore.HistoryQuery{RuleID: q.RuleID, Before: q.Before, Limit: q.Limit}
	if q.Table != nil {
		hq.Key = &rulestore.Key{Catalog: catalog, Namespace: q.Table.Namespace, Table: q.Table.Table}
	}
	changes, err := r.store.History(ctx, catalog, hq)
	if err != nil {
		return nil, appError(err)
	}
	out := make([]ruleapp.Change, len(changes))
	for i, c := range changes {
		if out[i], err = changeOf(c); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func changeOf(c rulestore.Change) (ruleapp.Change, error) {
	out := ruleapp.Change{
		Seq: c.Seq, RuleID: c.RuleID, Namespace: c.Key.Namespace, Table: c.Key.Table,
		Action: c.Action, Actor: ruleapp.Actor(c.Actor), At: c.At,
	}
	var err error
	if out.Previous, err = historyRule(c, c.Previous); err != nil {
		return ruleapp.Change{}, err
	}
	out.New, err = historyRule(c, c.New)
	return out, err
}

// historyRule is one side of a change, nil when the change has none.
func historyRule(c rulestore.Change, body json.RawMessage) (*rules.Rule, error) {
	if body == nil {
		return nil, nil
	}
	r, err := ruleFromBody(c.Key.Catalog, c.RuleID, body)
	if err != nil {
		return nil, err
	}
	r.ID = c.RuleID
	return &r, nil
}

// recordOf is the record rule is stored as. The body leaves out what the
// columns hold and keeps the label and Iceberg restriction; a mask is
// keyed by its column's rules.ColumnKey, the key the model's uniqueness
// check uses, so the two can never disagree on what clashes.
func recordOf(rule rules.Rule) (rulestore.Record, error) {
	rule.ID, rule.Version, rule.UpdatedAt, rule.UpdatedBy = "", 0, time.Time{}, ""
	body, err := json.Marshal(rule)
	if err != nil {
		return rulestore.Record{}, fmt.Errorf("ruleadapter: encode rule: %w", err)
	}
	rec := rulestore.Record{Key: rulestore.Key{Catalog: rule.Catalog, Namespace: rule.Namespace, Table: rule.Table}, Kind: string(rule.Kind), Body: body}
	if rule.Kind == rules.KindColumnMask {
		rec.MaskKey = rules.ColumnKey(rule.Column)
	}
	return rec, nil
}

func rulesOf(recs []rulestore.Record) ([]rules.Rule, error) {
	out := make([]rules.Rule, len(recs))
	for i, rec := range recs {
		r, err := ruleOf(rec)
		if err != nil {
			return nil, err
		}
		out[i] = r
	}
	return out, nil
}

// ruleOf is the rule a record holds, with its columns' ID, version and
// update stamp.
func ruleOf(rec rulestore.Record) (rules.Rule, error) {
	r, err := ruleFromBody(rec.Catalog, rec.ID, rec.Body)
	if err != nil {
		return rules.Rule{}, err
	}
	r.ID, r.Version, r.UpdatedAt, r.UpdatedBy = rec.ID, rec.Version, rec.UpdatedAt, rec.UpdatedBy
	return r, nil
}

// storedLabel is the part of a body ParseRule ignores and the store keeps.
// The restriction stays raw JSON, so its numbers come back exactly as they
// were written, however large.
type storedLabel struct {
	Label   rules.Label     `json:"label"`
	Iceberg json.RawMessage `json:"iceberg"`
}

// ruleFromBody parses a stored body. A body that no longer parses is the
// store's failure, never a rule error of the caller's, so the model's error
// is not kept: it could also quote the body.
func ruleFromBody(catalog, id string, body json.RawMessage) (rules.Rule, error) {
	r, err := rules.ParseRule(catalog, body)
	if err != nil {
		return rules.Rule{}, fmt.Errorf("ruleadapter: stored rule %s does not parse", id)
	}
	var l storedLabel
	if err := json.Unmarshal(body, &l); err != nil {
		return rules.Rule{}, fmt.Errorf("ruleadapter: stored rule %s does not parse", id)
	}
	r.Label = l.Label
	if len(l.Iceberg) > 0 {
		r.Iceberg = l.Iceberg
	}
	return r, nil
}

// appError maps the store's sentinels to the use case's.
func appError(err error) error {
	switch {
	case errors.Is(err, rulestore.ErrNotFound):
		return ruleapp.ErrRuleNotFound
	case errors.Is(err, rulestore.ErrVersionConflict):
		return ruleapp.ErrVersionConflict
	case errors.Is(err, rulestore.ErrDuplicateMask):
		return ruleapp.ErrDuplicateMask
	}
	return err
}
