package ruleapp

import (
	"context"
	"errors"

	"github.com/allodium-co/dataplane/internal/authz/rules"
)

// Import makes the document in data, in format f, catalog's full rule set:
// every rule is checked as Create checks one and, only if all pass, the
// set replaces the catalog's in one write. Any failure stores nothing; a
// failure of one rule is an *IndexError naming it. A document with any
// rule asks the write gate as Create does; an empty one, which only
// removes rules, does not.
//
// The whole import, the store's write included, has the service's import
// timeout; past it the import fails with ErrImportTimeout. The token is
// verified again before the write, so a token that expired during the
// checks stores nothing. Since an import can create rules, it is refused
// as Create is while the cluster is not known to enforce NetworkPolicy,
// before the document is read.
func (s *RuleService) Import(ctx context.Context, bearer, catalog, warehouse string, data []byte, f rules.Format) (ReplaceResult, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	actor, err := s.authorize(ctx, catalog, bearer)
	if err != nil {
		return ReplaceResult{}, timedOut(ctx, err)
	}
	if err := s.enforced(ctx); err != nil {
		return ReplaceResult{}, err
	}
	doc, err := s.decode(data, f, catalog)
	if err != nil {
		return ReplaceResult{}, err
	}
	if err := s.gateImport(ctx, doc); err != nil {
		return ReplaceResult{}, timedOut(ctx, err)
	}
	checked, err := s.check(ctx, bearer, warehouse, doc.Rules)
	if err != nil {
		return ReplaceResult{}, timedOut(ctx, err)
	}
	if _, err := s.verify(ctx, bearer); err != nil {
		return ReplaceResult{}, timedOut(ctx, err)
	}
	res, err := s.store.Replace(ctx, catalog, checked, actor)
	if err != nil {
		return ReplaceResult{}, timedOut(ctx, err)
	}
	return res, nil
}

// decode reads the document and holds it to catalog and the rule cap.
func (s *RuleService) decode(data []byte, f rules.Format, catalog string) (rules.Document, error) {
	doc, err := rules.DecodeDocument(data, f)
	if err != nil {
		return rules.Document{}, atIndex(ruleIndex(err), err)
	}
	if doc.Catalog != catalog {
		return rules.Document{}, ErrCatalogMismatch
	}
	if len(doc.Rules) > s.maxImport {
		return rules.Document{}, ErrTooManyRules
	}
	return doc, nil
}

// gateImport asks the write gate about a document that would leave the
// catalog with rules. One without any only deletes, which is never gated.
func (s *RuleService) gateImport(ctx context.Context, doc rules.Document) error {
	if len(doc.Rules) == 0 {
		return nil
	}
	return s.gateOpen(ctx)
}

// timedOut is ErrImportTimeout once the import's deadline has passed,
// whatever a port made of it, and err otherwise.
func timedOut(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrImportTimeout
	}
	return err
}
