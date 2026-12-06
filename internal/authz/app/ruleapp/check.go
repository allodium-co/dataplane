package ruleapp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/allodium-co/dataplane/internal/authz/rules"
)

// IndexError is a check that failed on one rule of an import: Index is the
// rule's position in the document.
type IndexError struct {
	Index int
	Err   error
}

func (e *IndexError) Error() string { return fmt.Sprintf("rules[%d]: %v", e.Index, e.Err) }

func (e *IndexError) Unwrap() error { return e.Err }

// atIndex is err as failing rule i, or err itself when i is not a rule's.
func atIndex(i int, err error) error {
	if err == nil || i < 0 {
		return err
	}
	return &IndexError{Index: i, Err: err}
}

// checkOne is check of a single rule.
func (s *RuleService) checkOne(ctx context.Context, bearer, warehouse string, r rules.Rule) (rules.Rule, error) {
	out, err := s.check(ctx, bearer, warehouse, []rules.Rule{r})
	if ie := (*IndexError)(nil); errors.As(err, &ie) {
		return rules.Rule{}, ie.Err
	}
	if err != nil {
		return rules.Rule{}, err
	}
	return out[0], nil
}

// check validates rs, as the caller, and returns them labelled: each passes
// Validate, names only groups an IdP group's role stands for, and fits its
// table's current schema; each Trino-evaluated one is dry-run on warehouse
// and has its rule's type. A rule that fails is an *IndexError.
func (s *RuleService) check(ctx context.Context, bearer, warehouse string, rs []rules.Rule) ([]rules.Rule, error) {
	if err := s.checkGroups(ctx, rs); err != nil {
		return nil, err
	}
	schemas, err := s.loadSchemas(ctx, bearer, rs)
	if err != nil {
		return nil, err
	}
	out, dry, err := classifyAll(rs, schemas, warehouse)
	if err != nil {
		return nil, err
	}
	j, err := forEach(ctx, len(dry), s.concurrency, func(ctx context.Context, j int) error {
		r := out[dry[j]]
		return s.dryRunRule(ctx, bearer, warehouse, r, schemas[tableKey(r)])
	})
	if err != nil {
		return nil, atIndex(index(dry, j), err)
	}
	return out, nil
}

// index is dry[j], or -1 for no rule.
func index(dry []int, j int) int {
	if j < 0 {
		return -1
	}
	return dry[j]
}

// checkGroups validates every rule and checks the groups they name against
// the IdP groups' roles, which it lists only when some rule names a group.
func (s *RuleService) checkGroups(ctx context.Context, rs []rules.Rule) error {
	named, err := validateAll(rs)
	if err != nil || !named {
		return err
	}
	roles, err := s.groups.ManagedRoles(ctx)
	if err != nil {
		return fmt.Errorf("rules: list groups: %w", err)
	}
	known := make(map[string]bool, len(roles))
	for _, role := range roles {
		known[role] = true
	}
	for i, r := range rs {
		if err := knownGroups(r, known); err != nil {
			return atIndex(i, err)
		}
	}
	return nil
}

// validateAll validates every rule and reports whether any names a group.
func validateAll(rs []rules.Rule) (bool, error) {
	named := false
	for i, r := range rs {
		if err := r.Validate(); err != nil {
			return false, atIndex(i, err)
		}
		named = named || len(r.Groups) > 0 || len(r.UnmaskedFor) > 0
	}
	return named, nil
}

func knownGroups(r rules.Rule, known map[string]bool) error {
	for i, g := range r.Groups {
		if !known[g] {
			return &UnknownGroupError{Field: "groups", Index: i}
		}
	}
	for i, g := range r.UnmaskedFor {
		if !known[g] {
			return &UnknownGroupError{Field: "unmasked_for", Index: i}
		}
	}
	return nil
}

func tableKey(r rules.Rule) string { return fmt.Sprintf("%q %q", r.Namespace, r.Table) }

// loadSchemas loads each table rs name once, as the caller. A failure is
// the first rule's on that table.
func (s *RuleService) loadSchemas(ctx context.Context, bearer string, rs []rules.Rule) (map[string]rules.Schema, error) {
	var first []int
	seen := map[string]bool{}
	for i, r := range rs {
		if k := tableKey(r); !seen[k] {
			seen[k] = true
			first = append(first, i)
		}
	}
	loaded := make([]rules.Schema, len(first))
	j, err := forEach(ctx, len(first), s.concurrency, func(ctx context.Context, j int) error {
		r := rs[first[j]]
		schema, err := s.schemas.TableSchema(ctx, r.Catalog, r.Namespace, r.Table, bearer)
		if err != nil {
			return fmt.Errorf("rules: load table schema: %w", err)
		}
		loaded[j] = schema
		return nil
	})
	if err != nil {
		return nil, atIndex(index(first, j), err)
	}
	out := make(map[string]rules.Schema, len(first))
	for j, i := range first {
		out[tableKey(rs[i])] = loaded[j]
	}
	return out, nil
}

// classifyAll labels every rule against its table's schema, and returns
// the indices of those that need a dry run.
func classifyAll(rs []rules.Rule, schemas map[string]rules.Schema, warehouse string) ([]rules.Rule, []int, error) {
	out := make([]rules.Rule, len(rs))
	var dry []int
	for i, r := range rs {
		label, iceberg, err := rules.Classify(r, schemas[tableKey(r)])
		if err != nil {
			return nil, nil, atIndex(i, err)
		}
		r.Label, r.Iceberg = label, iceberg
		out[i] = r
		if label != rules.LabelTrinoEvaluated {
			continue
		}
		if warehouse == "" {
			return nil, nil, atIndex(i, ErrWarehouseRequired)
		}
		dry = append(dry, i)
	}
	return out, dry, nil
}

// dryRunRule types r's expression on warehouse's Trino, as the caller, and
// checks it has r's type.
func (s *RuleService) dryRunRule(ctx context.Context, bearer, warehouse string, r rules.Rule, schema rules.Schema) error {
	expected, err := expectedType(r, schema)
	if err != nil {
		return err
	}
	got, err := s.dryRun.DryRun(ctx, DryRunRequest{
		Warehouse: warehouse, Catalog: r.Catalog, Namespace: r.Namespace, Table: r.Table,
		Expression: expression(r), Bearer: bearer,
	})
	if err != nil {
		return fmt.Errorf("rules: dry run: %w", err)
	}
	if !fits(r.Kind, expected, got) {
		return &TypeMismatchError{Expected: expected, Actual: got}
	}
	return nil
}

func expression(r rules.Rule) string {
	if r.Kind == rules.KindRowFilter {
		return r.Filter
	}
	return r.Mask.Expression
}

// expectedType is the Trino type r's expression must have: boolean for a
// row filter, and the column's type for a mask. A mask expression on a
// column of a nested type is refused: Trino would have to build the whole
// value.
func expectedType(r rules.Rule, schema rules.Schema) (string, error) {
	if r.Kind == rules.KindRowFilter {
		return "boolean", nil
	}
	f, ok := schema.Column(r.Column)
	if !ok {
		return "", &rules.Error{Code: rules.CodeUnknownColumn, Detail: "column is not in the table's schema"}
	}
	t, ok := trinoType(f.Type)
	if !ok {
		return "", &TypeMismatchError{Expected: "a column of a primitive type", Actual: f.Type}
	}
	return t, nil
}

// trinoTypes are the Iceberg primitive types and the Trino types the
// Iceberg connector reads them as. decimal and fixed carry parameters and
// are mapped by trinoType.
var trinoTypes = map[string]string{
	"string":         "varchar",
	"int":            "integer",
	"long":           "bigint",
	"float":          "real",
	"double":         "double",
	"boolean":        "boolean",
	"date":           "date",
	"time":           "time(6)",
	"timestamp":      "timestamp(6)",
	"timestamptz":    "timestamp(6) with time zone",
	"timestamp_ns":   "timestamp(9)",
	"timestamptz_ns": "timestamp(9) with time zone",
	"binary":         "varbinary",
	"uuid":           "uuid",
}

var icebergDecimal = regexp.MustCompile(`^decimal\(\s*([0-9]+)\s*,\s*([0-9]+)\s*\)$`)

// trinoType is the Trino type of an Iceberg primitive type, or false for a
// nested or unknown one.
func trinoType(iceberg string) (string, bool) {
	if t, ok := trinoTypes[iceberg]; ok {
		return t, true
	}
	if m := icebergDecimal.FindStringSubmatch(iceberg); m != nil {
		return "decimal(" + m[1] + "," + m[2] + ")", true
	}
	if strings.HasPrefix(iceberg, "fixed[") {
		return "varbinary", true
	}
	return "", false
}

var boundedVarchar = regexp.MustCompile(`^varchar\([0-9]+\)$`)

// fits reports whether an expression of Trino type got may stand for a
// rule whose type is expected. A row filter must be boolean. A mask's
// type must be its column's, or one Trino coerces to it without loss:
// varchar(n), the type of a string literal, for varchar, and unknown, the
// type of NULL, for any type. Types compare ignoring case and spacing.
func fits(kind rules.Kind, expected, got string) bool {
	e, g := typeKey(expected), typeKey(got)
	if kind == rules.KindRowFilter || g == e {
		return g == e
	}
	return g == "unknown" || e == "varchar" && boundedVarchar.MatchString(g)
}

func typeKey(t string) string {
	return strings.ToLower(strings.Join(strings.Fields(t), ""))
}

// ruleIndex reads the rule a document error is about from its detail,
// which the model prefixes with "rules[<i>]", or -1.
func ruleIndex(err error) int {
	var e *rules.Error
	if !errors.As(err, &e) {
		return -1
	}
	m := detailIndex.FindStringSubmatch(e.Detail)
	if m == nil {
		return -1
	}
	i, _ := strconv.Atoi(m[1]) // at most nine digits always parse
	return i
}

var detailIndex = regexp.MustCompile(`^rules\[([0-9]{1,9})\]`)

// forEach runs fn for 0 to n-1, at most limit at once. The first failure
// stops it starting more and cancels those running, and is returned with
// its index; ctx ending before every fn has started is returned with -1.
func forEach(ctx context.Context, n, limit int, fn func(context.Context, int) error) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var f failure
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i := range n {
		if !acquire(ctx, sem) {
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			if err := fn(ctx, i); err != nil {
				f.record(i, err)
				cancel()
			}
		})
	}
	wg.Wait()
	return f.result(ctx)
}

// failure is the first of forEach's failures.
type failure struct {
	mu    sync.Mutex
	index int
	err   error
}

func (f *failure) record(i int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err == nil {
		f.index, f.err = i, err
	}
}

// result is the first failure, else ctx's error, which only the caller's
// context ending can have set.
func (f *failure) result(ctx context.Context) (int, error) {
	if f.err != nil {
		return f.index, f.err
	}
	return -1, ctx.Err()
}

// acquire takes a slot in sem, or reports false once ctx has ended.
func acquire(ctx context.Context, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}
