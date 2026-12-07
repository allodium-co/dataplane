// Package rules is the model of the row filters and column masks customers
// write for their Iceberg tables, in Trino SQL: the rule shape, the lexer
// every expression passes, the portable/trino-evaluated label, the type
// check of portable rules against a table's schema, their conversion to the
// Iceberg REST spec's read restrictions, and the export/import document.
//
// It does no I/O. Storing rules, serving them over HTTP, reading a table's
// schema from Polaris and dry-running a Trino-evaluated expression are the
// callers' concern.
//
// Row filter semantics, which this package records and the enforcement
// applies: a user sees the rows matched by the OR of the row filters that
// apply to them. An all-readers filter applies to everyone; a group-scoped
// one to members of any of its groups. A table whose row filters are all
// group-scoped shows no rows to a user in none of the groups.
package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/allodium-co/dataplane/internal/authz/app"
)

// Code is the stable name of a rule error's class, for the HTTP layer to
// map to a response. Codes must not change once shipped.
type Code string

const (
	// CodeInvalidRule is a rule or document of the wrong shape.
	CodeInvalidRule Code = "invalid_rule"
	// CodeInvalidExpression is an expression the lexer refuses.
	CodeInvalidExpression Code = "invalid_expression"
	// CodeUnknownColumn is a column the table's schema does not have.
	CodeUnknownColumn Code = "unknown_column"
	// CodeTypeMismatch is a literal or a standard mask that does not fit
	// its column's type.
	CodeTypeMismatch Code = "type_mismatch"
	// CodeUnknownMask is a standard mask the Iceberg spec does not define.
	CodeUnknownMask Code = "unknown_mask"
	// CodeDuplicateMask is a second mask on one column of one table.
	CodeDuplicateMask Code = "duplicate_mask"
	// CodeUnsafeSubquery is a filter or mask expression with a quantified
	// subquery, which Trino plans as a semi-join that hidden rows leak
	// through (see refuseQuantifiedSubquery).
	CodeUnsafeSubquery Code = "unsafe_subquery"
)

// Error is every error the package returns about a rule. Detail is a fixed
// description, with offsets, indices and field names, but never an
// expression's text or a group's name, so it is safe to return to the
// caller and to log.
type Error struct {
	Code   Code
	Detail string
}

func (e *Error) Error() string { return "rules: " + string(e.Code) + ": " + e.Detail }

// CodeOf returns err's Code, or "" when err is not an *Error.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func ruleError(code Code, detail string) error { return &Error{Code: code, Detail: detail} }

func invalidRule(detail string) error { return ruleError(CodeInvalidRule, detail) }

func exprError(detail string) error { return ruleError(CodeInvalidExpression, detail) }

// within prefixes err's detail with where it happened, keeping its code.
func within(where string, err error) error {
	var e *Error
	if errors.As(err, &e) {
		return &Error{Code: e.Code, Detail: where + ": " + e.Detail}
	}
	return err
}

// Kind is a rule's kind.
type Kind string

const (
	KindRowFilter  Kind = "row_filter"
	KindColumnMask Kind = "column_mask"
)

// Label says who can enforce a rule. The package computes it; it is never
// taken from input.
type Label string

const (
	// LabelPortable is a rule any Iceberg reader that supports the REST
	// spec's read restrictions can enforce: it converts to one.
	LabelPortable Label = "portable"
	// LabelTrinoEvaluated is a rule only Trino can enforce.
	LabelTrinoEvaluated Label = "trino-evaluated"
)

// Mask is a column mask's replacement for the column's value: exactly one
// of Standard, an Iceberg read-restriction column action, and Expression, a
// Trino SQL expression over the table's columns.
type Mask struct {
	Standard   string `json:"standard,omitempty"`
	Expression string `json:"expression,omitempty"`
}

// Rule is one row filter or column mask on one table. Which fields apply
// depends on Kind; the others must be zero.
//
// Catalog is not part of the rule's JSON: the API takes it from the path and
// the document from its top-level catalog. Label, Iceberg, ID, Version,
// UpdatedAt and UpdatedBy are output only: written by the store and
// Classify, rendered by MarshalJSON, and dropped by ParseRule.
type Rule struct {
	Catalog   string
	Namespace []string
	Table     string
	Kind      Kind

	// Row filter. AllReaders and a non-empty Groups are exclusive; Groups
	// is nil when AllReaders is set.
	AllReaders bool
	Groups     []string
	Filter     string

	// Column mask. Column is a top-level column, matched like an unquoted
	// identifier (see Schema). UnmaskedFor lists the groups that see the
	// column unmasked; nil means none.
	Column      string
	Mask        Mask
	UnmaskedFor []string

	Label     Label
	Iceberg   any
	ID        string
	Version   int64
	UpdatedAt time.Time
	UpdatedBy string
}

// Validate checks the rule's shape: its table, the fields its kind takes and
// no others, its group names, and that every expression passes Lex and holds
// no quantified subquery. It does not look at the table's schema; Classify
// does.
func (r Rule) Validate() error {
	if err := r.validateTarget(); err != nil {
		return err
	}
	switch r.Kind {
	case KindRowFilter:
		return r.validateRowFilter()
	case KindColumnMask:
		return r.validateColumnMask()
	}
	return invalidRule("kind must be row_filter or column_mask")
}

func (r Rule) validateTarget() error {
	if !validName(r.Catalog) {
		return invalidRule("catalog must be a non-empty name without control characters")
	}
	if len(r.Namespace) == 0 {
		return invalidRule("namespace must have at least one level")
	}
	for i, level := range r.Namespace {
		if !validName(level) {
			return invalidRule(fmt.Sprintf("namespace[%d] must be a non-empty name without control characters", i))
		}
	}
	if !validName(r.Table) {
		return invalidRule("table must be a non-empty name without control characters")
	}
	return nil
}

// validName refuses empty names and control characters, among them the
// unit separator the Iceberg REST API joins namespace levels with.
func validName(s string) bool {
	return s != "" && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (r Rule) validateRowFilter() error {
	if r.Column != "" || r.Mask != (Mask{}) || r.UnmaskedFor != nil {
		return invalidRule("a row filter takes no column, mask or unmasked_for")
	}
	if err := r.validateAudience(); err != nil {
		return err
	}
	return within("filter", checkExpression(r.Filter))
}

// validateAudience requires exactly one of all_readers and a non-empty
// groups list. An empty list next to all_readers is refused rather than
// read as either.
func (r Rule) validateAudience() error {
	switch {
	case r.AllReaders && r.Groups != nil:
		return invalidRule("groups must be null when all_readers is true")
	case !r.AllReaders && len(r.Groups) == 0:
		return invalidRule("a row filter needs all_readers true or a non-empty groups list")
	}
	return validGroups("groups", r.Groups)
}

func (r Rule) validateColumnMask() error {
	if r.AllReaders || r.Groups != nil || r.Filter != "" {
		return invalidRule("a column mask takes no all_readers, groups or filter")
	}
	if !validName(r.Column) {
		return invalidRule("column must be a non-empty name without control characters")
	}
	if err := r.Mask.validate(); err != nil {
		return err
	}
	return validGroups("unmasked_for", r.UnmaskedFor)
}

func (m Mask) validate() error {
	switch {
	case (m.Standard == "") == (m.Expression == ""):
		return invalidRule("mask needs exactly one of standard and expression")
	case m.Standard != "":
		if _, ok := standardMasks[m.Standard]; !ok {
			return ruleError(CodeUnknownMask, "mask.standard is not an Iceberg column action")
		}
		return nil
	}
	return within("mask.expression", checkExpression(m.Expression))
}

// validGroups requires each group to be one that can stand for a principal
// role, by the same rule the identity sync applies, and no group twice.
func validGroups(field string, groups []string) error {
	seen := make(map[string]bool, len(groups))
	for i, g := range groups {
		if !app.ValidGroupName(g) {
			return invalidRule(fmt.Sprintf("%s[%d] is not a valid group name", field, i))
		}
		if seen[g] {
			return invalidRule(fmt.Sprintf("%s[%d] repeats a group", field, i))
		}
		seen[g] = true
	}
	return nil
}

// The rule's JSON shape. The head and tail are shared; the fields between
// are the kind's own, and a kind's fields are absent from the other's.

type ruleHead struct {
	ID        string   `json:"id,omitempty"`
	Namespace []string `json:"namespace"`
	Table     string   `json:"table"`
	Kind      Kind     `json:"kind"`
}

type ruleTail struct {
	Label     Label     `json:"label,omitempty"`
	Iceberg   any       `json:"iceberg,omitempty"`
	Version   int64     `json:"version,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

type rowFilterJSON struct {
	ruleHead
	AllReaders bool     `json:"all_readers"`
	Groups     []string `json:"groups"`
	Filter     string   `json:"filter"`
	ruleTail
}

type columnMaskJSON struct {
	ruleHead
	Column      string   `json:"column"`
	Mask        Mask     `json:"mask"`
	UnmaskedFor []string `json:"unmasked_for"`
	ruleTail
}

// MarshalJSON renders the rule in its JSON shape: the kind's own fields
// only, unmasked_for as a list even when empty, and the output fields when
// set. It does not validate the rule.
func (r Rule) MarshalJSON() ([]byte, error) {
	head := ruleHead{ID: r.ID, Namespace: r.Namespace, Table: r.Table, Kind: r.Kind}
	tail := ruleTail{Label: r.Label, Iceberg: r.Iceberg, Version: r.Version, UpdatedAt: r.UpdatedAt, UpdatedBy: r.UpdatedBy}
	switch r.Kind {
	case KindRowFilter:
		return marshalJSON(rowFilterJSON{head, r.AllReaders, r.Groups, r.Filter, tail})
	case KindColumnMask:
		unmasked := r.UnmaskedFor
		if unmasked == nil {
			unmasked = []string{}
		}
		return marshalJSON(columnMaskJSON{head, r.Column, r.Mask, unmasked, tail})
	}
	return nil, invalidRule("kind must be row_filter or column_mask")
}

// marshalJSON encodes v without escaping '<', '>' and '&', which filters
// are full of and which need no escaping outside HTML.
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// ParseRule decodes one rule of catalog from its JSON shape, strictly:
// unknown fields, repeated keys, fields of the other kind holding anything
// but null, and values of the wrong type are refused. The output fields are
// accepted and ignored. The result has passed Validate; it has not been
// checked against the table's schema.
func ParseRule(catalog string, data []byte) (Rule, error) {
	n, err := parseJSON(data)
	if err != nil {
		return Rule{}, err
	}
	return ruleFromNode(catalog, n)
}

// fieldRole is which rules a JSON field belongs to.
type fieldRole int

const (
	roleCommon fieldRole = iota + 1
	roleIgnored
	roleRowFilter
	roleColumnMask
)

var ruleFields = map[string]fieldRole{
	"namespace": roleCommon, "table": roleCommon, "kind": roleCommon,
	"id": roleIgnored, "label": roleIgnored, "iceberg": roleIgnored,
	"version": roleIgnored, "updated_at": roleIgnored, "updated_by": roleIgnored,
	"all_readers": roleRowFilter, "groups": roleRowFilter, "filter": roleRowFilter,
	"column": roleColumnMask, "mask": roleColumnMask, "unmasked_for": roleColumnMask,
}

func roleOf(k Kind) fieldRole {
	if k == KindRowFilter {
		return roleRowFilter
	}
	return roleColumnMask
}

func ruleFromNode(catalog string, n node) (Rule, error) {
	if n.kind != nodeObject {
		return Rule{}, invalidRule("a rule must be an object")
	}
	kind, err := ruleKind(n)
	if err != nil {
		return Rule{}, err
	}
	r := Rule{Catalog: catalog, Kind: kind}
	for _, m := range n.members {
		if err := r.set(m); err != nil {
			return Rule{}, err
		}
	}
	if err := r.Validate(); err != nil {
		return Rule{}, err
	}
	return r, nil
}

func ruleKind(n node) (Kind, error) {
	v, ok := n.member("kind")
	if !ok {
		return "", invalidRule("kind is required")
	}
	k, err := v.asString("kind")
	if err != nil {
		return "", err
	}
	if Kind(k) != KindRowFilter && Kind(k) != KindColumnMask {
		return "", invalidRule("kind must be row_filter or column_mask")
	}
	return Kind(k), nil
}

func (r *Rule) set(m member) error {
	role, ok := ruleFields[m.key]
	switch {
	case !ok:
		return invalidRule("unknown field " + quoteKey(m.key))
	case role == roleIgnored:
		return nil
	case role != roleCommon && role != roleOf(r.Kind):
		if m.value.kind == nodeNull {
			return nil
		}
		return invalidRule(fmt.Sprintf("%s does not apply to a %s", m.key, r.Kind))
	}
	return ruleSetters[m.key](r, m.value)
}

var ruleSetters = map[string]func(*Rule, node) error{
	"namespace": func(r *Rule, v node) (err error) { r.Namespace, err = v.asStrings("namespace"); return err },
	"table":     func(r *Rule, v node) (err error) { r.Table, err = v.asString("table"); return err },
	"kind":      func(*Rule, node) error { return nil },
	"all_readers": func(r *Rule, v node) (err error) {
		r.AllReaders, err = v.asBool("all_readers")
		return err
	},
	"groups": func(r *Rule, v node) (err error) { r.Groups, err = v.asNullableStrings("groups"); return err },
	"filter": func(r *Rule, v node) (err error) { r.Filter, err = v.asString("filter"); return err },
	"column": func(r *Rule, v node) (err error) { r.Column, err = v.asString("column"); return err },
	"mask":   func(r *Rule, v node) (err error) { r.Mask, err = maskFromNode(v); return err },
	"unmasked_for": func(r *Rule, v node) error {
		groups, err := v.asNullableStrings("unmasked_for")
		if len(groups) == 0 {
			groups = nil
		}
		r.UnmaskedFor = groups
		return err
	},
}

func maskFromNode(v node) (Mask, error) {
	if v.kind != nodeObject {
		return Mask{}, invalidRule("mask must be an object")
	}
	var m Mask
	for _, mem := range v.members {
		if err := m.set(mem); err != nil {
			return Mask{}, err
		}
	}
	return m, nil
}

func (m *Mask) set(mem member) (err error) {
	switch mem.key {
	case "standard":
		m.Standard, err = mem.value.asString("mask.standard")
	case "expression":
		m.Expression, err = mem.value.asString("mask.expression")
	default:
		err = invalidRule("unknown field mask." + quoteKey(mem.key))
	}
	return err
}

// quoteKey quotes an unknown key for an error, cut short so a long key
// cannot bloat the error.
func quoteKey(k string) string {
	const maxKey = 64
	if len(k) > maxKey {
		return strconv.Quote(k[:maxKey]) + "..."
	}
	return strconv.Quote(k)
}
