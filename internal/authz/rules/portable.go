package rules

import (
	"regexp"
	"strings"
)

// Schema is the part of an Iceberg table's current schema the type check
// reads: its top-level fields.
//
// Columns are named the way Trino resolves them. An unquoted identifier, and
// a column mask's column, match a field of exactly that name, or else the
// one field whose name equals it ignoring case; two fields that differ only
// in case and neither exact is no match. A double-quoted identifier matches
// only exactly.
type Schema struct {
	Fields []Field
}

// Field is one top-level field. Type is its type as Iceberg table metadata
// writes a primitive ("string", "long", "decimal(10,2)", "timestamptz",
// "fixed[16]" and so on), or "struct", "list" or "map" for a nested one.
// Required is the field's required flag.
type Field struct {
	ID       int
	Name     string
	Type     string
	Required bool
}

// Column returns the field a column mask's column names, resolved as
// Classify resolves it.
func (s Schema) Column(name string) (Field, bool) { return s.lookup(name, false) }

func (s Schema) lookup(name string, quoted bool) (Field, bool) {
	for _, f := range s.Fields {
		if f.Name == name {
			return f, true
		}
	}
	if quoted {
		return Field{}, false
	}
	var found []Field
	for _, f := range s.Fields {
		if strings.EqualFold(f.Name, name) {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		return Field{}, false
	}
	return found[0], true
}

// Classify checks r against its table's schema and labels it. A portable
// rule is type-checked and returned with its Iceberg read restriction: a
// row filter's required-row-filter expression, or a standard mask's column
// action. A Trino-evaluated rule is returned with a nil restriction, and its
// expression's columns and types are left to Trino's dry run; a mask's
// column is checked either way. r must pass Validate.
func Classify(r Rule, s Schema) (Label, any, error) {
	if err := r.Validate(); err != nil {
		return "", nil, err
	}
	if r.Kind == KindColumnMask {
		return classifyMask(r, s)
	}
	return classifyFilter(r.Filter, s)
}

func classifyMask(r Rule, s Schema) (Label, any, error) {
	f, ok := s.lookup(r.Column, false)
	if !ok {
		return "", nil, ruleError(CodeUnknownColumn, "column is not in the table's schema")
	}
	if r.Mask.Standard == "" {
		return LabelTrinoEvaluated, nil, nil
	}
	action, err := columnAction(r.Mask.Standard, f)
	if err != nil {
		return "", nil, err
	}
	return LabelPortable, action, nil
}

// classifyFilter labels a filter that has passed Validate, and so lexes.
func classifyFilter(filter string, s Schema) (Label, any, error) {
	toks, _ := lex(filter)
	root, ok := parsePortable(toks)
	if !ok {
		return LabelTrinoEvaluated, nil, nil
	}
	expr, err := converter{schema: s}.truthy(root)
	if err != nil {
		return "", nil, err
	}
	return LabelPortable, expr, nil
}

// The portable subset.
//
// A row filter is portable when it is built only from comparisons of one
// column with one literal, IN and NOT IN lists of literals, BETWEEN and NOT
// BETWEEN literals, IS NULL and IS NOT NULL, prefix matches (LIKE 'abc%' and
// starts_with(col, 'abc')), AND, OR, NOT and parentheses. Columns are bare
// or double-quoted identifiers naming top-level columns. Literals are
// single-quoted strings, integers and decimals (optionally negative), true
// and false, DATE '...' and TIMESTAMP '...'. Anything else that lexes is
// Trino-evaluated: other functions, subqueries, current_user and the other
// reserved words, arithmetic, CASE, casts, column-to-column comparisons,
// qualified names, Unicode and binary strings, LIKE with an escape or any
// pattern but a plain prefix. The parser never fails a rule; it only decides
// whether the rule is portable.

// pop is a parsed node's operator.
type pop int

const (
	opAnd pop = iota + 1
	opOr
	opNot
	opCompare
	opIn
	opBetween
	opIsNull
	opPrefix
)

// pnode is a node of a portable filter. and and or have two kids, not one.
// The tests hold a column; opCompare's cmp is eq, lt, lt-eq, gt or gt-eq
// with the column on the left, and <> is parsed as NOT of eq.
type pnode struct {
	op   pop
	kids []*pnode
	col  colRef
	cmp  string
	lits []literal
}

type colRef struct {
	name   string
	quoted bool
	pos    int
}

type litKind int

const (
	litString litKind = iota + 1
	litInteger
	litDecimal
	litBool
	litDate
	litTimestamp
)

// literal is a portable literal: a string's value (for a prefix match, the
// prefix alone), a number with its sign, true or false, or a typed
// literal's quoted text.
type literal struct {
	kind litKind
	text string
	pos  int
}

// reservedWords are Trino's reserved keywords. Unquoted, none of them names
// a column: current_user and the like are functions.
var reservedWords = toSet(
	"alter", "and", "as", "between", "by", "case", "cast", "constraint", "create",
	"cross", "cube", "current_catalog", "current_date", "current_path", "current_role",
	"current_schema", "current_time", "current_timestamp", "current_user", "deallocate",
	"delete", "describe", "distinct", "drop", "else", "end", "escape", "except",
	"execute", "exists", "extract", "false", "for", "from", "full", "group",
	"grouping", "having", "in", "inner", "insert", "intersect", "into", "is", "join",
	"json_array", "json_exists", "json_object", "json_query", "json_table",
	"json_value", "left", "like", "listagg", "localtime", "localtimestamp", "natural",
	"normalize", "not", "null", "on", "or", "order", "outer", "prepare", "recursive",
	"right", "rollup", "select", "skip", "table", "then", "trim", "true", "uescape",
	"union", "unnest", "using", "values", "when", "where", "with",
)

func toSet(words ...string) map[string]bool {
	set := make(map[string]bool, len(words))
	for _, w := range words {
		set[w] = true
	}
	return set
}

// comparisons maps a comparison operator to its Iceberg predicate, and
// flipped to the predicate with the operands swapped.
var (
	comparisons = map[string]string{
		"=": "eq", "<>": "not-eq", "!=": "not-eq",
		"<": "lt", "<=": "lt-eq", ">": "gt", ">=": "gt-eq",
	}
	flipped = map[string]string{
		"eq": "eq", "not-eq": "not-eq", "lt": "gt", "lt-eq": "gt-eq", "gt": "lt", "gt-eq": "lt-eq",
	}
)

var (
	integerText = regexp.MustCompile(`^[0-9]+$`)
	decimalText = regexp.MustCompile(`^([0-9]+\.[0-9]*|\.[0-9]+)$`)
)

type parser struct {
	toks []token
	i    int
}

// parsePortable parses toks as a portable filter, reporting false when
// they are not one.
func parsePortable(toks []token) (*pnode, bool) {
	p := &parser{toks: toks}
	n, ok := p.orExpr()
	return n, ok && p.i == len(p.toks)
}

func (p *parser) peekAt(off int) token {
	if p.i+off < len(p.toks) {
		return p.toks[p.i+off]
	}
	return token{}
}

func (p *parser) keyword(w string) bool {
	t := p.peekAt(0)
	if t.kind == tokIdent && strings.EqualFold(t.text, w) {
		p.i++
		return true
	}
	return false
}

func (p *parser) op(o string) bool {
	t := p.peekAt(0)
	if t.kind == tokOp && t.text == o {
		p.i++
		return true
	}
	return false
}

func (p *parser) orExpr() (*pnode, bool)  { return p.chain("or", opOr, p.andExpr) }
func (p *parser) andExpr() (*pnode, bool) { return p.chain("and", opAnd, p.notExpr) }

// chain parses next (word next)*, folding to the left.
func (p *parser) chain(word string, op pop, next func() (*pnode, bool)) (*pnode, bool) {
	left, ok := next()
	for ok && p.keyword(word) {
		var right *pnode
		right, ok = next()
		left = &pnode{op: op, kids: []*pnode{left, right}}
	}
	return left, ok
}

func (p *parser) notExpr() (*pnode, bool) {
	if p.keyword("not") {
		kid, ok := p.notExpr()
		return not(kid), ok
	}
	return p.primary()
}

func not(n *pnode) *pnode { return &pnode{op: opNot, kids: []*pnode{n}} }

func notIf(negate bool, n *pnode) *pnode {
	if negate {
		return not(n)
	}
	return n
}

func (p *parser) primary() (*pnode, bool) {
	if p.op("(") {
		n, ok := p.orExpr()
		return n, ok && p.op(")")
	}
	if p.callAhead("starts_with") {
		return p.startsWith()
	}
	return p.predicate()
}

func (p *parser) callAhead(name string) bool {
	t, next := p.peekAt(0), p.peekAt(1)
	return t.kind == tokIdent && strings.EqualFold(t.text, name) && next.kind == tokOp && next.text == "("
}

// startsWith parses starts_with(column, 'prefix').
func (p *parser) startsWith() (*pnode, bool) {
	p.i += 2
	col, ok := p.column()
	if !ok || !p.op(",") {
		return nil, false
	}
	t := p.peekAt(0)
	if t.kind != tokString {
		return nil, false
	}
	p.i++
	return prefixNode(col, t), p.op(")")
}

func prefixNode(col colRef, t token) *pnode {
	return &pnode{op: opPrefix, col: col, lits: []literal{{kind: litString, text: t.text, pos: t.pos}}}
}

func (p *parser) predicate() (*pnode, bool) {
	if col, ok := p.column(); ok {
		return p.afterColumn(col)
	}
	lit, ok := p.literal()
	if !ok {
		return nil, false
	}
	cmp, ok := p.comparison()
	if !ok {
		return nil, false
	}
	col, ok := p.column()
	return compareNode(col, flipped[cmp], lit), ok
}

func (p *parser) comparison() (string, bool) {
	t := p.peekAt(0)
	cmp, ok := comparisons[t.text]
	if t.kind != tokOp || !ok {
		return "", false
	}
	p.i++
	return cmp, true
}

func compareNode(col colRef, cmp string, lit literal) *pnode {
	if cmp == "not-eq" {
		return not(&pnode{op: opCompare, col: col, cmp: "eq", lits: []literal{lit}})
	}
	return &pnode{op: opCompare, col: col, cmp: cmp, lits: []literal{lit}}
}

// column parses a column reference: a quoted identifier, or an unquoted one
// that is not a reserved word, a function call or a typed literal's type.
func (p *parser) column() (colRef, bool) {
	t := p.peekAt(0)
	switch {
	case t.kind == tokQuotedIdent:
	case t.kind != tokIdent, reservedWords[strings.ToLower(t.text)], p.typedLiteralAhead():
		return colRef{}, false
	case p.peekAt(1).kind == tokOp && p.peekAt(1).text == "(":
		return colRef{}, false
	}
	p.i++
	return colRef{name: t.text, quoted: t.kind == tokQuotedIdent, pos: t.pos}, true
}

// typedLiteralAhead reports whether DATE '...' or TIMESTAMP '...' starts
// here. date and timestamp are not reserved, so either is a column name
// when no string follows.
func (p *parser) typedLiteralAhead() bool {
	_, ok := typedLiterals[strings.ToLower(p.peekAt(0).text)]
	return ok && p.peekAt(0).kind == tokIdent && p.peekAt(1).kind == tokString
}

var typedLiterals = map[string]litKind{"date": litDate, "timestamp": litTimestamp}

func (p *parser) afterColumn(col colRef) (*pnode, bool) {
	if cmp, ok := p.comparison(); ok {
		lit, ok := p.literal()
		return compareNode(col, cmp, lit), ok
	}
	if p.keyword("is") {
		return p.isNull(col)
	}
	if p.keyword("like") {
		return p.like(col)
	}
	negate := p.keyword("not")
	n, ok := p.membership(col)
	return notIf(negate, n), ok
}

func (p *parser) isNull(col colRef) (*pnode, bool) {
	negate := p.keyword("not")
	return notIf(negate, &pnode{op: opIsNull, col: col}), p.keyword("null")
}

// like parses a prefix match: one '%', at the end, and no '_'. An ESCAPE
// clause is left unparsed, which makes the filter not portable.
func (p *parser) like(col colRef) (*pnode, bool) {
	t := p.peekAt(0)
	if t.kind != tokString || !isPrefixPattern(t.text) {
		return nil, false
	}
	p.i++
	t.text = strings.TrimSuffix(t.text, "%")
	return prefixNode(col, t), true
}

func isPrefixPattern(pattern string) bool {
	return strings.HasSuffix(pattern, "%") && strings.Count(pattern, "%") == 1 && !strings.Contains(pattern, "_")
}

func (p *parser) membership(col colRef) (*pnode, bool) {
	if p.keyword("in") {
		return p.inList(col)
	}
	if p.keyword("between") {
		return p.between(col)
	}
	return nil, false
}

func (p *parser) inList(col colRef) (*pnode, bool) {
	if !p.op("(") {
		return nil, false
	}
	n := &pnode{op: opIn, col: col}
	for {
		lit, ok := p.literal()
		if !ok {
			return nil, false
		}
		n.lits = append(n.lits, lit)
		if !p.op(",") {
			return n, p.op(")")
		}
	}
}

func (p *parser) between(col colRef) (*pnode, bool) {
	lo, ok := p.literal()
	if !ok || !p.keyword("and") {
		return nil, false
	}
	hi, ok := p.literal()
	return &pnode{op: opBetween, col: col, lits: []literal{lo, hi}}, ok
}

func (p *parser) literal() (literal, bool) {
	t := p.peekAt(0)
	switch {
	case t.kind == tokString:
		p.i++
		return literal{kind: litString, text: t.text, pos: t.pos}, true
	case t.kind == tokIdent:
		return p.wordLiteral(t)
	case t.kind == tokOp && t.text == "-":
		p.i++
		return p.number(p.peekAt(0), "-", t.pos)
	}
	return p.number(t, "", t.pos)
}

// wordLiteral parses true, false, DATE '...' and TIMESTAMP '...'.
func (p *parser) wordLiteral(t token) (literal, bool) {
	word := strings.ToLower(t.text)
	if word == "true" || word == "false" {
		p.i++
		return literal{kind: litBool, text: word, pos: t.pos}, true
	}
	if !p.typedLiteralAhead() {
		return literal{}, false
	}
	p.i += 2
	return literal{kind: typedLiterals[word], text: p.toks[p.i-1].text, pos: t.pos}, true
}

// number parses a plain integer or decimal, with sign prepended.
func (p *parser) number(t token, sign string, pos int) (literal, bool) {
	if t.kind != tokNumber {
		return literal{}, false
	}
	kind := litInteger
	switch {
	case integerText.MatchString(t.text):
	case decimalText.MatchString(t.text):
		kind = litDecimal
	default:
		return literal{}, false
	}
	p.i++
	return literal{kind: kind, text: sign + t.text, pos: pos}, true
}
