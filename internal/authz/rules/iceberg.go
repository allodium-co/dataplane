package rules

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Conversion to the Iceberg REST spec's read restrictions (the
// ReadRestrictions schema in open-api/rest-catalog-open-api.yaml).
//
// A portable row filter becomes a required-row-filter: a Predicate in the
// spec's expression JSON. The spec requires its column references to be
// IdReferences, {"type":"reference","id":<field id>}, so the filter stays
// valid across renames; literals are Literal objects,
// {"type":"literal","value":<value>}, as the schema's example writes them,
// with each value serialized as the spec's PrimitiveTypeValue for its
// column's type. Comparisons use the preferred left/right form, IN, NOT IN
// and the null tests the child form.
//
// Trino evaluates a filter in SQL's three-valued logic and keeps only the
// rows where it is TRUE; Iceberg predicates have two values and the spec
// leaves a comparison with a null undefined. So the conversion never relies
// on a reader's treatment of nulls: each part of the filter becomes a
// predicate that holds exactly where the part is TRUE in Trino, or, under a
// NOT, exactly where it is FALSE. A column test is guarded with not-null, and
// on float and double columns also with the NaN test that matches Trino:
// every comparison with NaN is FALSE in Trino, so NaN rows fail the test and
// pass its negation. NOT itself disappears into the negated tests (NOT
// region = 'EU' is region not-eq 'EU' and region not-null). Without this, a
// filter like region <> 'EU' would show an Iceberg reader the rows whose
// region is null, which Trino hides.

type converter struct {
	schema Schema
}

type obj = map[string]any

// truthy is the predicate that holds where n is TRUE in Trino.
func (c converter) truthy(n *pnode) (obj, error) {
	switch n.op {
	case opAnd:
		return c.both("and", c.truthy, n)
	case opOr:
		return c.both("or", c.truthy, n)
	case opNot:
		return c.falsy(n.kids[0])
	}
	return c.test(n, true)
}

// falsy is the predicate that holds where n is FALSE in Trino.
func (c converter) falsy(n *pnode) (obj, error) {
	switch n.op {
	case opAnd:
		return c.both("or", c.falsy, n)
	case opOr:
		return c.both("and", c.falsy, n)
	case opNot:
		return c.truthy(n.kids[0])
	}
	return c.test(n, false)
}

func (c converter) both(typ string, conv func(*pnode) (obj, error), n *pnode) (obj, error) {
	left, err := conv(n.kids[0])
	if err != nil {
		return nil, err
	}
	right, err := conv(n.kids[1])
	if err != nil {
		return nil, err
	}
	return binary(typ, left, right), nil
}

func binary(typ string, left, right obj) obj {
	return obj{"type": typ, "left": left, "right": right}
}

func unary(typ string, child obj) obj { return obj{"type": typ, "child": child} }

func idRef(f Field) obj { return obj{"type": "reference", "id": f.ID} }

func literalOf(v any) obj { return obj{"type": "literal", "value": v} }

// test converts a column test: the test itself where want is true, its
// negation where false, guarded so a null or NaN value gets Trino's answer.
func (c converter) test(n *pnode, want bool) (obj, error) {
	f, err := c.field(n.col)
	if err != nil {
		return nil, err
	}
	ref := idRef(f)
	if n.op == opIsNull {
		return unary(pick(want, "is-null", "not-null"), ref), nil
	}
	values, err := literalValues(f, n.lits)
	if err != nil {
		return nil, err
	}
	return guard(f, ref, columnTests[n.op](n, ref, values, want), want), nil
}

func pick(want bool, yes, no string) string {
	if want {
		return yes
	}
	return no
}

// guard holds test to the rows where the column is not null and, on a
// float or double column, to Trino's answer for NaN: no NaN row passes a
// test, every NaN row passes its negation.
func guard(f Field, ref, test obj, want bool) obj {
	switch {
	case !isFloating(f):
	case want:
		test = binary("and", unary("not-nan", ref), test)
	default:
		test = binary("or", unary("is-nan", ref), test)
	}
	return binary("and", unary("not-null", ref), test)
}

func isFloating(f Field) bool { return f.Type == "float" || f.Type == "double" }

// negations maps each comparison to its negation over non-null values.
var negations = map[string]string{"eq": "not-eq", "lt": "gt-eq", "lt-eq": "gt", "gt": "lt-eq", "gt-eq": "lt"}

// columnTests builds each test, or its negation, from the column reference
// and its literals' Literal objects.
var columnTests = map[pop]func(n *pnode, ref obj, values []any, want bool) obj{
	opCompare: func(n *pnode, ref obj, values []any, want bool) obj {
		return binary(pick(want, n.cmp, negations[n.cmp]), ref, values[0].(obj))
	},
	opIn: func(_ *pnode, ref obj, values []any, want bool) obj {
		return obj{"type": pick(want, "in", "not-in"), "child": ref, "values": values}
	},
	opBetween: func(_ *pnode, ref obj, values []any, want bool) obj {
		lo, hi := values[0].(obj), values[1].(obj)
		if want {
			return binary("and", binary("gt-eq", ref, lo), binary("lt-eq", ref, hi))
		}
		return binary("or", binary("lt", ref, lo), binary("gt", ref, hi))
	},
	opPrefix: func(_ *pnode, ref obj, values []any, want bool) obj {
		return binary(pick(want, "starts-with", "not-starts-with"), ref, values[0].(obj))
	},
}

// nestedTypes are the field types a portable filter cannot test: the spec's
// read restrictions bind a filter to primitive fields.
var nestedTypes = toSet("struct", "list", "map", "variant")

func (c converter) field(col colRef) (Field, error) {
	f, ok := c.schema.lookup(col.name, col.quoted)
	if !ok {
		return Field{}, ruleError(CodeUnknownColumn, fmt.Sprintf("the column at offset %d is not in the table's schema", col.pos))
	}
	if nestedTypes[f.Type] {
		return Field{}, ruleError(CodeTypeMismatch, fmt.Sprintf("the column at offset %d is not of a primitive type", col.pos))
	}
	return f, nil
}

func literalValues(f Field, lits []literal) ([]any, error) {
	values := make([]any, 0, len(lits))
	for _, lit := range lits {
		v, err := literalValue(f, lit)
		if err != nil {
			return nil, ruleError(CodeTypeMismatch, fmt.Sprintf("the literal at offset %d does not fit its column's type: %v", lit.pos, err))
		}
		values = append(values, literalOf(v))
	}
	return values, nil
}

// literalValue serializes lit as the spec's PrimitiveTypeValue for f's
// type. The error is a fixed description; the caller adds the offset.
func literalValue(f Field, lit literal) (any, error) {
	conv, ok := literalConverters[baseType(f.Type)]
	if !ok {
		return nil, errors.New("no portable literal has the column's type")
	}
	return conv(f, lit)
}

// baseType is a type without its parameters: decimal for decimal(p,s),
// fixed for fixed[n].
func baseType(t string) string {
	if i := strings.IndexAny(t, "(["); i >= 0 {
		return t[:i]
	}
	return t
}

var errLiteralKind = errors.New("the literal is of another type")

var literalConverters = map[string]func(Field, literal) (any, error){
	"string":         stringValue,
	"boolean":        boolValue,
	"int":            intValue(32),
	"long":           intValue(64),
	"float":          floatValue,
	"double":         floatValue,
	"decimal":        decimalValue,
	"date":           dateValue,
	"timestamp":      timestampValue(6, false),
	"timestamp_ns":   timestampValue(9, false),
	"timestamptz":    timestampValue(6, true),
	"timestamptz_ns": timestampValue(9, true),
}

func stringValue(_ Field, lit literal) (any, error) {
	if lit.kind != litString {
		return nil, errLiteralKind
	}
	return lit.text, nil
}

func boolValue(_ Field, lit literal) (any, error) {
	if lit.kind != litBool {
		return nil, errLiteralKind
	}
	return lit.text == "true", nil
}

func intValue(bits int) func(Field, literal) (any, error) {
	return func(_ Field, lit literal) (any, error) {
		if lit.kind != litInteger {
			return nil, errLiteralKind
		}
		v, err := strconv.ParseInt(lit.text, 10, bits)
		if err != nil {
			return nil, errors.New("the integer is out of the column's range")
		}
		return v, nil
	}
}

func isNumeric(lit literal) bool { return lit.kind == litInteger || lit.kind == litDecimal }

func floatValue(_ Field, lit literal) (any, error) {
	if !isNumeric(lit) {
		return nil, errLiteralKind
	}
	v, err := strconv.ParseFloat(lit.text, 64)
	if err != nil {
		return nil, errors.New("the number is out of the column's range")
	}
	return v + 0, nil // + 0 turns -0 into 0
}

var decimalType = regexp.MustCompile(`^decimal\(\s*([0-9]+)\s*,\s*([0-9]+)\s*\)$`)

// decimalValue serializes a number as the spec's DecimalTypeValue at the
// column's scale. A literal the column cannot hold exactly, with more
// fractional digits than its scale or more integer digits than its
// precision leaves, is refused: Trino would compare it exactly, and Iceberg
// cannot represent it as the column's type.
func decimalValue(f Field, lit literal) (any, error) {
	if !isNumeric(lit) {
		return nil, errLiteralKind
	}
	m := decimalType.FindStringSubmatch(f.Type)
	if m == nil {
		return nil, errors.New("the column's decimal type is malformed")
	}
	precision, _ := strconv.Atoi(m[1])
	scale, _ := strconv.Atoi(m[2])
	return scaleDecimal(lit.text, precision, scale)
}

func scaleDecimal(text string, precision, scale int) (string, error) {
	negative := strings.HasPrefix(text, "-")
	whole, frac, _ := strings.Cut(strings.TrimPrefix(text, "-"), ".")
	whole, frac = strings.TrimLeft(whole, "0"), strings.TrimRight(frac, "0")
	if len(frac) > scale || len(whole) > precision-scale {
		return "", errors.New("the number does not fit the column's precision and scale")
	}
	out := cmp.Or(whole, "0")
	if scale > 0 {
		out += "." + frac + strings.Repeat("0", scale-len(frac))
	}
	if negative && whole+frac != "" {
		out = "-" + out
	}
	return out, nil
}

var dateText = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// dateValue serializes a DATE literal as the spec's DateTypeValue.
func dateValue(_ Field, lit literal) (any, error) {
	if lit.kind != litDate {
		return nil, errLiteralKind
	}
	if _, err := time.Parse(time.DateOnly, lit.text); err != nil || !dateText.MatchString(lit.text) {
		return nil, errors.New("the date is not a valid YYYY-MM-DD date")
	}
	return lit.text, nil
}

// timestampText is the TIMESTAMP literal text a portable filter accepts:
// a date, optionally a time to the minute, second or a fraction of one, and
// optionally UTC or a numeric offset. Trino's named time zones are not
// accepted: their offsets change with the zone database.
var timestampText = regexp.MustCompile(
	`^([0-9]{4}-[0-9]{2}-[0-9]{2})(?: ([0-9]{2}:[0-9]{2})(?::([0-9]{2})(?:\.([0-9]+))?)?)? ?(UTC|[+-][0-9]{2}:[0-9]{2})?$`)

// timestampValue serializes a TIMESTAMP literal as the spec's
// TimestampTypeValue family, with digits fractional digits. A column with a
// time zone needs a literal with one, converted to UTC; a column without
// needs a literal without. Trino would otherwise read the literal in the
// session's time zone, which an Iceberg reader does not know.
func timestampValue(digits int, zoned bool) func(Field, literal) (any, error) {
	return func(_ Field, lit literal) (any, error) {
		if lit.kind != litTimestamp {
			return nil, errLiteralKind
		}
		return formatTimestamp(lit.text, digits, zoned)
	}
}

func formatTimestamp(text string, digits int, zoned bool) (string, error) {
	t, hasZone, err := parseTimestamp(text, digits)
	if err != nil {
		return "", err
	}
	if hasZone != zoned {
		return "", errors.New("a timestamptz column needs UTC or an offset in the literal, a timestamp column neither")
	}
	layout := "2006-01-02T15:04:05." + strings.Repeat("0", digits)
	if zoned {
		return t.UTC().Format(layout + "-07:00"), nil
	}
	return t.Format(layout), nil
}

// parseTimestamp parses a TIMESTAMP literal's text, refusing more
// fractional digits than digits, and reports whether it had a zone.
func parseTimestamp(text string, digits int) (time.Time, bool, error) {
	m := timestampText.FindStringSubmatch(text)
	if m == nil {
		return time.Time{}, false, errors.New("the timestamp is not YYYY-MM-DD HH:MM:SS.fff, optionally with UTC or an offset")
	}
	date, clock, seconds, frac, zone := m[1], cmp.Or(m[2], "00:00"), cmp.Or(m[3], "00"), strings.TrimRight(m[4], "0"), m[5]
	if len(frac) > digits {
		return time.Time{}, false, errors.New("the timestamp is more precise than the column")
	}
	value := date + "T" + clock + ":" + seconds + "." + cmp.Or(frac, "0") + strings.Replace(cmp.Or(zone, "Z"), "UTC", "Z", 1)
	t, err := time.Parse("2006-01-02T15:04:05.999999999Z07:00", value)
	if err != nil {
		return time.Time{}, false, errors.New("the timestamp is not a valid date and time")
	}
	return t, zone != "", nil
}

// Standard masks: the column actions of the spec's Action schema, each
// with the types its "Applicable to" lists. The spec forbids a server to
// return an action for any other type, so a standard mask on another type
// is a type mismatch. replace-with-null applies to every optional field and
// to no required one. No action takes a parameter: mask-to-fixed-value's
// value is fixed per type by the spec.
var standardMasks = map[string]func(Field) bool{
	"mask-alphanum":       typeIn("string"),
	"mask-to-fixed-value": hasFixedValue,
	"replace-with-null":   func(f Field) bool { return !f.Required },
	"show-first-4":        typeIn("string"),
	"show-last-4":         typeIn("string"),
	"truncate-to-year":    typeIn("date", "timestamp", "timestamptz", "timestamp_ns", "timestamptz_ns"),
	"truncate-to-month":   typeIn("date", "timestamp", "timestamptz", "timestamp_ns", "timestamptz_ns"),
	"sha-256-global":      typeIn("string", "int", "long", "binary"),
	"sha-256-query-local": typeIn("string", "int", "long", "binary"),
}

func typeIn(types ...string) func(Field) bool {
	return func(f Field) bool { return slices.Contains(types, f.Type) }
}

// fixedValueTypes are the types MaskToFixedValue defines a fixed value for;
// decimal(p,s) and fixed[n] by their base type.
var fixedValueTypes = toSet(
	"boolean", "int", "long", "float", "double", "decimal", "string", "date", "time",
	"timestamp", "timestamptz", "timestamp_ns", "timestamptz_ns", "uuid", "fixed",
	"binary", "variant", "list", "map", "struct",
)

func hasFixedValue(f Field) bool { return fixedValueTypes[baseType(f.Type)] }

// columnAction is the spec's Action for a standard mask on f.
func columnAction(action string, f Field) (obj, error) {
	if !standardMasks[action](f) {
		return nil, ruleError(CodeTypeMismatch, "the standard mask does not apply to the column's type")
	}
	return obj{"action": action, "field-id": f.ID}, nil
}
