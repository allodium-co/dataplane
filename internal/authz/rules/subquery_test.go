package rules

import (
	"regexp"
	"strings"
	"testing"
)

var offsetDigits = regexp.MustCompile(`offset [0-9]+`)

// existsFilter is the correlated form of an entitlements filter, the one
// the refusal points to.
const existsFilter = "EXISTS (SELECT 1 FROM entitlements e WHERE e.region = orders.region AND e.user_email = current_user)"

// A filter or mask expression with a quantified subquery is refused with
// unsafe_subquery, wherever in the expression it sits, and the refusal
// does not repeat the expression.
func TestValidateRefusesQuantifiedSubqueries(t *testing.T) {
	cases := []struct {
		name, where string
		rule        Rule
	}{
		{"IN", "filter", rowFilter("region IN (SELECT region FROM entitlements WHERE user_email = current_user)")},
		{"NOT IN", "filter", rowFilter("region NOT IN (SELECT region FROM blocked)")},
		{"= ANY", "filter", rowFilter("x = ANY (SELECT x FROM allowed)")},
		{"<> SOME", "filter", rowFilter("x <> SOME (SELECT x FROM allowed)")},
		{"> ALL in double parentheses", "filter", rowFilter("x > ALL ((SELECT x FROM limits))")},
		{"no space before the parenthesis", "filter", rowFilter("region IN(SELECT region FROM entitlements)")},
		{"mixed case", "filter", rowFilter("region In (sElEcT region FROM entitlements)")},
		{"lower-case quantifier", "filter", rowFilter("x >= any (select x FROM allowed)")},
		{"across lines", "filter", rowFilter("region IN\n  (\n    SELECT region FROM entitlements)")},
		{"WITH query", "filter", rowFilter("region IN (WITH r AS (SELECT region FROM entitlements) SELECT region FROM r)")},
		{"VALUES query", "filter", rowFilter("region IN (VALUES 'EU', 'US')")},
		{"TABLE query", "filter", rowFilter("region IN (TABLE entitlements_regions)")},
		{"nested in AND", "filter", rowFilter("qty > 0 AND region IN (SELECT region FROM entitlements)")},
		{"nested in OR and parentheses", "filter", rowFilter("(qty > 0 OR (region IN (SELECT region FROM entitlements))) AND true")},
		{"after a safe EXISTS", "filter", rowFilter(existsFilter + " OR region IN (SELECT region FROM entitlements)")},
		{"inside an EXISTS", "filter", rowFilter("EXISTS (SELECT 1 FROM e WHERE e.r IN (SELECT r FROM f))")},
		{"in a mask expression", "mask.expression",
			columnMask("email", Mask{Expression: "CASE WHEN region IN (SELECT region FROM entitlements) THEN email END"})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.rule.Validate()
			if CodeOf(err) != CodeUnsafeSubquery {
				t.Fatalf("Validate = %v, want code %s", err, CodeUnsafeSubquery)
			}
			// The detail is the fixed text and an offset, so nothing of the
			// expression can be in it.
			got := offsetDigits.ReplaceAllString(err.Error(), "offset %d")
			if want := "rules: unsafe_subquery: " + tc.where + ": " + unsafeSubqueryDetail; got != want {
				t.Fatalf("Validate = %q\nwant      %q", err, want)
			}
		})
	}
}

// What only looks like a quantified subquery passes: a correlated EXISTS,
// a value list, the keywords inside a string or quoted identifier, names
// that start with a keyword, and the set quantifier ALL.
func TestValidateAllowsWhatIsNoQuantifiedSubquery(t *testing.T) {
	for _, r := range []Rule{
		rowFilter(existsFilter),
		rowFilter("NOT EXISTS (SELECT 1 FROM blocked b WHERE b.region = orders.region)"),
		rowFilter("region IN ('EU', 'US')"),
		rowFilter("region NOT IN (('EU'), 'US')"),
		rowFilter("qty IN (1, (2))"),
		rowFilter("note = 'IN (SELECT x)'"),
		rowFilter(`"in" = 'x' AND "any" = 'y'`),
		rowFilter(`"in" IN ('x')`),
		rowFilter("any_value IS NOT NULL AND some_col > 0 AND all_flag"),
		rowFilter("region = (SELECT max(region) FROM entitlements)"),
		rowFilter("EXISTS (SELECT 1 FROM a WHERE a.r = orders.region UNION ALL SELECT 1 FROM b WHERE b.r = orders.region)"),
		rowFilter("EXISTS (SELECT 1 FROM a UNION ALL (SELECT 1 FROM b))"),
		rowFilter("position('x' IN region) > 0"),
		rowFilter("region IN"),
		columnMask("email", Mask{Expression: "CASE WHEN " + existsFilter + " THEN email END"}),
		columnMask("email", Mask{Standard: "replace-with-null"}),
	} {
		t.Run(r.Filter+r.Mask.Expression+r.Mask.Standard, func(t *testing.T) {
			if err := r.Validate(); err != nil {
				t.Fatalf("Validate = %v, want nil", err)
			}
		})
	}
}

// The offset is the quantifying keyword's.
func TestUnsafeSubqueryOffset(t *testing.T) {
	err := rowFilter("qty > 0 AND region NOT IN (SELECT region FROM blocked)").Validate()
	if !strings.Contains(err.Error(), "subquery (IN, ANY, SOME or ALL over a subquery) at offset 23 ") {
		t.Fatalf("Validate = %v, want the offset of IN", err)
	}
}

// The lexer's own refusals come first: an expression it refuses is
// invalid_expression even if it also holds a quantified subquery.
func TestValidateLexesBeforeTheSubqueryCheck(t *testing.T) {
	err := rowFilter("region IN (SELECT region FROM entitlements); DROP TABLE t").Validate()
	if CodeOf(err) != CodeInvalidExpression {
		t.Fatalf("Validate = %v, want code %s", err, CodeInvalidExpression)
	}
}

// An imported document with one such rule is refused as a whole, naming
// the rule's index, and yields no rules.
func TestDecodeDocumentRefusesAQuantifiedSubquery(t *testing.T) {
	const ok = `{"namespace":["sales"],"table":"orders","kind":"row_filter","all_readers":true,"filter":"region = 'EU'"}`
	const unsafe = `{"namespace":["sales"],"table":"orders","kind":"row_filter","groups":["hr"],` +
		`"filter":"region IN (SELECT region FROM entitlements WHERE user_email = current_user)"}`
	for _, f := range []Format{FormatJSON, FormatYAML} {
		t.Run(string(f), func(t *testing.T) {
			data := `{"version":1,"catalog":"acme","rules":[` + ok + `,` + unsafe + `]}`
			doc, err := DecodeDocument([]byte(data), f)
			if CodeOf(err) != CodeUnsafeSubquery {
				t.Fatalf("DecodeDocument = %v, want code %s", err, CodeUnsafeSubquery)
			}
			if !strings.Contains(err.Error(), "rules[1]: filter: a quantified subquery") {
				t.Fatalf("DecodeDocument = %q, want it to name rules[1]", err)
			}
			if len(doc.Rules) != 0 || doc.Catalog != "" {
				t.Fatalf("DecodeDocument returned %#v beside its error", doc)
			}
		})
	}
}
