package rules

import (
	"fmt"
	"strings"
)

// Quantified subqueries.
//
// Trino plans `x IN (<query>)` and `x <op> ANY|SOME|ALL (<query>)` as a
// semi-join, and pushes a reader's own predicates below it: they run on
// every row of the table, before the filter has dropped any. A predicate
// that fails on a hidden row then reports that row's value in its error
// (`Cannot cast 'secret-eu' to INT`). A correlated EXISTS is planned so
// that the reader's predicates stay above the join, so it is the form a
// filter or mask must use instead. The check works on the lexer's tokens,
// so a keyword inside a string literal or quoted identifier never matches.

// unsafeSubqueryDetail is the refusal's detail: fixed text and an offset,
// never the expression's.
const unsafeSubqueryDetail = "a quantified subquery (IN, ANY, SOME or ALL over a subquery) at offset %d " +
	"is planned as a semi-join, which lets a reader's own failing expressions run on rows the filter hides; " +
	"write it as a correlated EXISTS, such as " +
	"EXISTS (SELECT 1 FROM entitlements e WHERE e.region = <table>.region AND e.user_email = current_user)"

// queryStarts are the reserved words a Trino query can begin with. Being
// reserved, none can start an ordinary value list such as IN ('EU', 'US').
var queryStarts = map[string]bool{"select": true, "with": true, "values": true, "table": true}

// comparisonOps are the operators a comparison quantifier follows.
var comparisonOps = map[string]bool{"=": true, "<>": true, "!=": true, "<": true, ">": true, "<=": true, ">=": true}

// checkExpression lexes a filter or mask expression and refuses one that
// holds a quantified subquery.
func checkExpression(expr string) error {
	toks, err := lex(expr)
	if err != nil {
		return err
	}
	return refuseQuantifiedSubquery(toks)
}

// refuseQuantifiedSubquery returns an unsafe_subquery error for the first
// IN, or ANY, SOME or ALL after a comparison operator, that is followed,
// past any opening parentheses, by the start of a query.
func refuseQuantifiedSubquery(toks []token) error {
	for i, t := range toks {
		if quantifies(toks, i) && startsQuery(toks, i+1) {
			return ruleError(CodeUnsafeSubquery, fmt.Sprintf(unsafeSubqueryDetail, t.pos))
		}
	}
	return nil
}

// quantifies reports whether toks[i] is IN or a comparison quantifier.
// ANY, SOME and ALL quantify only right after a comparison operator; ALL
// elsewhere is a set quantifier, as in UNION ALL inside an EXISTS.
func quantifies(toks []token, i int) bool {
	if toks[i].kind != tokIdent {
		return false
	}
	switch strings.ToLower(toks[i].text) {
	case "in":
		return true
	case "any", "some", "all":
		return i > 0 && isComparison(toks[i-1])
	}
	return false
}

func isComparison(t token) bool { return t.kind == tokOp && comparisonOps[t.text] }

// startsQuery reports whether a query starts at toks[i], after any number
// of opening parentheses.
func startsQuery(toks []token, i int) bool {
	for i < len(toks) && toks[i].kind == tokOp && toks[i].text == "(" {
		i++
	}
	return i < len(toks) && toks[i].kind == tokIdent && queryStarts[strings.ToLower(toks[i].text)]
}
