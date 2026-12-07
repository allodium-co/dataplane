package rules

import (
	"strings"
	"testing"
)

// injection is the breakout the lexer exists to stop: balanced overall, it
// closes the dry run's wrapping parenthesis and appends a query of its own.
const injection = "true) FROM t WHERE false UNION ALL SELECT (false"

func TestLexRefuses(t *testing.T) {
	cases := []struct {
		name, expr, detail string
	}{
		{"wrapper breakout", injection, "closes nothing"},
		{"close before open", ") (", "closes nothing"},
		{"depth below zero mid-way", "(a = 1)) OR ((b = 2)", "closes nothing"},
		{"unclosed parenthesis", "(a = 1", "never closed"},
		{"semicolon", "a = 1; DROP TABLE t", "a semicolon at offset 5"},
		{"trailing semicolon", "a = 1;", "a semicolon"},
		{"line comment", "a = 1 -- note", "a comment at offset 6"},
		{"line comment hiding the tail", "a = 1 --", "a comment"},
		{"block comment", "a = /* x */ 1", "a comment at offset 4"},
		{"unclosed block comment", "a = 1 /*", "a comment"},
		{"comment after a number's exponent", "a = 1e--5", "a comment"},
		{"comment after less-than", "a <--1", "a comment"},
		{"parameter marker", "a = ?", "a parameter marker"},
		{"unterminated string", "a = 'abc", "a string starting at offset 4 is never closed"},
		{"string ending in an escaped quote", "a = 'it''", "never closed"},
		{"unterminated quoted identifier", `"abc = 1`, "a quoted identifier starting at offset 0"},
		{"unterminated unicode string", "a = U&'abc", "never closed"},
		{"unterminated binary string", "a = X'00", "never closed"},
		{"empty", "", "empty"},
		{"whitespace only", " \t\r\n ", "empty"},
		{"too long", "a = '" + strings.Repeat("x", MaxExpressionBytes) + "'", "longer than 8192 bytes"},
		{"invalid UTF-8", "a = '\xff'", "not valid UTF-8"},
		{"backquoted identifier", "`a` = 1", "an unexpected character at offset 0"},
		{"lone bang", "a ! 1", "unexpected character"},
		{"ampersand", "a & 1", "unexpected character"},
		{"non-ASCII identifier", "région = 'EU'", "unexpected character"},
		{"non-breaking space", "a = 1", "unexpected character"},
		{"form feed", "a\f= 1", "unexpected character"},
		{"backslash", `a = \1`, "unexpected character"},
		{"brace", "a = {1}", "unexpected character"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Lex(tc.expr)
			if CodeOf(err) != CodeInvalidExpression {
				t.Fatalf("Lex = %v, want %s", err, CodeInvalidExpression)
			}
			if !strings.Contains(err.Error(), tc.detail) {
				t.Fatalf("Lex = %q, want it to say %q", err, tc.detail)
			}
		})
	}
}

// A refusal names the offset and the kind of problem, never the text.
func TestLexErrorDoesNotEchoTheExpression(t *testing.T) {
	err := Lex(injection)
	if err == nil || strings.Contains(err.Error(), "UNION") {
		t.Fatalf("Lex = %v, want a refusal that does not quote the expression", err)
	}
}

func TestLexAccepts(t *testing.T) {
	cases := []struct {
		name, expr string
	}{
		{"comparison", "region = 'EU'"},
		{"string with a semicolon", "note = 'a; b'"},
		{"string with a line comment", "note = 'a -- b'"},
		{"string with a block comment", "note = '/* b */'"},
		{"string with a closing parenthesis", "note = 'a)'"},
		{"string with an escaped quote", "name = 'O''Brien'"},
		{"string that is one escaped quote", "c = ''''"},
		{"string with a question mark", "q = 'why?'"},
		{"string with an injection", "note = '" + injection + "'"},
		{"string across lines", "note = 'a\nb'"},
		{"quoted identifier with a semicolon", `"a;b" = 1`},
		{"quoted identifier with an escaped quote", `"say ""hi""" = 1`},
		{"quoted identifier with a parenthesis", `")" = 1`},
		{"unicode string", `name = U&'\0041'`},
		{"unicode string with an escape clause", `name = U&'#0041' UESCAPE '#'`},
		{"binary string", "b = X'00ff'"},
		{"lower-case binary string", "b = x'00ff'"},
		{"identifier named x", "x = 1"},
		{"identifier named u", "u = 1"},
		{"subquery", "EXISTS (SELECT 1 FROM entitlements e WHERE e.region = orders.region AND e.user_email = current_user)"},
		{"nested parentheses", "((a = 1) AND (b = 2)) OR (c = 3)"},
		{"arithmetic and minus", "a - -1 > b * 2 / 3 % 4"},
		{"exponent", "a > 1e-5 AND b < 2.5E+3"},
		{"leading-dot decimal", "a > .5"},
		{"operators", "a <= 1 AND b >= 2 AND c <> 3 AND d != 4 AND e || f = 'x'"},
		{"lambda and subscript", "any_match(tags, t -> t = 'x') AND arr[1] = 2"},
		{"named argument", "f(x => 1) = 2"},
		{"qualified name", "t.region = 'EU'"},
		{"trailing dot", "a = t."},
		{"tabs and newlines", "a = 1\r\n\tAND b = 2"},
		{"at the length cap", "a = '" + strings.Repeat("x", MaxExpressionBytes-6) + "'"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := Lex(tc.expr); err != nil {
				t.Fatalf("Lex = %v, want accepted", err)
			}
		})
	}
}

// The tokens carry what the portable parser reads: escapes undone, and the
// prefixed literals as kinds of their own.
func TestLexTokens(t *testing.T) {
	toks, err := lex(`"a""b" <> 'it''s' AND U&'x' = X'01' OR n >= -1.5e3`)
	if err != nil {
		t.Fatal(err)
	}
	want := []token{
		{tokQuotedIdent, `a"b`, 0}, {tokOp, "<>", 7}, {tokString, "it's", 10},
		{tokIdent, "AND", 18}, {tokUnicodeString, "x", 22}, {tokOp, "=", 28},
		{tokBinaryString, "01", 30}, {tokIdent, "OR", 36}, {tokIdent, "n", 39},
		{tokOp, ">=", 41}, {tokOp, "-", 44}, {tokNumber, "1.5e3", 45},
	}
	if len(toks) != len(want) {
		t.Fatalf("lex = %v, want %v", toks, want)
	}
	for i := range want {
		if toks[i] != want[i] {
			t.Errorf("token %d = %+v, want %+v", i, toks[i], want[i])
		}
	}
}
