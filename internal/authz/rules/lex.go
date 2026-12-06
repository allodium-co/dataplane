package rules

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxExpressionBytes is the longest filter or mask expression accepted, in
// bytes. A real row filter or mask is a line or two of SQL; the cap keeps a
// rule's text, and the work of lexing and parsing it, small, so a rule can
// be stored, logged and wrapped into a dry-run query without surprises.
const MaxExpressionBytes = 8 << 10

// The lexer.
//
// A Trino-evaluated expression is later wrapped as
// `SELECT (<expr>) FROM <table> WHERE false` and run as a dry run. Text that
// closes the wrapper's parenthesis itself could append a query of its own:
// `true) FROM t WHERE false UNION ALL SELECT (false` keeps the parentheses
// balanced overall and would run. So every expression first passes a lexer
// over Trino's token grammar, which refuses what could change the shape of
// the wrapping statement: a parenthesis depth that goes below zero or does
// not end at zero, a ';', a comment that could hide the wrapper's tail, an
// unterminated string or quoted identifier that could swallow it, and a '?'
// parameter marker. Any character that starts no Trino token is refused too,
// so the lexer never has to guess how Trino would read it.

type tokenKind int

const (
	tokIdent tokenKind = iota + 1
	tokQuotedIdent
	tokString
	tokUnicodeString
	tokBinaryString
	tokNumber
	tokOp
)

// token is one lexed token. text is an identifier or number as written, a
// string's or quoted identifier's value with its escapes undone, or an
// operator. pos is its byte offset in the expression.
type token struct {
	kind tokenKind
	text string
	pos  int
}

// Lex checks that expr is one Trino expression's worth of tokens that cannot
// break out of the parentheses it is later wrapped in. It returns an
// invalid_expression error naming the offset and the kind of problem, never
// the expression's text.
func Lex(expr string) error {
	_, err := lex(expr)
	return err
}

func lex(expr string) ([]token, error) {
	if err := checkExpressionText(expr); err != nil {
		return nil, err
	}
	l := &lexer{src: expr}
	for l.pos < len(l.src) {
		if err := l.step(); err != nil {
			return nil, err
		}
	}
	if l.depth != 0 {
		return nil, exprError("a parenthesis is never closed")
	}
	return l.toks, nil
}

func checkExpressionText(expr string) error {
	switch {
	case len(expr) > MaxExpressionBytes:
		return exprError(fmt.Sprintf("the expression is longer than %d bytes", MaxExpressionBytes))
	case !utf8.ValidString(expr):
		return exprError("the expression is not valid UTF-8")
	case strings.Trim(expr, " \t\r\n") == "":
		return exprError("the expression is empty")
	}
	return nil
}

type lexer struct {
	src   string
	pos   int
	depth int
	toks  []token
}

func (l *lexer) step() error {
	c := l.src[l.pos]
	switch {
	case isSpace(c):
		l.pos++
		return nil
	case c == '\'' || c == '"':
		return l.quoted(quotedKind(c), l.pos, l.pos)
	case l.atNumber():
		l.number()
		return nil
	case isIdentStart(c):
		return l.word()
	}
	return l.punct()
}

// isSpace is Trino's whitespace. Any other space character is refused as
// unexpected, like every character that starts no token.
func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// isIdentStart and isIdentChar are Trino's unquoted identifier: ASCII
// letters, digits and '_', not starting with a digit.
func isIdentStart(c byte) bool { return isLetter(c) || c == '_' }

func isIdentChar(c byte) bool { return isIdentStart(c) || isDigit(c) }

func quotedKind(quote byte) tokenKind {
	if quote == '"' {
		return tokQuotedIdent
	}
	return tokString
}

// peek returns the byte off bytes ahead, or 0 past the end.
func (l *lexer) peek(off int) byte {
	if l.pos+off < len(l.src) {
		return l.src[l.pos+off]
	}
	return 0
}

func (l *lexer) emit(kind tokenKind, text string, pos int) {
	l.toks = append(l.toks, token{kind: kind, text: text, pos: pos})
}

// quoted lexes the string or quoted identifier whose opening quote is at
// quotePos; start is where its token begins, before any U& or X prefix. A
// doubled quote is an escaped quote.
func (l *lexer) quoted(kind tokenKind, start, quotePos int) error {
	q := l.src[quotePos]
	var b strings.Builder
	i := quotePos + 1
	for {
		j := strings.IndexByte(l.src[i:], q)
		if j < 0 {
			return exprError(fmt.Sprintf("%s starting at offset %d is never closed", quotedName(kind), start))
		}
		j += i
		b.WriteString(l.src[i:j])
		if j+1 < len(l.src) && l.src[j+1] == q {
			b.WriteByte(q)
			i = j + 2
			continue
		}
		l.pos = j + 1
		l.emit(kind, b.String(), start)
		return nil
	}
}

func quotedName(kind tokenKind) string {
	if kind == tokQuotedIdent {
		return "a quoted identifier"
	}
	return "a string"
}

// atNumber reports whether a number starts here: a digit, or a '.' before
// a digit.
func (l *lexer) atNumber() bool {
	return isDigit(l.peek(0)) || l.peek(0) == '.' && isDigit(l.peek(1))
}

// number lexes a numeric literal loosely: digits, letters, '_' and '.', and
// an exponent's sign when a digit follows it. Only the portable parser looks
// inside a number, and it accepts plain integers and decimals alone; any
// other run of these characters is left for Trino to read or refuse. A sign
// is taken only before a digit, so "1e--x" still ends at a comment.
func (l *lexer) number() {
	start := l.pos
	l.pos++
	for l.pos < len(l.src) && l.numberChar() {
		l.pos++
	}
	l.emit(tokNumber, l.src[start:l.pos], start)
}

func (l *lexer) numberChar() bool {
	c := l.peek(0)
	if c == '+' || c == '-' {
		prev := l.src[l.pos-1]
		return (prev == 'e' || prev == 'E') && isDigit(l.peek(1))
	}
	return isIdentChar(c) || c == '.'
}

// word lexes an identifier, or the U&'...' or X'...' literal it prefixes.
func (l *lexer) word() error {
	start := l.pos
	for l.pos < len(l.src) && isIdentChar(l.src[l.pos]) {
		l.pos++
	}
	w := l.src[start:l.pos]
	if strings.EqualFold(w, "u") && l.peek(0) == '&' && l.peek(1) == '\'' {
		return l.quoted(tokUnicodeString, start, l.pos+1)
	}
	if strings.EqualFold(w, "x") && l.peek(0) == '\'' {
		return l.quoted(tokBinaryString, start, l.pos)
	}
	l.emit(tokIdent, w, start)
	return nil
}

// refusals are the character sequences outside strings and quoted
// identifiers that are refused wherever they appear, checked before the
// operators so "--" is never read as two minus signs.
var refusals = []struct{ prefix, what string }{
	{"--", "a comment"},
	{"/*", "a comment"},
	{";", "a semicolon"},
	{"?", "a parameter marker"},
}

// operators are Trino's operator and punctuation tokens, two-character ones
// first so the longest match wins.
var operators = []string{
	"<=", ">=", "<>", "!=", "||", "->", "=>",
	"(", ")", "[", "]", ",", ".", "=", "<", ">", "+", "-", "*", "/", "%",
}

func (l *lexer) punct() error {
	rest := l.src[l.pos:]
	for _, r := range refusals {
		if strings.HasPrefix(rest, r.prefix) {
			return exprError(fmt.Sprintf("%s at offset %d", r.what, l.pos))
		}
	}
	for _, op := range operators {
		if strings.HasPrefix(rest, op) {
			return l.operator(op)
		}
	}
	return exprError(fmt.Sprintf("an unexpected character at offset %d", l.pos))
}

// operator emits op, tracking the parenthesis depth, which must never go
// below zero: a ')' that closes nothing would close the wrapper's.
func (l *lexer) operator(op string) error {
	switch op {
	case "(":
		l.depth++
	case ")":
		l.depth--
		if l.depth < 0 {
			return exprError(fmt.Sprintf("a closing parenthesis at offset %d closes nothing", l.pos))
		}
	}
	l.emit(tokOp, op, l.pos)
	l.pos += len(op)
	return nil
}
