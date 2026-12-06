package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// DocumentVersion is the only rule document version: the "version" every
// document carries, and the one DecodeDocument accepts.
const DocumentVersion = 1

// Document is one catalog's full rule set, as exported and imported:
// {"version": 1, "catalog": "...", "rules": [<rule>, ...]}, each rule in
// its JSON shape without the catalog. JSON and YAML carry the same schema.
type Document struct {
	Catalog string
	Rules   []Rule
}

// Format is a document's encoding.
type Format string

const (
	FormatJSON Format = "json"
	FormatYAML Format = "yaml"
)

// DecodeDocument decodes a document strictly: unknown fields, repeated keys
// and a version other than DocumentVersion are refused in either format, and
// each rule is parsed as ParseRule parses one, under the document's catalog.
// Two masks on one column are refused. The rules are not checked against
// their tables' schemas; that needs the catalog.
func DecodeDocument(data []byte, f Format) (Document, error) {
	n, err := parseTree(data, f)
	if err != nil {
		return Document{}, err
	}
	return documentFromNode(n)
}

func parseTree(data []byte, f Format) (node, error) {
	switch f {
	case FormatJSON:
		return parseJSON(data)
	case FormatYAML:
		return parseYAML(data)
	}
	return node{}, fmt.Errorf("rules: unknown document format %q", f)
}

var documentFields = []string{"version", "catalog", "rules"}

func documentFromNode(n node) (Document, error) {
	if err := checkDocumentFields(n); err != nil {
		return Document{}, err
	}
	version, _ := n.member("version")
	if version.kind != nodeNumber || version.str != fmt.Sprint(DocumentVersion) {
		return Document{}, invalidRule(fmt.Sprintf("version must be %d", DocumentVersion))
	}
	catalogNode, _ := n.member("catalog")
	catalog, err := catalogNode.asString("catalog")
	if err != nil {
		return Document{}, err
	}
	rulesNode, _ := n.member("rules")
	return documentRules(catalog, rulesNode)
}

func checkDocumentFields(n node) error {
	if n.kind != nodeObject {
		return invalidRule("a document must be an object")
	}
	for _, m := range n.members {
		if !slices.Contains(documentFields, m.key) {
			return invalidRule("unknown field " + quoteKey(m.key))
		}
	}
	for _, k := range documentFields {
		if _, ok := n.member(k); !ok {
			return invalidRule(k + " is required")
		}
	}
	return nil
}

func documentRules(catalog string, rulesNode node) (Document, error) {
	if rulesNode.kind != nodeArray {
		return Document{}, invalidRule("rules must be a list")
	}
	doc := Document{Catalog: catalog}
	for i, rn := range rulesNode.items {
		r, err := ruleFromNode(catalog, rn)
		if err != nil {
			return Document{}, within(fmt.Sprintf("rules[%d]", i), err)
		}
		doc.Rules = append(doc.Rules, r)
	}
	if err := CheckUnique(doc.Rules); err != nil {
		return Document{}, err
	}
	return doc, nil
}

type documentJSON struct {
	Version int    `json:"version"`
	Catalog string `json:"catalog"`
	Rules   []Rule `json:"rules"`
}

// EncodeDocument encodes doc in format f. Every rule must pass Validate and
// belong to doc's catalog, and no two may mask one column, so the result
// always decodes again: DecodeDocument(EncodeDocument(doc)) is doc with the
// output fields of its rules cleared.
func EncodeDocument(doc Document, f Format) ([]byte, error) {
	if f != FormatJSON && f != FormatYAML {
		return nil, fmt.Errorf("rules: unknown document format %q", f)
	}
	if err := doc.validate(); err != nil {
		return nil, err
	}
	rules := doc.Rules
	if rules == nil {
		rules = []Rule{}
	}
	data, err := marshalDocumentJSON(documentJSON{Version: DocumentVersion, Catalog: doc.Catalog, Rules: rules})
	if err != nil || f == FormatJSON {
		return data, err
	}
	return jsonToYAML(data)
}

func (doc Document) validate() error {
	for i, r := range doc.Rules {
		if r.Catalog != doc.Catalog {
			return invalidRule(fmt.Sprintf("rules[%d] belongs to another catalog", i))
		}
		if err := r.Validate(); err != nil {
			return within(fmt.Sprintf("rules[%d]", i), err)
		}
	}
	return CheckUnique(doc.Rules)
}

func marshalDocumentJSON(doc documentJSON) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// jsonToYAML re-renders a JSON document as YAML, so the two formats can
// never drift apart in shape.
func jsonToYAML(data []byte) ([]byte, error) {
	n, err := parseJSON(data)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(toYAML(n)); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CheckUnique refuses two column masks on the same column of the same
// table: two whose columns have one ColumnKey.
func CheckUnique(rules []Rule) error {
	seen := map[string]int{}
	for i, r := range rules {
		if r.Kind != KindColumnMask {
			continue
		}
		k := fmt.Sprintf("%q %q %q %q", r.Catalog, r.Namespace, r.Table, ColumnKey(r.Column))
		if j, ok := seen[k]; ok {
			return ruleError(CodeDuplicateMask, fmt.Sprintf("rules[%d] and rules[%d] mask the same column", j, i))
		}
		seen[k] = i
	}
	return nil
}

// ColumnKey is the key two column masks of one table clash on: the
// column's name case-folded. Columns compare ignoring case, as they resolve
// in Trino, so two masks that could land on one column clash even before
// the schema is known. The store holds a table to one mask per key, so it
// must key masks by this and nothing else.
func ColumnKey(name string) string { return foldCase(name) }

// foldCase maps every rune to the smallest rune it case-folds to, so two
// names fold alike exactly when strings.EqualFold holds for them.
func foldCase(s string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, s)
}
