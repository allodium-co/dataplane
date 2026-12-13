package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Rules and documents are decoded into one format-neutral tree first, so
// JSON and YAML are held to exactly the same schema by the same code. Both
// readers refuse rather than guess: a repeated key (which one wins is the
// reader's choice), anything after the value, and, in YAML, aliases, merge
// keys, non-string keys, several documents and tags outside YAML's core
// schema. Values are never decoded into Go structs, which would match keys
// without regard to case.

type nodeKind int

const (
	nodeNull nodeKind = iota + 1
	nodeBool
	nodeNumber
	nodeString
	nodeArray
	nodeObject
)

// node is a decoded value. str is a string's value or a number as written;
// members keep an object's order.
type node struct {
	kind    nodeKind
	str     string
	b       bool
	items   []node
	members []member
}

type member struct {
	key   string
	value node
}

func (n node) member(key string) (node, bool) {
	for _, m := range n.members {
		if m.key == key {
			return m.value, true
		}
	}
	return node{}, false
}

func (n node) asString(field string) (string, error) {
	if n.kind != nodeString {
		return "", invalidRule(field + " must be a string")
	}
	return n.str, nil
}

func (n node) asBool(field string) (bool, error) {
	if n.kind != nodeBool {
		return false, invalidRule(field + " must be a boolean")
	}
	return n.b, nil
}

// asStrings requires a list of strings; the result is non-nil.
func (n node) asStrings(field string) ([]string, error) {
	if n.kind != nodeArray {
		return nil, invalidRule(field + " must be a list of strings")
	}
	out := make([]string, 0, len(n.items))
	for i, item := range n.items {
		s, err := item.asString(fmt.Sprintf("%s[%d]", field, i))
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// asNullableStrings is asStrings, with null read as nil.
func (n node) asNullableStrings(field string) ([]string, error) {
	if n.kind == nodeNull {
		return nil, nil
	}
	return n.asStrings(field)
}

// maxDepth bounds how deeply arrays and objects nest, so a hostile input
// cannot recurse without limit. It is Go's own JSON nesting limit: an
// exported Iceberg filter nests one level per AND or OR, and must import.
const maxDepth = 10000

func syntaxError(format string) error {
	return invalidRule("the input is not a single " + format + " value")
}

func duplicateKey(key string) error {
	return invalidRule("an object repeats the key " + quoteKey(key))
}

func tooDeep() error { return invalidRule("the input nests too deeply") }

// parseJSON reads data as exactly one JSON value.
func parseJSON(data []byte) (node, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	n, err := readJSON(dec, 0)
	if err != nil {
		return node{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return node{}, syntaxError("JSON")
	}
	return n, nil
}

func readJSON(dec *json.Decoder, depth int) (node, error) {
	tok, err := dec.Token()
	if err != nil {
		return node{}, jsonTokenError(err)
	}
	switch t := tok.(type) {
	case json.Delim:
		return readJSONContainer(dec, t, depth+1)
	case string:
		return node{kind: nodeString, str: t}, nil
	case json.Number:
		return node{kind: nodeNumber, str: t.String()}, nil
	case bool:
		return node{kind: nodeBool, b: t}, nil
	}
	return node{kind: nodeNull}, nil
}

func jsonTokenError(err error) error {
	if strings.Contains(err.Error(), "max depth") {
		return tooDeep()
	}
	return syntaxError("JSON")
}

// readJSONContainer reads the array or object open began. The decoder
// itself refuses a closing delimiter where a value belongs.
func readJSONContainer(dec *json.Decoder, open json.Delim, depth int) (node, error) {
	if depth > maxDepth {
		return node{}, tooDeep()
	}
	if open == '[' {
		return readJSONArray(dec, depth)
	}
	return readJSONObject(dec, depth)
}

func readJSONArray(dec *json.Decoder, depth int) (node, error) {
	n := node{kind: nodeArray}
	for dec.More() {
		item, err := readJSON(dec, depth)
		if err != nil {
			return node{}, err
		}
		n.items = append(n.items, item)
	}
	return n, readJSONClose(dec)
}

func readJSONObject(dec *json.Decoder, depth int) (node, error) {
	n := node{kind: nodeObject}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return node{}, syntaxError("JSON")
		}
		key, _ := tok.(string) // inside an object the decoder yields only string keys
		if seen[key] {
			return node{}, duplicateKey(key)
		}
		seen[key] = true
		value, err := readJSON(dec, depth)
		if err != nil {
			return node{}, err
		}
		n.members = append(n.members, member{key: key, value: value})
	}
	return n, readJSONClose(dec)
}

func readJSONClose(dec *json.Decoder) error {
	if _, err := dec.Token(); err != nil {
		return syntaxError("JSON")
	}
	return nil
}

// parseYAML reads data as exactly one YAML document.
func parseYAML(data []byte) (node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil || len(doc.Content) == 0 {
		return node{}, syntaxError("YAML")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return node{}, invalidRule("the input holds more than one YAML document")
	}
	return fromYAML(doc.Content[0], 1)
}

func fromYAML(y *yaml.Node, depth int) (node, error) {
	if depth > maxDepth {
		return node{}, tooDeep()
	}
	switch y.Kind {
	case yaml.MappingNode:
		return fromYAMLMapping(y, depth)
	case yaml.SequenceNode:
		return fromYAMLSequence(y, depth)
	case yaml.ScalarNode:
		return fromYAMLScalar(y)
	}
	return node{}, invalidRule("the input uses a YAML alias")
}

func fromYAMLSequence(y *yaml.Node, depth int) (node, error) {
	n := node{kind: nodeArray}
	for _, c := range y.Content {
		item, err := fromYAML(c, depth+1)
		if err != nil {
			return node{}, err
		}
		n.items = append(n.items, item)
	}
	return n, nil
}

func fromYAMLMapping(y *yaml.Node, depth int) (node, error) {
	n := node{kind: nodeObject}
	seen := map[string]bool{}
	for i := 0; i < len(y.Content); i += 2 {
		k := y.Content[i]
		if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" {
			return node{}, invalidRule("the input has a YAML key that is not a string")
		}
		if seen[k.Value] {
			return node{}, duplicateKey(k.Value)
		}
		seen[k.Value] = true
		value, err := fromYAML(y.Content[i+1], depth+1)
		if err != nil {
			return node{}, err
		}
		n.members = append(n.members, member{key: k.Value, value: value})
	}
	return n, nil
}

// yamlScalars maps the tags of YAML's core schema to a node. A plain
// timestamp is read as the string it is written as, which is what an
// exported updated_at becomes when someone edits the file and unquotes it.
var yamlScalars = map[string]func(string) (node, bool){
	"!!str":       func(v string) (node, bool) { return node{kind: nodeString, str: v}, true },
	"!!timestamp": func(v string) (node, bool) { return node{kind: nodeString, str: v}, true },
	"!!int":       func(v string) (node, bool) { return node{kind: nodeNumber, str: v}, true },
	"!!float":     func(v string) (node, bool) { return node{kind: nodeNumber, str: v}, true },
	"!!null":      func(string) (node, bool) { return node{kind: nodeNull}, true },
	"!!bool":      yamlBool,
}

func yamlBool(v string) (node, bool) {
	switch strings.ToLower(v) {
	case "true":
		return node{kind: nodeBool, b: true}, true
	case "false":
		return node{kind: nodeBool, b: false}, true
	}
	return node{}, false
}

func fromYAMLScalar(y *yaml.Node) (node, error) {
	conv, ok := yamlScalars[y.ShortTag()]
	if !ok {
		return node{}, invalidRule("the input has a YAML tag outside the core schema")
	}
	n, ok := conv(y.Value)
	if !ok {
		return node{}, invalidRule("the input has a YAML boolean that is not true or false")
	}
	return n, nil
}

// yamlInt is a number toYAML writes as an integer; any other is a float.
var yamlInt = regexp.MustCompile(`^-?[0-9]+$`)

// toYAML renders a tree as a YAML node. Strings carry the !!str tag, so the
// encoder quotes any string that would otherwise read back as another type.
func toYAML(n node) *yaml.Node {
	switch n.kind {
	case nodeObject:
		y := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, m := range n.members {
			y.Content = append(y.Content, yamlScalar("!!str", m.key), toYAML(m.value))
		}
		return y
	case nodeArray:
		y := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, item := range n.items {
			y.Content = append(y.Content, toYAML(item))
		}
		return y
	}
	return yamlScalarOf(n)
}

func yamlScalarOf(n node) *yaml.Node {
	switch n.kind {
	case nodeString:
		return yamlScalar("!!str", n.str)
	case nodeBool:
		return yamlScalar("!!bool", fmt.Sprint(n.b))
	case nodeNumber:
		if yamlInt.MatchString(n.str) {
			return yamlScalar("!!int", n.str)
		}
		return yamlScalar("!!float", n.str)
	}
	return yamlScalar("!!null", "null")
}

func yamlScalar(tag, value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
}
