package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// testCase is one admission request and the answer the policy must give.
// object and oldObject decode to plain maps and lists, so a field the file
// leaves out is absent, not empty.
type testCase struct {
	file            string
	APIGroup        string              `yaml:"apiGroup"`
	APIVersion      string              `yaml:"apiVersion"`
	Resource        string              `yaml:"resource"`
	Kind            string              `yaml:"kind"`
	Operation       string              `yaml:"operation"`
	SubResource     string              `yaml:"subResource"`
	Namespace       string              `yaml:"namespace"`
	Username        string              `yaml:"username"`
	Extra           map[string][]string `yaml:"extra"`
	Params          any                 `yaml:"params"`
	Object          any                 `yaml:"object"`
	OldObject       any                 `yaml:"oldObject"`
	NamespaceObject any                 `yaml:"namespaceObject"`
	Expect          expectation         `yaml:"expect"`
}

// expectation is either admitted: true, or denied: a list of message
// substrings, one per validation that must fail, in any order. Listing every
// failure keeps each case precise: a deny case that trips a second rule by
// accident would hide that rule being removed.
type expectation struct {
	Admitted bool     `yaml:"admitted"`
	Denied   []string `yaml:"denied"`
}

// request builds the admission request the expressions see. Only the fields
// the policy reads are set; subResource is left out entirely on a request for
// the pod itself, because the API server leaves it absent, not empty.
// userInfo.extra is left out unless the case sets it, as it is for a token
// that isn't bound to a pod, and is built from the same plain maps and lists
// as object, so CEL sees one shape for every input.
func (c *testCase) request() map[string]any {
	userInfo := map[string]any{"username": c.Username}
	if c.Extra != nil {
		extra := make(map[string]any, len(c.Extra))
		for k, vs := range c.Extra {
			list := make([]any, len(vs))
			for i, v := range vs {
				list[i] = v
			}
			extra[k] = list
		}
		userInfo["extra"] = extra
	}
	version := c.apiVersion()
	req := map[string]any{
		"operation": c.Operation,
		"userInfo":  userInfo,
		"resource": map[string]any{
			"group":    c.APIGroup,
			"version":  version,
			"resource": c.resourceName(),
		},
		"kind": map[string]any{
			"group":   c.APIGroup,
			"version": version,
			"kind":    c.kind(),
		},
	}
	if c.SubResource != "" {
		req["subResource"] = c.SubResource
	}
	if c.Namespace != "" {
		req["namespace"] = c.Namespace
	}
	return req
}

func (c *testCase) apiVersion() string {
	if c.APIVersion != "" {
		return c.APIVersion
	}
	return "v1"
}

func (c *testCase) resourceName() string {
	if c.Resource != "" {
		return c.Resource
	}
	return "pods"
}

func (c *testCase) kind() string {
	if c.Kind != "" {
		return c.Kind
	}
	if k := objectKind(c.Object); k != "" {
		return k
	}
	return objectKind(c.OldObject)
}

func objectKind(obj any) string {
	m, ok := obj.(map[string]any)
	if !ok {
		return ""
	}
	k, _ := m["kind"].(string)
	return k
}

func loadCases(dir string) ([]*testCase, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no *.yaml cases in %s", dir)
	}
	slices.Sort(paths)
	cases := make([]*testCase, 0, len(paths))
	for _, p := range paths {
		c, err := loadCase(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		cases = append(cases, c)
	}
	return cases, nil
}

func loadCase(path string) (*testCase, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	// A misspelled key such as subresource would otherwise be dropped
	// silently and change what the case tests.
	dec.KnownFields(true)
	c := &testCase{file: filepath.Base(path)}
	if err := dec.Decode(c); err != nil {
		return nil, err
	}
	if c.Operation == "" || c.Username == "" {
		return nil, errors.New("operation and username are required")
	}
	if c.Expect.Admitted == (len(c.Expect.Denied) > 0) {
		return nil, errors.New("expect needs exactly one of admitted: true or denied: [...]")
	}
	return c, nil
}

// check returns "" when the outcome is the expected one, or why it isn't.
func (e expectation) check(got outcome) string {
	if e.Admitted {
		if len(got.denials) == 0 {
			return ""
		}
		return fmt.Sprintf("want admitted, got %s", got)
	}
	if len(got.denials) != len(e.Denied) || !coversAll(got.denials, e.Denied) {
		return fmt.Sprintf("want denied by %q, got %s", e.Denied, got)
	}
	return ""
}

// coversAll reports whether each want substring is found in a different
// message. Matching is greedy, which is enough for messages that differ.
func coversAll(messages, want []string) bool {
	used := make([]bool, len(messages))
	for _, w := range want {
		i := firstUnused(messages, used, w)
		if i < 0 {
			return false
		}
		used[i] = true
	}
	return true
}

func firstUnused(messages []string, used []bool, want string) int {
	for i, m := range messages {
		if !used[i] && strings.Contains(m, want) {
			return i
		}
	}
	return -1
}
