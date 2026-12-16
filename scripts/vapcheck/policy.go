package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/ext"
	"go.yaml.in/yaml/v3"
)

// policyDoc is the part of a ValidatingAdmissionPolicy this checker reads.
type policyDoc struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		FailurePolicy    string     `yaml:"failurePolicy"`
		ParamKind        *paramKind `yaml:"paramKind"`
		MatchConstraints struct {
			ResourceRules []resourceRule `yaml:"resourceRules"`
		} `yaml:"matchConstraints"`
		MatchConditions []namedExpr  `yaml:"matchConditions"`
		Variables       []namedExpr  `yaml:"variables"`
		Validations     []validation `yaml:"validations"`
	} `yaml:"spec"`
}

type paramKind struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
}

type resourceRule struct {
	APIGroups  []string `yaml:"apiGroups"`
	Resources  []string `yaml:"resources"`
	Operations []string `yaml:"operations"`
}

type namedExpr struct {
	Name       string `yaml:"name"`
	Expression string `yaml:"expression"`
}

type validation struct {
	Expression string `yaml:"expression"`
	Message    string `yaml:"message"`
}

type policyLib struct {
	Variables   []namedExpr  `yaml:"variables"`
	Validations []validation `yaml:"validations"`
}

type namedProgram struct {
	name string
	prg  cel.Program
}

type validationProgram struct {
	message string
	prg     cel.Program
}

type policy struct {
	name        string
	hasParams   bool
	paramKind   *paramKind
	rules       []resourceRule
	matches     []namedProgram
	variables   []namedProgram
	validations []validationProgram
}

// outcome is what the API server would answer: not covered by the policy,
// admitted, or denied with one message per failed validation.
type outcome struct {
	covered bool
	denials []string
}

func (o outcome) String() string {
	switch {
	case !o.covered:
		return "admitted (not matched)"
	case len(o.denials) == 0:
		return "admitted"
	}
	return fmt.Sprintf("denied %q", o.denials)
}

func loadPolicy(path string) (*policy, error) {
	return loadPolicyWithLib(path, "")
}

func loadPolicyWithLib(policyPath, libPath string) (*policy, error) {
	raw, err := os.ReadFile(filepath.Clean(policyPath))
	if err != nil {
		return nil, err
	}
	doc, err := findPolicy(yaml.NewDecoder(bytes.NewReader(raw)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", policyPath, err)
	}
	if libPath != "" {
		lib, err := loadPolicyLib(libPath)
		if err != nil {
			return nil, err
		}
		doc.Spec.Variables = append(doc.Spec.Variables, lib.Variables...)
		doc.Spec.Validations = append(doc.Spec.Validations, lib.Validations...)
	}
	return compilePolicy(doc)
}

func loadPolicyLib(path string) (*policyLib, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var lib policyLib
	if err := dec.Decode(&lib); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &lib, nil
}

// findPolicy returns the one ValidatingAdmissionPolicy in a multi-document
// stream; the binding and anything else beside it are skipped.
func findPolicy(dec *yaml.Decoder) (*policyDoc, error) {
	var found *policyDoc
	for {
		var doc policyDoc
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if doc.Kind != "ValidatingAdmissionPolicy" {
			continue
		}
		if found != nil {
			return nil, errors.New("more than one ValidatingAdmissionPolicy")
		}
		found = &doc
	}
	if found == nil {
		return nil, errors.New("no ValidatingAdmissionPolicy")
	}
	return found, nil
}

// newEnv declares what a validating admission policy expression can see,
// with the options the Kubernetes base CEL environment sets. Every input is
// dyn: see the package comment for what that loses.
func newEnv(hasParams bool) (*cel.Env, error) {
	opts := []cel.EnvOption{
		cel.Variable("request", cel.DynType),
		cel.Variable("object", cel.DynType),
		cel.Variable("oldObject", cel.DynType),
		cel.Variable("namespaceObject", cel.DynType),
		cel.Variable("variables", cel.MapType(cel.StringType, cel.DynType)),
		ext.Strings(ext.StringsVersion(2)),
		cel.HomogeneousAggregateLiterals(),
		cel.EagerlyValidateDeclarations(true),
		cel.DefaultUTCTimeZone(true),
		cel.CrossTypeNumericComparisons(true),
		cel.OptionalTypes(),
	}
	if hasParams {
		opts = append(opts, cel.Variable("params", cel.DynType))
	}
	return cel.NewEnv(opts...)
}

func compilePolicy(doc *policyDoc) (*policy, error) {
	// An expression error must deny, as it does under failurePolicy Fail
	// (also the Kubernetes default). Under Ignore it would admit instead.
	if doc.Spec.FailurePolicy != "" && doc.Spec.FailurePolicy != "Fail" {
		return nil, fmt.Errorf("failurePolicy %q: only Fail is modelled", doc.Spec.FailurePolicy)
	}
	hasParams := doc.Spec.ParamKind != nil
	env, err := newEnv(hasParams)
	if err != nil {
		return nil, err
	}
	p := &policy{
		name:      doc.Metadata.Name,
		hasParams: hasParams,
		paramKind: doc.Spec.ParamKind,
		rules:     doc.Spec.MatchConstraints.ResourceRules,
	}
	if p.matches, err = compileNamed(env, "matchConditions", doc.Spec.MatchConditions, true); err != nil {
		return nil, err
	}
	if p.variables, err = compileNamed(env, "variables", doc.Spec.Variables, false); err != nil {
		return nil, err
	}
	if p.validations, err = compileValidations(env, doc.Spec.Validations); err != nil {
		return nil, err
	}
	return p, nil
}

// compileValidations keeps each rule's message; a rule without one gets the
// API server's default, which names the expression.
func compileValidations(env *cel.Env, vs []validation) ([]validationProgram, error) {
	out := make([]validationProgram, 0, len(vs))
	for i, v := range vs {
		prg, err := compile(env, v.Expression, true)
		if err != nil {
			return nil, fmt.Errorf("validations[%d]: %w", i, err)
		}
		msg := v.Message
		if msg == "" {
			msg = "failed expression: " + v.Expression
		}
		out = append(out, validationProgram{message: msg, prg: prg})
	}
	return out, nil
}

func compileNamed(env *cel.Env, field string, exprs []namedExpr, wantBool bool) ([]namedProgram, error) {
	out := make([]namedProgram, 0, len(exprs))
	for _, e := range exprs {
		prg, err := compile(env, e.Expression, wantBool)
		if err != nil {
			return nil, fmt.Errorf("%s %q: %w", field, e.Name, err)
		}
		out = append(out, namedProgram{name: e.Name, prg: prg})
	}
	return out, nil
}

// compile type-checks an expression; matchConditions and validations must be
// able to yield a bool, as the API server requires.
func compile(env *cel.Env, expr string, wantBool bool) (cel.Program, error) {
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if wantBool && !ast.OutputType().IsAssignableType(cel.BoolType) {
		return nil, fmt.Errorf("returns %s, not bool", ast.OutputType())
	}
	return env.Program(ast)
}

func (p *policy) coversRequest(c *testCase) bool {
	resource := c.resourceName()
	if c.SubResource != "" {
		resource += "/" + c.SubResource
	}
	for _, r := range p.rules {
		if ruleMatches(r, c.APIGroup, resource, c.Operation) {
			return true
		}
	}
	return false
}

func ruleMatches(r resourceRule, apiGroup, resource, operation string) bool {
	return matchesRuleValue(r.APIGroups, apiGroup) &&
		matchesRuleValue(r.Resources, resource) &&
		matchesRuleValue(r.Operations, operation)
}

func matchesRuleValue(allowed []string, target string) bool {
	return slices.Contains(allowed, "*") || slices.Contains(allowed, target)
}

func (p *policy) evaluate(c *testCase) outcome {
	if !p.coversRequest(c) {
		return outcome{}
	}
	act, denial := p.buildActivation(c)
	if denial != "" {
		return outcome{covered: true, denials: []string{denial}}
	}
	matched, err := allTrue(p.matches, act)
	if err != nil {
		return outcome{covered: true, denials: []string{err.Error()}}
	}
	if !matched {
		return outcome{}
	}
	act["variables"] = p.bindVariables(act)
	return p.evalValidations(act)
}

func (p *policy) buildActivation(c *testCase) (map[string]any, string) {
	if p.hasParams && c.Params == nil {
		return nil, "parameter object not found"
	}
	if denial := p.checkParamKind(c.Params); denial != "" {
		return nil, denial
	}
	act := map[string]any{
		"request":         c.request(),
		"object":          c.Object,
		"oldObject":       c.OldObject,
		"namespaceObject": c.NamespaceObject,
	}
	if p.hasParams {
		act["params"] = c.Params
	}
	return act, ""
}

func (p *policy) checkParamKind(params any) string {
	m, ok := params.(map[string]any)
	if p.paramKind == nil || !ok {
		return ""
	}
	av, badAV := paramFieldMismatch(m, "apiVersion", p.paramKind.APIVersion)
	k, badK := paramFieldMismatch(m, "kind", p.paramKind.Kind)
	if badAV || badK {
		return fmt.Sprintf("parameter kind mismatch: got %s/%s, want %s/%s", av, k, p.paramKind.APIVersion, p.paramKind.Kind)
	}
	return ""
}

func paramFieldMismatch(m map[string]any, key, want string) (string, bool) {
	got, ok := m[key].(string)
	return got, ok && got != want
}

func (p *policy) evalValidations(act map[string]any) outcome {
	o := outcome{covered: true}
	for _, v := range p.validations {
		ok, err := evalBool(v.prg, act)
		if err != nil {
			o.denials = append(o.denials, "evaluation error: "+err.Error())
		} else if !ok {
			o.denials = append(o.denials, v.message)
		}
	}
	return o
}

// allTrue applies matchConditions: the request is covered only if all of
// them are true. An error denies, under failurePolicy Fail.
func allTrue(conds []namedProgram, act map[string]any) (bool, error) {
	for _, m := range conds {
		ok, err := evalBool(m.prg, act)
		if err != nil {
			return false, fmt.Errorf("matchCondition %q: %w", m.name, err)
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// bindVariables evaluates the variables in order, each seeing those before
// it. The API server evaluates a variable only when an expression reads it;
// evaluating all of them up front is equivalent because CEL has no side
// effects and a failed variable is stored as an error value, which surfaces
// only in an expression that actually reads it.
func (p *policy) bindVariables(act map[string]any) ref.Val {
	vals := map[ref.Val]ref.Val{}
	for _, v := range p.variables {
		act["variables"] = types.NewRefValMap(types.DefaultTypeAdapter, vals)
		val, _, err := v.prg.Eval(act)
		if err != nil {
			val = types.NewErr("variable %q: %v", v.name, err)
		}
		vals[types.String(v.name)] = val
	}
	return types.NewRefValMap(types.DefaultTypeAdapter, vals)
}

func evalBool(prg cel.Program, act map[string]any) (bool, error) {
	val, _, err := prg.Eval(act)
	if err != nil {
		return false, err
	}
	b, ok := val.(types.Bool)
	if !ok {
		return false, fmt.Errorf("returned %s, not bool", val.Type().TypeName())
	}
	return bool(b), nil
}
