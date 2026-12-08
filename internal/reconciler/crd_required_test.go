package reconciler

import (
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
	"go.yaml.in/yaml/v3"
)

// The agent writes the contract's ClusterSpec into the CR exactly as
// marshalled, and the API server enforces the CRD's `required` lists on every
// write. A field the contract may omit but the CRD requires turns a
// contract-valid spec into a 422 and fails the whole apply; a field the
// contract always writes but the CRD does not require lets the schema accept
// objects the agent could never have produced. The contract is the source of
// truth, so each object schema's `required` list must be exactly the JSON
// fields the agent always writes with a value.

// crdSchema is the part of an OpenAPI v3 schema this guard reads.
type crdSchema struct {
	Required   []string              `yaml:"required"`
	Properties map[string]*crdSchema `yaml:"properties"`
	Items      *crdSchema            `yaml:"items"`
}

type crdSchemaVersion struct {
	Name   string `yaml:"name"`
	Schema struct {
		OpenAPIV3Schema crdSchema `yaml:"openAPIV3Schema"`
	} `yaml:"schema"`
}

type crdDoc struct {
	Spec struct {
		Versions []crdSchemaVersion `yaml:"versions"`
	} `yaml:"spec"`
}

// objectSchema pairs a contract struct with the CRD object schema that holds
// its JSON form, at path (e.g. .spec.sparkClusters[]).
type objectSchema struct {
	goType reflect.Type
	schema *crdSchema
	path   string
}

// jsonTag reads a struct field's JSON name, with encoding/json semantics, and
// whether the agent may leave it out of the CR. ok is false for fields
// encoding/json never writes.
func jsonTag(f reflect.StructField) (name string, optional, ok bool) {
	tag := f.Tag.Get("json")
	name, opts, _ := strings.Cut(tag, ",")
	if f.Anonymous && name == "" {
		// encoding/json flattens an embedded struct's fields into the parent;
		// this guard does not, so it would check them under the wrong object.
		panic("crd guard: " + f.Type.String() + " is embedded; flatten it here before relying on the guard")
	}
	if !f.IsExported() || tag == "-" {
		return "", false, false
	}
	if name == "" {
		name = f.Name
	}
	return name, mayBeOmitted(f.Type, strings.Split(opts, ",")), true
}

// mayBeOmitted is whether a field can be absent from the stored object:
// omitempty and omitzero leave it out when empty, and a nil slice, map,
// pointer or interface marshals as null, which the API server drops from a
// non-nullable field before it checks `required`.
func mayBeOmitted(t reflect.Type, opts []string) bool {
	if slices.Contains(opts, "omitempty") || slices.Contains(opts, "omitzero") {
		return true
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Interface:
		return true
	}
	return false
}

// jsonFields maps each JSON field of struct t to whether it may be omitted.
func jsonFields(t reflect.Type) map[string]bool {
	out := map[string]bool{}
	for f := range t.Fields() {
		if name, omit, ok := jsonTag(f); ok {
			out[name] = omit
		}
	}
	return out
}

func deref(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

// nestedObject returns the object schema for field f of the struct whose
// schema is s, if f is a struct or a slice of structs and the CRD lists it. A
// field the CRD does not list is pruning's concern, not this guard's.
func nestedObject(f reflect.StructField, s *crdSchema, path string) (objectSchema, bool) {
	name, _, ok := jsonTag(f)
	prop := s.Properties[name]
	if !ok || prop == nil {
		return objectSchema{}, false
	}
	t, p := deref(f.Type), path+"."+name
	if t.Kind() == reflect.Slice {
		t, prop, p = deref(t.Elem()), prop.Items, p+"[]"
	}
	if t.Kind() != reflect.Struct || prop == nil {
		return objectSchema{}, false
	}
	return objectSchema{goType: t, schema: prop, path: p}, true
}

// objectSchemas returns o and every object schema nested under it.
func objectSchemas(o objectSchema) []objectSchema {
	out := []objectSchema{o}
	for f := range o.goType.Fields() {
		if child, ok := nestedObject(f, o.schema, o.path); ok {
			out = append(out, objectSchemas(child)...)
		}
	}
	return out
}

// diffRequired reports every disagreement between o's `required` list and
// the fields its contract struct always writes.
func diffRequired(o objectSchema) []string {
	fields := jsonFields(o.goType)
	var errs []string
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if !fields[name] && !slices.Contains(o.schema.Required, name) {
			errs = append(errs, o.goType.String()+"."+name+": always written, but "+o.path+"."+name+" is not in the CRD's required")
		}
	}
	for _, name := range o.schema.Required {
		omit, ok := fields[name]
		switch {
		case !ok:
			errs = append(errs, o.goType.String()+": "+o.path+"."+name+" is in the CRD's required, but "+name+" is not a JSON field of the struct")
		case omit:
			errs = append(errs, o.goType.String()+"."+name+": may be omitted (omitempty, omitzero or nil-able), but "+o.path+"."+name+" is in the CRD's required")
		}
	}
	return errs
}

func loadCRDVersions(t *testing.T) []crdSchemaVersion {
	t.Helper()
	raw, err := os.ReadFile(crdPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc crdDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", crdPath, err)
	}
	if len(doc.Spec.Versions) == 0 {
		t.Fatalf("%s: no versions", crdPath)
	}
	return doc.Spec.Versions
}

// rootObjects starts the walk at .spec and .status: the root's own
// `required: [spec]` belongs to the CR wrapper, not to a contract type.
func rootObjects(t *testing.T, root crdSchema) []objectSchema {
	t.Helper()
	var out []objectSchema
	for _, r := range []struct {
		name   string
		goType reflect.Type
	}{
		{"spec", reflect.TypeFor[clusterspec.ClusterSpec]()},
		{"status", reflect.TypeFor[clusterspec.ClusterStatus]()},
	} {
		s := root.Properties[r.name]
		if s == nil {
			t.Fatalf("%s: no .%s schema", crdPath, r.name)
		}
		out = append(out, objectSchemas(objectSchema{goType: r.goType, schema: s, path: "." + r.name})...)
	}
	return out
}

func TestCRDRequiredMatchesContractOmitempty(t *testing.T) {
	// Every list of desired and observed state must be reached, or a parse or
	// walk mistake would pass the guard by checking nothing.
	wantPaths := []string{
		".spec", ".spec.warehouses[]", ".spec.sparkClusters[]", ".spec.toolSessions[]",
		".spec.serviceAccounts[]", ".spec.serviceAccounts[].secrets[]",
		".status", ".status.warehouses[]", ".status.sparkClusters[]", ".status.toolSessions[]",
		".status.gatewayKeys", ".status.gatewayKeys.keys[]", ".status.serviceAccounts[]",
	}
	for _, v := range loadCRDVersions(t) {
		t.Run(v.Name, func(t *testing.T) {
			objs := rootObjects(t, v.Schema.OpenAPIV3Schema)
			var paths []string
			for _, o := range objs {
				paths = append(paths, o.path)
				for _, e := range diffRequired(o) {
					t.Errorf("%s", e)
				}
			}
			for _, p := range wantPaths {
				if !slices.Contains(paths, p) {
					t.Errorf("guard never reached CRD object %s; walked %v", p, paths)
				}
			}
		})
	}
}

// requiredFixture has one field of each kind diffRequired distinguishes.
type requiredFixture struct {
	Always   string `json:"always"`
	Optional string `json:"optional,omitempty"`
	Skipped  string `json:"-"`
	Listed   string `json:"listed"`
	Zero     int    `json:"zero,omitzero"`
	Nilable  []int  `json:"nilable"`
	_        string // unexported: encoding/json never writes it
}

func TestDiffRequiredReportsEachMismatchKind(t *testing.T) {
	o := objectSchema{
		goType: reflect.TypeFor[requiredFixture](),
		schema: &crdSchema{Required: []string{"listed", "optional", "zero", "nilable", "ghost"}},
		path:   ".spec.things[]",
	}
	got := diffRequired(o)
	want := []string{
		"reconciler.requiredFixture.always: always written, but .spec.things[].always is not in the CRD's required",
		"reconciler.requiredFixture.optional: may be omitted (omitempty, omitzero or nil-able), but .spec.things[].optional is in the CRD's required",
		"reconciler.requiredFixture.zero: may be omitted (omitempty, omitzero or nil-able), but .spec.things[].zero is in the CRD's required",
		"reconciler.requiredFixture.nilable: may be omitted (omitempty, omitzero or nil-able), but .spec.things[].nilable is in the CRD's required",
		"reconciler.requiredFixture: .spec.things[].ghost is in the CRD's required, but ghost is not a JSON field of the struct",
	}
	if !slices.Equal(got, want) {
		t.Errorf("diffRequired =\n %q\nwant\n %q", got, want)
	}

	o.schema.Required = []string{"always", "listed"}
	if got := diffRequired(o); len(got) != 0 {
		t.Errorf("diffRequired on a matching schema = %q, want none", got)
	}
}
