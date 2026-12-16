package releaseapplier

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"go.yaml.in/yaml/v3"
)

type schemaNode struct {
	Type        string                 `json:"type" yaml:"type"`
	Enum        []string               `json:"enum" yaml:"enum"`
	Pattern     string                 `json:"pattern" yaml:"pattern"`
	Required    []string               `json:"required" yaml:"required"`
	Properties  map[string]*schemaNode `json:"properties" yaml:"properties"`
	Items       *schemaNode            `json:"items" yaml:"items"`
	ListMapKeys []string               `json:"x-kubernetes-list-map-keys" yaml:"x-kubernetes-list-map-keys"`
}

func loadStatusSchema(t *testing.T) *schemaNode {
	t.Helper()
	const name = "platformstate.yaml"
	chart, err := os.ReadFile("../../charts/allodium-agent/crds/" + name)
	if err != nil {
		t.Fatal(err)
	}
	module, err := os.ReadFile("../../terraform/modules/data-plane/modules/crds/crds/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(chart, module) {
		t.Error("the chart and module copies of the CRD differ")
	}
	var doc struct {
		Metadata struct{ Annotations map[string]string }
		Spec     struct {
			Group    string
			Scope    string
			Names    struct{ Plural, Kind string }
			Versions []struct {
				Name         string
				Subresources map[string]any
				Schema       struct {
					Root schemaNode `yaml:"openAPIV3Schema"`
				}
			}
		}
	}
	if err := yaml.Unmarshal(chart, &doc); err != nil {
		t.Fatal(err)
	}
	if revision := doc.Metadata.Annotations["lakehouse.allodium.dev/schema-revision"]; revision != "5" {
		t.Errorf("schema-revision = %q, want 5", revision)
	}
	version := doc.Spec.Versions[0]
	if doc.Spec.Group+"/"+version.Name != releaseverifier.APIVersion || doc.Spec.Scope != "Namespaced" ||
		doc.Spec.Names.Plural != PlatformStateResource || doc.Spec.Names.Kind != PlatformStateKind {
		t.Errorf("CRD identity = %+v", doc.Spec)
	}
	if _, ok := version.Subresources["status"]; !ok {
		t.Error("the CRD has no status subresource")
	}
	if len(version.Schema.Root.Properties) != 1 {
		t.Error("the CRD declares more than a status")
	}
	return version.Schema.Root.Properties["status"]
}

func compareSchema(t *testing.T, path string, goType reflect.Type, schema *schemaNode) {
	t.Helper()
	if schema == nil {
		t.Errorf("%s is missing from the CRD", path)
		return
	}
	switch goType.Kind() {
	case reflect.Pointer:
		compareSchema(t, path, goType.Elem(), schema)
	case reflect.Slice:
		compareSchema(t, path+"[]", goType.Elem(), schema.Items)
	case reflect.Struct:
		compareStruct(t, path, goType, schema)
	case reflect.String:
		wantType(t, path, schema, "string")
	case reflect.Bool:
		wantType(t, path, schema, "boolean")
	default:
		wantType(t, path, schema, "integer")
	}
}

func wantType(t *testing.T, path string, schema *schemaNode, want string) {
	t.Helper()
	if schema.Type != want {
		t.Errorf("%s type = %q, want %q", path, schema.Type, want)
	}
}

func compareStruct(t *testing.T, path string, goType reflect.Type, schema *schemaNode) {
	t.Helper()
	wantType(t, path, schema, "object")
	var fields, required []string
	for field := range goType.Fields() {
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		fields = append(fields, name)
		if options != "omitempty" && options != "omitzero" {
			required = append(required, name)
		}
		compareSchema(t, path+"."+name, field.Type, schema.Properties[name])
	}
	slices.Sort(fields)
	slices.Sort(required)
	if declared := slices.Sorted(maps.Keys(schema.Properties)); !slices.Equal(declared, fields) {
		t.Errorf("%s properties = %v, want %v", path, declared, fields)
	}
	if declared := slices.Sorted(slices.Values(schema.Required)); !slices.Equal(declared, required) {
		t.Errorf("%s required = %v, want %v", path, declared, required)
	}
}

func TestCRDMatchesTheGoTypes(t *testing.T) {
	t.Parallel()
	status := loadStatusSchema(t)
	compareSchema(t, "status", reflect.TypeFor[PlatformStatus](), status)
	for _, list := range []string{"floors", "feedRecords"} {
		if got := status.Properties[list].ListMapKeys; !slices.Equal(got, []string{"rootFingerprint"}) {
			t.Errorf("%s keys = %v", list, got)
		}
	}
	if got := status.Properties["inventory"].ListMapKeys; !slices.Equal(got, []string{"apiVersion", "kind", "namespace", "name"}) {
		t.Errorf("inventory keys = %v", got)
	}
	if got := status.Properties["phase"].Enum; !slices.Equal(got, []string{string(PhaseIdle), string(PhaseApplying), string(PhaseBlocked), string(PhaseFailed)}) {
		t.Errorf("phases = %v", got)
	}
	if got := status.Properties["operation"].Properties["trigger"].Enum; !slices.Equal(got, []string{string(TriggerRelease), string(TriggerFacts), string(TriggerRollback)}) {
		t.Errorf("triggers = %v", got)
	}
	for _, record := range []string{"applied", "previousApplied", "operation"} {
		for _, channel := range []release.Channel{release.ChannelStable, release.ChannelBeta, release.ChannelDev} {
			if got := status.Properties[record].Properties["channel"].Enum; !slices.Contains(got, string(channel)) {
				t.Errorf("%s channels = %v, want %s included", record, got, channel)
			}
		}
	}
	assertDigestsHavePatterns(t, "status", status)
}

func assertDigestsHavePatterns(t *testing.T, path string, schema *schemaNode) {
	t.Helper()
	if schema.Items != nil {
		assertDigestsHavePatterns(t, path+"[]", schema.Items)
	}
	for name, property := range schema.Properties {
		isDigest := name == "digest" || name == "configHash" || strings.HasSuffix(strings.ToLower(name), "rootfingerprint")
		if isDigest && property.Pattern != "^sha256:[0-9a-f]{64}$" {
			t.Errorf("%s.%s pattern = %q", path, name, property.Pattern)
		}
		if name == "keys" && property.Items.Pattern != "^sha256:[0-9a-f]{64}$" {
			t.Errorf("%s.%s[] pattern = %q", path, name, property.Items.Pattern)
		}
		assertDigestsHavePatterns(t, path+"."+name, property)
	}
}

func TestWrittenStatusHasTheRequiredFields(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(PlatformStatus{Phase: PhaseIdle})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"phase":"Idle"}` {
		t.Errorf("an idle status = %s, want only the phase", raw)
	}
}
