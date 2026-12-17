package releaseverifier

import (
	"bytes"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	chartCRDPath          = "../../charts/allodium-agent/crds/release.yaml"
	tfCRDPath             = "../../terraform/modules/data-plane/modules/crds/crds/release.yaml"
	chartAllowListCRDPath = "../../charts/allodium-agent/crds/imageallowlist.yaml"
	tfAllowListCRDPath    = "../../terraform/modules/data-plane/modules/crds/crds/imageallowlist.yaml"
	chartApprovalCRDPath  = "../../charts/allodium-agent/crds/releaseapproval.yaml"
	tfApprovalCRDPath     = "../../terraform/modules/data-plane/modules/crds/crds/releaseapproval.yaml"
)

type crdValidationRule struct {
	Rule    string `yaml:"rule"`
	Message string `yaml:"message"`
}

type crdSchema struct {
	Type                 string                `yaml:"type"`
	Enum                 []string              `yaml:"enum"`
	Pattern              string                `yaml:"pattern"`
	Required             []string              `yaml:"required"`
	Properties           map[string]*crdSchema `yaml:"properties"`
	AdditionalProperties *crdSchema            `yaml:"additionalProperties"`
	Items                *crdSchema            `yaml:"items"`
	XValidations         []crdValidationRule   `yaml:"x-kubernetes-validations"`
}

type crdPrinterColumn struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	JSONPath string `yaml:"jsonPath"`
}

type crdVersion struct {
	Name                     string             `yaml:"name"`
	Served                   bool               `yaml:"served"`
	Storage                  bool               `yaml:"storage"`
	Subresources             map[string]any     `yaml:"subresources"`
	AdditionalPrinterColumns []crdPrinterColumn `yaml:"additionalPrinterColumns"`
	Schema                   struct {
		OpenAPIV3Schema crdSchema `yaml:"openAPIV3Schema"`
	} `yaml:"schema"`
}

type crdDocument struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name        string            `yaml:"name"`
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Spec struct {
		Group string `yaml:"group"`
		Scope string `yaml:"scope"`
		Names struct {
			Plural     string   `yaml:"plural"`
			Singular   string   `yaml:"singular"`
			Kind       string   `yaml:"kind"`
			ShortNames []string `yaml:"shortNames"`
		} `yaml:"names"`
		Versions []crdVersion `yaml:"versions"`
	} `yaml:"spec"`
}

type objectSchema struct {
	goType reflect.Type
	schema *crdSchema
	path   string
}

func loadCRD(t *testing.T, path string) ([]byte, crdDocument) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc crdDocument
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	if len(doc.Spec.Versions) != 1 {
		t.Fatalf("%s versions len = %d, want 1", path, len(doc.Spec.Versions))
	}
	return raw, doc
}

func loadReleaseCRD(t *testing.T) ([]byte, crdDocument) {
	t.Helper()
	return loadCRD(t, chartCRDPath)
}

func loadImageAllowListCRD(t *testing.T) ([]byte, crdDocument) {
	t.Helper()
	return loadCRD(t, chartAllowListCRDPath)
}

func loadReleaseApprovalCRD(t *testing.T) ([]byte, crdDocument) {
	t.Helper()
	return loadCRD(t, chartApprovalCRDPath)
}

func TestReleaseCRDByteIdenticalAndMetadata(t *testing.T) {
	t.Parallel()

	chartBytes, doc := loadReleaseCRD(t)
	tfBytes, err := os.ReadFile(tfCRDPath)
	if err != nil {
		t.Fatalf("read %s: %v", tfCRDPath, err)
	}
	if !bytes.Equal(chartBytes, tfBytes) {
		t.Fatalf("%s and %s are not byte-identical", chartCRDPath, tfCRDPath)
	}
	if bytes.Contains(chartBytes, []byte("x-kubernetes-preserve-unknown-fields")) {
		t.Fatal("release CRD must not use x-kubernetes-preserve-unknown-fields")
	}

	if doc.APIVersion != "apiextensions.k8s.io/v1" || doc.Kind != "CustomResourceDefinition" {
		t.Errorf("GVK = %s %s, want apiextensions.k8s.io/v1 CustomResourceDefinition", doc.APIVersion, doc.Kind)
	}
	if doc.Metadata.Name != "releases.lakehouse.allodium.dev" {
		t.Errorf("metadata.name = %q, want releases.lakehouse.allodium.dev", doc.Metadata.Name)
	}
	if doc.Metadata.Annotations["helm.sh/resource-policy"] != "keep" {
		t.Errorf("helm.sh/resource-policy = %q, want keep", doc.Metadata.Annotations["helm.sh/resource-policy"])
	}
	if doc.Metadata.Annotations["lakehouse.allodium.dev/schema-revision"] != "6" {
		t.Errorf("schema-revision = %q, want 6", doc.Metadata.Annotations["lakehouse.allodium.dev/schema-revision"])
	}
	if doc.Spec.Group != APIGroup || doc.Spec.Scope != "Namespaced" {
		t.Errorf("group/scope = %s/%s, want %s/Namespaced", doc.Spec.Group, doc.Spec.Scope, APIGroup)
	}
	if doc.Spec.Names.Plural != ReleaseResource || doc.Spec.Names.Singular != "release" || doc.Spec.Names.Kind != ReleaseKind {
		t.Errorf("names = %+v", doc.Spec.Names)
	}
	if !slices.Equal(doc.Spec.Names.ShortNames, []string{"rel"}) {
		t.Errorf("shortNames = %v, want [rel]", doc.Spec.Names.ShortNames)
	}

	v := doc.Spec.Versions[0]
	if v.Name != "v1alpha1" || !v.Served || !v.Storage {
		t.Errorf("version = %s served=%v storage=%v", v.Name, v.Served, v.Storage)
	}
	if _, ok := v.Subresources["status"]; !ok {
		t.Error("status subresource missing")
	}
	wantCols := []crdPrinterColumn{
		{Name: "Version", Type: "string", JSONPath: ".status.version"},
		{Name: "Phase", Type: "string", JSONPath: ".status.phase"},
		{Name: "Reason", Type: "string", JSONPath: ".status.reason"},
		{Name: "Drifted", Type: "integer", JSONPath: ".status.drift.driftedCount"},
		{Name: "Age", Type: "date", JSONPath: ".metadata.creationTimestamp"},
	}
	if !slices.Equal(v.AdditionalPrinterColumns, wantCols) {
		t.Errorf("additionalPrinterColumns = %+v, want %+v", v.AdditionalPrinterColumns, wantCols)
	}
}

func TestImageAllowListCRDByteIdenticalAndMetadata(t *testing.T) {
	t.Parallel()

	chartBytes, doc := loadImageAllowListCRD(t)
	tfBytes, err := os.ReadFile(tfAllowListCRDPath)
	if err != nil {
		t.Fatalf("read %s: %v", tfAllowListCRDPath, err)
	}
	if !bytes.Equal(chartBytes, tfBytes) {
		t.Fatalf("%s and %s are not byte-identical", chartAllowListCRDPath, tfAllowListCRDPath)
	}
	if bytes.Contains(chartBytes, []byte("x-kubernetes-preserve-unknown-fields")) {
		t.Fatal("imageallowlist CRD must not use x-kubernetes-preserve-unknown-fields")
	}

	if doc.APIVersion != "apiextensions.k8s.io/v1" || doc.Kind != "CustomResourceDefinition" {
		t.Errorf("GVK = %s %s, want apiextensions.k8s.io/v1 CustomResourceDefinition", doc.APIVersion, doc.Kind)
	}
	if doc.Metadata.Name != "imageallowlists.lakehouse.allodium.dev" {
		t.Errorf("metadata.name = %q, want imageallowlists.lakehouse.allodium.dev", doc.Metadata.Name)
	}
	if doc.Metadata.Annotations["helm.sh/resource-policy"] != "keep" {
		t.Errorf("helm.sh/resource-policy = %q, want keep", doc.Metadata.Annotations["helm.sh/resource-policy"])
	}
	if doc.Metadata.Annotations["lakehouse.allodium.dev/schema-revision"] != "3" {
		t.Errorf("schema-revision = %q, want 3", doc.Metadata.Annotations["lakehouse.allodium.dev/schema-revision"])
	}
	if doc.Spec.Group != APIGroup || doc.Spec.Scope != "Namespaced" {
		t.Errorf("group/scope = %s/%s, want %s/Namespaced", doc.Spec.Group, doc.Spec.Scope, APIGroup)
	}
	if doc.Spec.Names.Plural != ImageAllowListResource || doc.Spec.Names.Singular != "imageallowlist" || doc.Spec.Names.Kind != ImageAllowListKind {
		t.Errorf("names = %+v", doc.Spec.Names)
	}
	if !slices.Equal(doc.Spec.Names.ShortNames, []string{"ial"}) {
		t.Errorf("shortNames = %v, want [ial]", doc.Spec.Names.ShortNames)
	}

	v := doc.Spec.Versions[0]
	if v.Name != "v1alpha1" || !v.Served || !v.Storage {
		t.Errorf("version = %s served=%v storage=%v", v.Name, v.Served, v.Storage)
	}
	if len(v.Subresources) != 0 {
		t.Errorf("subresources = %v, want none", v.Subresources)
	}
	wantCols := []crdPrinterColumn{
		{Name: "Baseline", Type: "string", JSONPath: ".spec.baselineVersion"},
		{Name: "Age", Type: "date", JSONPath: ".metadata.creationTimestamp"},
	}
	if !slices.Equal(v.AdditionalPrinterColumns, wantCols) {
		t.Errorf("additionalPrinterColumns = %+v, want %+v", v.AdditionalPrinterColumns, wantCols)
	}
}

func TestImageAllowListCRDSchemaMatchesGoTypes(t *testing.T) {
	t.Parallel()

	const wantDigestPattern = "^sha256:[0-9a-f]{64}$"

	_, doc := loadImageAllowListCRD(t)
	root := doc.Spec.Versions[0].Schema.OpenAPIV3Schema
	if !slices.Equal(root.Required, []string{"spec"}) {
		t.Errorf("root required = %v, want [spec]", root.Required)
	}
	specSchema := root.Properties["spec"]
	if specSchema == nil {
		t.Fatal("CRD root schema missing spec")
	}

	for _, o := range walkObjectSchemas(objectSchema{goType: reflect.TypeFor[ImageAllowListSpec](), schema: specSchema, path: ".spec"}) {
		for _, e := range diffObjectSchema(o) {
			t.Error(e)
		}
	}

	for _, name := range []string{"baseline", "components", "verified"} {
		images := specSchema.Properties[name]
		if images == nil || images.Type != "object" || images.AdditionalProperties == nil ||
			images.AdditionalProperties.Type != "array" || images.AdditionalProperties.Items == nil ||
			images.AdditionalProperties.Items.Type != "string" || images.AdditionalProperties.Items.Pattern != wantDigestPattern {
			t.Errorf(".spec.%s schema = %+v, want map[string][]string with pattern %q", name, images, wantDigestPattern)
		}
	}

	extra := specSchema.Properties["extra"]
	if extra == nil || extra.Type != "array" || extra.Items == nil ||
		extra.Items.Type != "string" || extra.Items.Pattern != wantDigestPattern {
		t.Errorf(".spec.extra schema = %+v, want []string with pattern %q", extra, wantDigestPattern)
	}
}

func TestReleaseApprovalCRDByteIdenticalAndMetadata(t *testing.T) {
	t.Parallel()

	chartBytes, doc := loadReleaseApprovalCRD(t)
	tfBytes, err := os.ReadFile(tfApprovalCRDPath)
	if err != nil {
		t.Fatalf("read %s: %v", tfApprovalCRDPath, err)
	}
	if !bytes.Equal(chartBytes, tfBytes) {
		t.Fatalf("%s and %s are not byte-identical", chartApprovalCRDPath, tfApprovalCRDPath)
	}
	if bytes.Contains(chartBytes, []byte("x-kubernetes-preserve-unknown-fields")) {
		t.Fatal("releaseapproval CRD must not use x-kubernetes-preserve-unknown-fields")
	}

	if doc.APIVersion != "apiextensions.k8s.io/v1" || doc.Kind != "CustomResourceDefinition" {
		t.Errorf("GVK = %s %s, want apiextensions.k8s.io/v1 CustomResourceDefinition", doc.APIVersion, doc.Kind)
	}
	if doc.Metadata.Name != "releaseapprovals.lakehouse.allodium.dev" {
		t.Errorf("metadata.name = %q, want releaseapprovals.lakehouse.allodium.dev", doc.Metadata.Name)
	}
	if doc.Metadata.Annotations["helm.sh/resource-policy"] != "keep" {
		t.Errorf("helm.sh/resource-policy = %q, want keep", doc.Metadata.Annotations["helm.sh/resource-policy"])
	}
	if doc.Metadata.Annotations["lakehouse.allodium.dev/schema-revision"] != "3" {
		t.Errorf("schema-revision = %q, want 3", doc.Metadata.Annotations["lakehouse.allodium.dev/schema-revision"])
	}
	if doc.Spec.Group != APIGroup || doc.Spec.Scope != "Namespaced" {
		t.Errorf("group/scope = %s/%s, want %s/Namespaced", doc.Spec.Group, doc.Spec.Scope, APIGroup)
	}
	if doc.Spec.Names.Plural != ReleaseApprovalResource || doc.Spec.Names.Singular != "releaseapproval" || doc.Spec.Names.Kind != ReleaseApprovalKind {
		t.Errorf("names = %+v", doc.Spec.Names)
	}
	if !slices.Equal(doc.Spec.Names.ShortNames, []string{"ra"}) {
		t.Errorf("shortNames = %v, want [ra]", doc.Spec.Names.ShortNames)
	}

	v := doc.Spec.Versions[0]
	if v.Name != "v1alpha1" || !v.Served || !v.Storage {
		t.Errorf("version = %s served=%v storage=%v", v.Name, v.Served, v.Storage)
	}
	if _, ok := v.Subresources["status"]; ok {
		t.Error("releaseapproval CRD must not declare a status subresource")
	}
	wantCols := []crdPrinterColumn{
		{Name: "Version", Type: "string", JSONPath: ".spec.version"},
		{Name: "Digest", Type: "string", JSONPath: ".spec.digest"},
		{Name: "SkipSoak", Type: "boolean", JSONPath: ".spec.skipSoak"},
		{Name: "Reason", Type: "string", JSONPath: ".spec.reason"},
		{Name: "Age", Type: "date", JSONPath: ".metadata.creationTimestamp"},
	}
	if !slices.Equal(v.AdditionalPrinterColumns, wantCols) {
		t.Errorf("additionalPrinterColumns = %+v, want %+v", v.AdditionalPrinterColumns, wantCols)
	}

	specSchema := v.Schema.OpenAPIV3Schema.Properties["spec"]
	if specSchema == nil {
		t.Fatal("releaseapproval CRD missing .spec schema")
	}
	hasImmutableRule := false
	for _, rule := range specSchema.XValidations {
		if rule.Rule == "self == oldSelf" && rule.Message != "" {
			hasImmutableRule = true
		}
	}
	if !hasImmutableRule {
		t.Errorf(".spec x-kubernetes-validations = %+v, want rule self == oldSelf", specSchema.XValidations)
	}
}

func jsonFieldInfo(f reflect.StructField) (string, bool, bool) {
	tag := f.Tag.Get("json")
	name, opts, _ := strings.Cut(tag, ",")
	if !f.IsExported() || tag == "-" {
		return "", false, false
	}
	if name == "" {
		name = f.Name
	}
	return name, mayBeOmitted(f.Type, strings.Split(opts, ",")), true
}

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

func structJSONFields(t reflect.Type) map[string]bool {
	out := map[string]bool{}
	for f := range t.Fields() {
		if name, omit, ok := jsonFieldInfo(f); ok {
			out[name] = omit
		}
	}
	return out
}

func derefType(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func walkObjectSchemas(o objectSchema) []objectSchema {
	out := []objectSchema{o}
	for f := range o.goType.Fields() {
		name, _, ok := jsonFieldInfo(f)
		prop := o.schema.Properties[name]
		if !ok || prop == nil {
			continue
		}
		ft, p := derefType(f.Type), o.path+"."+name
		if ft.Kind() == reflect.Slice {
			ft, prop, p = derefType(ft.Elem()), prop.Items, p+"[]"
		}
		if ft.Kind() == reflect.Struct && prop != nil {
			out = append(out, walkObjectSchemas(objectSchema{goType: ft, schema: prop, path: p})...)
		}
	}
	return out
}

func diffObjectSchema(o objectSchema) []string {
	fields := structJSONFields(o.goType)
	var errs []string
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if _, exists := o.schema.Properties[name]; !exists {
			errs = append(errs, o.goType.String()+"."+name+": missing from CRD "+o.path+".properties")
		}
		if !fields[name] && !slices.Contains(o.schema.Required, name) {
			errs = append(errs, o.goType.String()+"."+name+": always written, not in CRD "+o.path+".required")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(o.schema.Properties)) {
		if _, exists := fields[name]; !exists {
			errs = append(errs, o.path+"."+name+": present in CRD properties, missing from "+o.goType.String())
		}
	}
	for _, name := range o.schema.Required {
		omit, ok := fields[name]
		if !ok {
			errs = append(errs, o.path+"."+name+": in CRD required, not a JSON field of "+o.goType.String())
		} else if omit {
			errs = append(errs, o.path+"."+name+": omittable in "+o.goType.String()+" but in CRD required")
		}
	}
	return errs
}

func TestReleaseCRDSchemaMatchesGoTypes(t *testing.T) {
	t.Parallel()

	_, doc := loadReleaseCRD(t)
	root := doc.Spec.Versions[0].Schema.OpenAPIV3Schema

	specSchema := root.Properties["spec"]
	statusSchema := root.Properties["status"]
	if specSchema == nil || statusSchema == nil {
		t.Fatal("CRD root schema missing spec or status")
	}

	objs := append(
		walkObjectSchemas(objectSchema{goType: reflect.TypeFor[ReleaseSpec](), schema: specSchema, path: ".spec"}),
		walkObjectSchemas(objectSchema{goType: reflect.TypeFor[ReleaseStatus](), schema: statusSchema, path: ".status"})...,
	)

	var paths []string
	for _, o := range objs {
		paths = append(paths, o.path)
		for _, e := range diffObjectSchema(o) {
			t.Error(e)
		}
	}

	wantPaths := []string{
		".spec",
		".status",
		".status.conditions[]",
		".status.warnings[]",
		".status.hold",
		".status.checks[]",
		".status.requirements",
		".status.gate",
		".status.plan",
		".status.plan.steps[]",
		".status.plan.migrations[]",
		".status.diff",
		".status.diff.objects[]",
		".status.diff.objects[].changes[]",
		".status.drift",
		".status.drift.objects[]",
		".status.drift.objects[].changes[]",
	}
	for _, want := range wantPaths {
		if !slices.Contains(paths, want) {
			t.Errorf("schema walk missed %s; walked %v", want, paths)
		}
	}

	assertEnum(t, ".status.phase", statusSchema.Properties["phase"].Enum, []string{
		string(PhaseCurrent),
		string(PhaseAvailable),
		string(PhaseRefused),
		string(PhaseStale),
		string(PhaseBlocked),
		string(PhaseReplaced),
	})
	assertEnum(t, ".status.conditions[].status", statusSchema.Properties["conditions"].Items.Properties["status"].Enum, []string{
		string(ConditionTrue),
		string(ConditionFalse),
	})
	assertEnum(t, ".status.checks[].status", statusSchema.Properties["checks"].Items.Properties["status"].Enum, []string{
		string(CheckPassed),
		string(CheckFailed),
		string(CheckWarn),
		string(CheckSkipped),
	})
	wantActions := []string{string(DiffActionCreate), string(DiffActionUpdate), string(DiffActionUnchanged)}
	wantAdoptions := []string{string(AdoptionNew), string(AdoptionAdoptable), string(AdoptionDrifted), string(AdoptionManaged)}
	for _, parent := range []string{"diff", "drift"} {
		objProps := statusSchema.Properties[parent].Properties["objects"].Items.Properties
		assertEnum(t, ".status."+parent+".objects[].action", objProps["action"].Enum, wantActions)
		assertEnum(t, ".status."+parent+".objects[].adoption", objProps["adoption"].Enum, wantAdoptions)
	}
}

func TestReleaseApprovalCRDSchemaMatchesGoTypes(t *testing.T) {
	t.Parallel()

	_, doc := loadReleaseApprovalCRD(t)
	root := doc.Spec.Versions[0].Schema.OpenAPIV3Schema

	specSchema := root.Properties["spec"]
	if specSchema == nil {
		t.Fatal("CRD root schema missing spec")
	}
	if root.Properties["status"] != nil {
		t.Fatal("releaseapproval CRD root schema must not declare status")
	}

	objs := walkObjectSchemas(objectSchema{goType: reflect.TypeFor[ReleaseApprovalSpec](), schema: specSchema, path: ".spec"})
	var paths []string
	for _, o := range objs {
		paths = append(paths, o.path)
		for _, e := range diffObjectSchema(o) {
			t.Error(e)
		}
	}
	if !slices.Contains(paths, ".spec") {
		t.Errorf("schema walk missed .spec; walked %v", paths)
	}
}

func assertEnum(t *testing.T, path string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s enum = %v, want %v", path, got, want)
	}
}

func TestReleaseAndFeedObjectNames(t *testing.T) {
	t.Parallel()

	releaseCases := []struct {
		in   string
		want string
	}{
		{"2026.12.13", "release-2026.12.13"},
		{"v1.2.3-rc.1", "release-v1.2.3-rc.1"},
		{"V1.2.3+Build_4/alpha", "release-v1.2.3-build-4-alpha"},
		{"..1.2--", "release-1.2"},
		{"", "release-unknown"},
		{"---...___", "release-unknown"},
	}
	for _, tc := range releaseCases {
		got := ReleaseObjectName(tc.in)
		if got != tc.want {
			t.Errorf("ReleaseObjectName(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if errs := validation.IsDNS1123Subdomain(got); len(errs) > 0 {
			t.Errorf("ReleaseObjectName(%q) = %q invalid DNS-1123 subdomain: %v", tc.in, got, errs)
		}
	}

	feedCases := []struct {
		in   string
		want string
	}{
		{"stable", "feed-stable"},
		{"Canary_Fast", "feed-canary-fast"},
		{"", "feed-unknown"},
		{"...", "feed-unknown"},
	}
	for _, tc := range feedCases {
		got := FeedStatusObjectName(tc.in)
		if got != tc.want {
			t.Errorf("FeedStatusObjectName(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if errs := validation.IsDNS1123Subdomain(got); len(errs) > 0 {
			t.Errorf("FeedStatusObjectName(%q) = %q invalid DNS-1123 subdomain: %v", tc.in, got, errs)
		}
	}

	approvalCases := []struct {
		in   string
		want string
	}{
		{"1.2.0", "approval-1.2.0"},
		{"v1.2.3-rc.1", "approval-v1.2.3-rc.1"},
		{"V1.2.3+Build_4/alpha", "approval-v1.2.3-build-4-alpha"},
		{"", "approval-unknown"},
		{"---...___", "approval-unknown"},
	}
	for _, tc := range approvalCases {
		got := ReleaseApprovalObjectName(tc.in)
		if got != tc.want {
			t.Errorf("ReleaseApprovalObjectName(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if errs := validation.IsDNS1123Subdomain(got); len(errs) > 0 {
			t.Errorf("ReleaseApprovalObjectName(%q) = %q invalid DNS-1123 subdomain: %v", tc.in, got, errs)
		}
	}

	longInput := strings.Repeat("a", 244) + "---" + strings.Repeat("b", 20)
	gotLong := ReleaseObjectName(longInput)
	if len(gotLong) > maxDNS1123SubdomainLen {
		t.Errorf("long name len = %d, want <= %d", len(gotLong), maxDNS1123SubdomainLen)
	}
	if errs := validation.IsDNS1123Subdomain(gotLong); len(errs) > 0 {
		t.Errorf("long name %q invalid DNS-1123 subdomain: %v", gotLong, errs)
	}
}
