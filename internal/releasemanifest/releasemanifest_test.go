package releasemanifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"go.yaml.in/yaml/v3"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
)

const (
	testVersion    = "1.2.3"
	polarisVersion = "1.3.0"
	agentRef       = "ghcr.io/allodium-co/dataplane/allodium-agent@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	issuerRef      = "ghcr.io/allodium-co/dataplane/issuer@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	marimoRef      = "ghcr.io/allodium-co/dataplane/marimo@sha256:3333333333333333333333333333333333333333333333333333333333333333"
	valkeyRef      = "valkey/valkey@sha256:4444444444444444444444444444444444444444444444444444444444444444"
	trinoRef       = "trinodb/trino@sha256:5555555555555555555555555555555555555555555555555555555555555555"
	postgresRef    = "postgres@sha256:6666666666666666666666666666666666666666666666666666666666666666"
	polarisRef     = "apache/polaris@sha256:7777777777777777777777777777777777777777777777777777777777777777"
)

const podTemplate = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Values.name }}
spec:
  template:
    spec:
      {{- with .Values.initImage }}
      initContainers:
        - name: init
          image: {{ . | quote }}
      {{- end }}
      containers:
        - name: main
          image: {{ .Values.image | quote }}
          env:
            {{- range $k, $v := .Values.env }}
            - name: {{ $k }}
              value: {{ $v | quote }}
            {{- end }}
`

type chartSpec struct {
	values map[string]any
	plan   map[string]any
	crds   []string
}

func crdFiles(crds []string) []*chart.File {
	files := make([]*chart.File, 0, len(crds))
	for i, crd := range crds {
		files = append(files, &chart.File{Name: fmt.Sprintf("crds/%d.yaml", i), Data: []byte(crd)})
	}
	return files
}

func testCRD(name, group, revision string) string {
	return fmt.Sprintf(`apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: %s.%s
  annotations:
    lakehouse.allodium.dev/schema-revision: %q
spec:
  group: %s
`, name, group, revision, group)
}

func defaultSpecs() map[string]chartSpec {
	return map[string]chartSpec{
		"issuer": {
			values: map[string]any{"name": "issuer", "image": issuerRef, "initImage": valkeyRef},
			plan:   plan("issuer", 0, jobStep("issuer-init", "issuer"), applyStep("issuer-apply", "issuer")),
		},
		"storage": {
			values: map[string]any{"name": "postgres", "image": postgresRef},
			plan:   plan("storage", 0, applyStep("storage-apply", "storage")),
		},
		"compute": {
			values: map[string]any{
				"name":  "agent",
				"image": agentRef,
				"env": map[string]any{
					"TRINO_IMAGE":     trinoRef,
					"TRINO_OPA_IMAGE": "",
					"TOOL_CATALOG":    `{"catalog":{"marimo":{"image":"` + marimoRef + `"},"off":{"image":""}}}`,
					"NOT_AN_IMG":      "x",
				},
				"initImage": polarisRef,
			},
			plan: plan("compute", 6, applyStep("compute-apply", "compute")),
			crds: []string{
				testCRD("clusterspecs", "lakehouse.allodium.dev", "5"),
				testCRD("releases", "lakehouse.allodium.dev", "6"),
				testCRD("scaledobjects", "keda.sh", ""),
			},
		},
	}
}

func plan(component string, polaris int, steps ...map[string]any) map[string]any {
	p := map[string]any{"component": component, "steps": steps, "migrations": []any{}}
	if polaris > 0 {
		p["polaris_schema_version"] = polaris
		p["migrations"] = []any{map[string]any{
			"id": "polaris-schema-v6", "component": component, "database": "polaris",
			"job": "polaris-schema-bootstrap-1-2-3", "class": "irreversible",
		}}
	}
	return p
}

func jobStep(name, component string) map[string]any {
	return map[string]any{"name": name, "kind": "job", "component": component, "job": name + "-1-2-3", "timeout_seconds": 60}
}

func applyStep(name, component string) map[string]any {
	return map[string]any{"name": name, "kind": "apply", "component": component, "timeout_seconds": 60}
}

func writeCharts(t *testing.T, specs map[string]chartSpec) string {
	t.Helper()
	return writeChartsAt(t, testVersion, specs)
}

func writeChartsAt(t *testing.T, version string, specs map[string]chartSpec) string {
	t.Helper()
	dir := t.TempDir()
	for _, pc := range PlatformComponents {
		spec := specs[pc.Name]
		steps, err := json.Marshal(spec.plan)
		if err != nil {
			t.Fatal(err)
		}
		values, err := json.Marshal(spec.values)
		if err != nil {
			t.Fatal(err)
		}
		ch := &chart.Chart{
			Metadata:  &chart.Metadata{APIVersion: chart.APIVersionV2, Name: pc.Chart, Version: version},
			Templates: []*chart.File{{Name: "templates/deployment.yaml", Data: []byte(podTemplate)}},
			Files:     []*chart.File{{Name: "release-steps.json", Data: steps}},
			Raw:       []*chart.File{{Name: chartutil.ValuesfileName, Data: values}},
		}
		if len(spec.crds) > 0 {
			ch.AddDependency(&chart.Chart{
				Metadata: &chart.Metadata{APIVersion: chart.APIVersionV2, Name: "allodium-agent", Version: version},
				Files:    crdFiles(spec.crds),
			})
		}
		if _, err := chartutil.Save(ch, dir); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func testInputs(dir string) Inputs {
	return Inputs{ChartsDir: dir, Version: testVersion, FirstPartyRegistry: DefaultFirstPartyRegistry}
}

func testOptions(dir string) GenerateOptions {
	return GenerateOptions{
		Inputs:   testInputs(dir),
		Sequence: 42,
		Channel:  release.ChannelStable,
		Source: release.Source{
			Repo:   "allodium-co/dataplane",
			Tag:    "v" + testVersion,
			Commit: strings.Repeat("a", 40),
		},
	}
}

func generateRaw(t *testing.T, dir string) []byte {
	t.Helper()
	return generateRawFrom(t, testOptions(dir))
}

func generateRawFrom(t *testing.T, opts GenerateOptions) []byte {
	t.Helper()
	m, err := Generate(opts)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func imageNames(c release.Component) []string {
	var names []string
	for _, img := range c.Images {
		names = append(names, img.Name)
	}
	return names
}

func TestGenerateListsEveryRenderedImageAndPasses(t *testing.T) {
	dir := writeCharts(t, defaultSpecs())
	raw := generateRaw(t, dir)
	m, err := release.ParseManifest(raw)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	want := map[string]string{
		"issuer":  "issuer,valkey",
		"storage": "postgres",
		"compute": "allodium-agent,marimo,polaris,trino,trino-opa",
	}
	for _, c := range m.Components {
		if got := strings.Join(imageNames(c), ","); got != want[c.Name] {
			t.Errorf("component %s images = %s, want %s", c.Name, got, want[c.Name])
		}
		if c.Namespace != c.Name || c.Module != release.ModuleBase {
			t.Errorf("component %s: namespace %q module %q, want the role name and base", c.Name, c.Namespace, c.Module)
		}
		if c.Chart.Digest != release.DigestBytes(mustRead(t, filepath.Join(dir, c.Chart.Name+"-"+testVersion+".tgz"))) {
			t.Errorf("component %s: chart digest is not the archive's", c.Name)
		}
	}
	if len(m.Steps) != 4 || len(m.Migrations) != 1 {
		t.Errorf("steps=%d migrations=%d, want 4 and 1", len(m.Steps), len(m.Migrations))
	}
	wantDelays := map[release.Ring]int{release.RingEarly: 0, release.RingStandard: 0, release.RingLate: 168}
	if !maps.Equal(m.Rollout.RingDelayHours, wantDelays) {
		t.Errorf("ring delays = %v, want %v", m.Rollout.RingDelayHours, wantDelays)
	}
	if m.Kind != "" || m.Requires.Updater != releasetrust.UpdaterVersion {
		t.Errorf("kind = %q requires.updater = %d, want no kind and updater %d", m.Kind, m.Requires.Updater, releasetrust.UpdaterVersion)
	}
	if m.Requires.CRDRevision != 11 || m.Requires.ConfigSchema != installconfig.CurrentSchemaVersion {
		t.Errorf("requires = %+v, want the sum of the platform CRD revisions (11) and config schema %d", m.Requires, installconfig.CurrentSchemaVersion)
	}
	if err := Check(raw, CheckOptions{Inputs: testInputs(dir)}); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestGenerateThirdPartyUpstreamIsTheRenderedRef(t *testing.T) {
	m, err := Generate(testOptions(writeCharts(t, defaultSpecs())))
	if err != nil {
		t.Fatal(err)
	}
	for _, img := range m.Components[0].Images {
		if img.Name == "valkey" && (img.Upstream != valkeyRef || img.Origin != release.OriginThirdParty) {
			t.Errorf("valkey = %+v, want third-party with upstream %s", img, valkeyRef)
		}
		if img.Name == "issuer" && (img.Upstream != "" || img.Origin != release.OriginFirstParty) {
			t.Errorf("issuer = %+v, want first-party without upstream", img)
		}
	}
}

func TestManifestWithUnchangedPolarisSchemaListsItsMigration(t *testing.T) {
	dir := writeCharts(t, defaultSpecs())
	raw := generateRaw(t, dir)
	m, err := release.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Migrations) != 1 || m.Migrations[0].ID != "polaris-schema-v6" {
		t.Errorf("migrations = %v, want polaris-schema-v6", m.Migrations)
	}
	if err := Check(raw, CheckOptions{Inputs: testInputs(dir), PreviousPolarisSchema: 6}); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestGenerateRefuses(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]chartSpec)
		want   string
	}{
		{
			name: "unknown third-party image",
			mutate: func(s map[string]chartSpec) {
				s["storage"].values["image"] = "evil/thing@sha256:" + strings.Repeat("9", 64)
			},
			want: "neither a first-party image",
		},
		{
			name: "first-party image from another registry",
			mutate: func(s map[string]chartSpec) {
				s["storage"].values["image"] = "ghcr.io/other/issuer@sha256:" + strings.Repeat("9", 64)
			},
			want: "neither a first-party image",
		},
		{
			name:   "image pinned by tag",
			mutate: func(s map[string]chartSpec) { s["storage"].values["image"] = "postgres:16" },
			want:   "not pinned by digest",
		},
		{
			name: "two digests for one image",
			mutate: func(s map[string]chartSpec) {
				s["issuer"].values["initImage"] = "ghcr.io/allodium-co/dataplane/issuer@sha256:" + strings.Repeat("8", 64)
			},
			want: "rendered with two digests",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			specs := defaultSpecs()
			tc.mutate(specs)
			_, err := Generate(testOptions(writeCharts(t, specs)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Generate err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestGenerateRefusesMissingArchiveAndPlan(t *testing.T) {
	if _, err := Generate(testOptions(t.TempDir())); err == nil {
		t.Error("Generate with no archives succeeded")
	}
	dir := writeCharts(t, defaultSpecs())
	bad := filepath.Join(dir, "allodium-dataplane-issuer-"+testVersion+".tgz")
	if err := os.WriteFile(bad, []byte("not a tarball"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(testOptions(dir)); err == nil {
		t.Error("Generate with a corrupt archive succeeded")
	}
}

func editManifest(t *testing.T, raw []byte, edit func(*release.Manifest)) []byte {
	t.Helper()
	var m release.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	edit(&m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func dropImage(m *release.Manifest, component, image string) {
	for i, c := range m.Components {
		if c.Name != component {
			continue
		}
		var kept []release.Image
		for _, img := range c.Images {
			if img.Name != image {
				kept = append(kept, img)
			}
		}
		m.Components[i].Images = kept
	}
}

func TestCheckRefuses(t *testing.T) {
	dir := writeCharts(t, defaultSpecs())
	raw := generateRaw(t, dir)
	tests := []struct {
		name    string
		edit    func(*release.Manifest)
		opts    func(*CheckOptions)
		wantErr error
	}{
		{
			name:    "rendered image missing from the manifest",
			edit:    func(m *release.Manifest) { dropImage(m, "compute", "trino") },
			wantErr: ErrImageNotListed,
		},
		{
			name:    "agent built-in image missing from the manifest",
			edit:    func(m *release.Manifest) { dropImage(m, "compute", "trino-opa") },
			wantErr: ErrImageNotListed,
		},
		{
			name: "image listed with another digest",
			edit: func(m *release.Manifest) {
				m.Components[2].Images[0].Digest = release.Digest("sha256:" + strings.Repeat("0", 64))
			},
			wantErr: ErrImageNotListed,
		},
		{
			name: "one image with two digests across components",
			edit: func(m *release.Manifest) {
				m.Components[1].Images = append(m.Components[1].Images, release.Image{
					Name: "valkey", Digest: release.Digest("sha256:" + strings.Repeat("0", 64)), Origin: release.OriginThirdParty, Upstream: "valkey/valkey",
				})
			},
			wantErr: ErrImageDigestConflict,
		},
		{
			name:    "late ring without its delay",
			edit:    func(m *release.Manifest) { m.Rollout.RingDelayHours[release.RingLate] = 0 },
			wantErr: ErrRingDelays,
		},
		{
			name: "platform components out of order",
			edit: func(m *release.Manifest) {
				m.Components[0], m.Components[1] = m.Components[1], m.Components[0]
			},
			wantErr: ErrComponentSet,
		},
		{
			name:    "wrong version",
			opts:    func(o *CheckOptions) { o.Version = "9.9.9" },
			wantErr: ErrComponentSet,
		},
		{
			name: "chart digest not the archive's",
			edit: func(m *release.Manifest) {
				m.Components[0].Chart.Digest = release.Digest("sha256:" + strings.Repeat("0", 64))
			},
			wantErr: errors.New("chart archive digest does not match manifest"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := raw
			if tc.edit != nil {
				doc = editManifest(t, raw, tc.edit)
			}
			opts := CheckOptions{Inputs: testInputs(dir)}
			if tc.opts != nil {
				tc.opts(&opts)
			}
			err := Check(doc, opts)
			if err == nil || (!errors.Is(err, tc.wantErr) && !strings.Contains(err.Error(), tc.wantErr.Error())) {
				t.Fatalf("Check err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func checkPolarisRelease(t *testing.T, version string, previous int, changed []string) error {
	t.Helper()
	dir := writeChartsAt(t, version, defaultSpecs())
	opts := testOptions(dir)
	opts.Version = version
	return Check(generateRawFrom(t, opts), CheckOptions{Inputs: opts.Inputs, PreviousPolarisSchema: previous, ChangedPaths: changed})
}

func TestCheckPolarisRules(t *testing.T) {
	issuerChange := "deployments/common/allodium-dataplane-issuer/templates/deployment.yaml"
	var notShipped []string
	for _, prefix := range notShippedPrefixes {
		notShipped = append(notShipped, prefix+"changed")
	}
	tests := []struct {
		name      string
		version   string
		previous  int
		changed   []string
		inPatch   bool
		withOther bool
	}{
		{name: "minor release", version: polarisVersion, previous: 5, changed: []string{
			"charts/polaris/values.yaml",
			"deployments/common/allodium-dataplane-compute/release-steps.json",
			"deployments/common/allodium-dataplane-issuer/tests/x_test.yaml",
			"internal/executor/warehouse_test.go",
			"docs/README.md",
			".github/workflows/ci.yml",
		}},
		{name: "minor prerelease", version: "1.3.0-rc.1", previous: 5},
		{name: "patch release", version: "1.2.6", previous: 5, inPatch: true},
		{name: "patch prerelease", version: "1.2.6-rc.1", previous: 5, inPatch: true},
		{name: "patch release with an issuer change", version: "1.2.6", previous: 5, changed: []string{issuerChange}, inPatch: true, withOther: true},
		{name: "unchanged schema in a patch with an issuer change", version: "1.2.6", previous: 6, changed: []string{issuerChange}},
		{name: "no previous release", version: "1.2.6", previous: 0, changed: []string{issuerChange}},
		{name: "with everything not shipped", version: polarisVersion, previous: 5, changed: notShipped},
		{name: "with an issuer change", version: polarisVersion, previous: 5, changed: []string{issuerChange}, withOther: true},
		{name: "with agent code", version: polarisVersion, previous: 5, changed: []string{"charts/polaris/values.yaml", "internal/executor/warehouse.go"}, withOther: true},
		{name: "with the agent image", version: polarisVersion, previous: 5, changed: []string{"Dockerfile"}, withOther: true},
		{name: "with the query-log image", version: polarisVersion, previous: 5, changed: []string{"images/query-log/Dockerfile"}, withOther: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkPolarisRelease(t, tc.version, tc.previous, tc.changed)
			if got := errors.Is(err, ErrPolarisInPatch); got != tc.inPatch {
				t.Errorf("Check err = %v, ErrPolarisInPatch = %t, want %t", err, got, tc.inPatch)
			}
			if got := errors.Is(err, ErrPolarisNotAlone); got != tc.withOther {
				t.Errorf("Check err = %v, ErrPolarisNotAlone = %t, want %t", err, got, tc.withOther)
			}
			if refused := tc.inPatch || tc.withOther; (err != nil) != refused {
				t.Errorf("Check err = %v, want refused = %t", err, refused)
			}
		})
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

var goBuildTarget = regexp.MustCompile(`\./cmd/[A-Za-z0-9_-]+`)

func platformBinaries(t *testing.T, root string) []string {
	t.Helper()
	dockerfiles, err := fs.Glob(os.DirFS(root), "images/*/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	var binaries []string
	for _, dockerfile := range append(dockerfiles, "Dockerfile") {
		if hasAnyPrefix(dockerfile, notShippedPrefixes) {
			continue
		}
		raw := mustRead(t, filepath.Join(root, filepath.FromSlash(dockerfile)))
		binaries = append(binaries, goBuildTarget.FindAllString(string(raw), -1)...)
	}
	for _, want := range []string{"./cmd/agent", "./cmd/query-log"} {
		if !slices.Contains(binaries, want) {
			t.Fatalf("binaries built by the platform images = %v, want %s among them", binaries, want)
		}
	}
	return binaries
}

func TestNotShippedPrefixesHoldNoPlatformBinaryCode(t *testing.T) {
	root := repoRoot(t)
	const module = "github.com/allodium-co/dataplane/"
	args := append([]string{"list", "-deps"}, platformBinaries(t, root)...)
	cmd := exec.CommandContext(t.Context(), "go", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, stderr.String())
	}
	own := 0
	for pkg := range strings.FieldsSeq(string(out)) {
		dir, ok := strings.CutPrefix(pkg, module)
		if !ok {
			continue
		}
		own++
		if hasAnyPrefix(dir+"/", notShippedPrefixes) {
			t.Errorf("%s is built into a platform image but is listed in notShippedPrefixes", dir)
		}
	}
	if own == 0 {
		t.Fatalf("go %v listed no package of %s", args, module)
	}
}

func TestNotShippedPrefixesHoldNoPlatformChart(t *testing.T) {
	root := repoRoot(t)
	local := 0
	for _, pc := range PlatformComponents {
		umbrella := path.Join("deployments/common", pc.Chart)
		var meta chart.Metadata
		if err := yaml.Unmarshal(mustRead(t, filepath.Join(root, filepath.FromSlash(umbrella), "Chart.yaml")), &meta); err != nil {
			t.Fatal(err)
		}
		dirs := []string{umbrella}
		for _, dep := range meta.Dependencies {
			if rel, ok := strings.CutPrefix(dep.Repository, "file://"); ok {
				dirs = append(dirs, path.Join(umbrella, rel))
				local++
			}
		}
		for _, dir := range dirs {
			if hasAnyPrefix(dir+"/", notShippedPrefixes) {
				t.Errorf("%s ships in the %s umbrella but is listed in notShippedPrefixes", dir, pc.Name)
			}
		}
	}
	if local == 0 {
		t.Fatal("no umbrella has a file:// dependency")
	}
}

func TestCheckRefusesUnparseableManifest(t *testing.T) {
	if err := Check([]byte(`{"schema":1,"bogus":true}`), CheckOptions{Inputs: testInputs(t.TempDir())}); err == nil {
		t.Error("Check accepted an unparseable manifest")
	}
}

func TestCheckRefusesMissingArchives(t *testing.T) {
	raw := generateRaw(t, writeCharts(t, defaultSpecs()))
	if err := Check(raw, CheckOptions{Inputs: testInputs(t.TempDir())}); err == nil {
		t.Error("Check without the chart archives succeeded")
	}
}

func TestCollectImagesFlagsInvalidToolCatalog(t *testing.T) {
	uses := envImages("w", map[string]any{"name": "TOOL_CATALOG", "value": "{"}, nil)
	if len(uses) != 1 || uses[0].Ref != "<invalid JSON>" {
		t.Fatalf("uses = %v, want one invalid-JSON use", uses)
	}
	if _, err := ClassifyImage(uses[0].Ref, DefaultFirstPartyRegistry); err == nil {
		t.Error("an invalid TOOL_CATALOG classified as an image")
	}
}

func TestListedRepositoryStripsUpstreamTag(t *testing.T) {
	img := release.Image{Name: "trino", Origin: release.OriginThirdParty, Upstream: "registry:5000/trinodb/trino:484"}
	if got := listedRepository(img, DefaultFirstPartyRegistry); got != "registry:5000/trinodb/trino" {
		t.Errorf("listedRepository = %s", got)
	}
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLIGenerateThenCheck(t *testing.T) {
	dir := writeChartsAt(t, polarisVersion, defaultSpecs())
	tmp := t.TempDir()
	out := filepath.Join(tmp, "m.json")
	values := writeFile(t, tmp, "v.yaml", "name: from-values\n")
	var stdout, stderr bytes.Buffer
	code := RunCLI([]string{
		"generate", "--charts-dir", dir, "--version", polarisVersion, "--sequence", "3", "--channel", "dev",
		"--source-repo", "allodium-co/dataplane", "--source-tag", "v1.3.0", "--source-commit", strings.Repeat("b", 40),
		"--values", "compute=" + values, "--out", out,
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("generate exit %d: %s", code, stderr.String())
	}
	changed := writeFile(t, tmp, "changed", "charts/polaris/values.yaml\n\n")
	code = RunCLI([]string{
		"check", "--manifest", out, "--charts-dir", dir, "--version", polarisVersion,
		"--values", "compute=" + values, "--changed-paths", changed, "--previous-polaris-schema", "5",
	}, &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), "OK") {
		t.Fatalf("check exit %d: %s", code, stderr.String())
	}
	stdout.Reset()
	code = RunCLI([]string{"generate", "--charts-dir", dir, "--version", polarisVersion, "--sequence", "3", "--channel", "dev",
		"--source-repo", "allodium-co/dataplane", "--source-tag", "v1.3.0", "--source-commit", strings.Repeat("b", 40)}, &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), `"schema": 1`) {
		t.Fatalf("generate to stdout exit %d: %s", code, stderr.String())
	}
}

func TestCLIFailures(t *testing.T) {
	dir := writeCharts(t, defaultSpecs())
	tmp := t.TempDir()
	badYAML := writeFile(t, tmp, "bad.yaml", ":\n  - [")
	missing := filepath.Join(tmp, "missing")
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"no command", nil, exitUsage},
		{"unknown command", []string{"sign"}, exitUsage},
		{"help", []string{"check", "-h"}, exitUsage},
		{"generate without charts", []string{"generate"}, exitUsage},
		{"bad values flag", []string{"generate", "--values", "nocomponent"}, exitUsage},
		{"unreadable values", []string{"generate", "--charts-dir", dir, "--values", "compute=" + missing}, exitUsage},
		{"bad values yaml", []string{"generate", "--charts-dir", dir, "--values", "compute=" + badYAML}, exitUsage},
		{"invalid manifest fields", []string{"generate", "--charts-dir", dir, "--version", testVersion}, exitFailed},
		{"unwritable out", []string{"generate", "--charts-dir", dir, "--version", testVersion, "--sequence", "1", "--channel", "dev",
			"--source-repo", "a/b", "--source-tag", "v1", "--source-commit", strings.Repeat("c", 40), "--out", filepath.Join(missing, "m.json")}, exitFailed},
		{"check without manifest", []string{"check", "--charts-dir", dir}, exitUsage},
		{"check without charts", []string{"check", "--manifest", missing}, exitUsage},
		{"check unreadable changed paths", []string{"check", "--manifest", missing, "--charts-dir", dir, "--changed-paths", missing}, exitUsage},
		{"check missing manifest", []string{"check", "--manifest", missing, "--charts-dir", dir}, exitFailed},
		{"check bad manifest", []string{"check", "--manifest", badYAML, "--charts-dir", dir}, exitFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := RunCLI(tc.args, &stdout, &stderr); got != tc.want {
				t.Fatalf("exit %d, want %d: %s", got, tc.want, stderr.String())
			}
		})
	}
}

func TestValuesFlagString(t *testing.T) {
	v := valuesFlag{}
	if err := v.Set("compute=a.yaml"); err != nil {
		t.Fatal(err)
	}
	if v.String() != "map[compute:[a.yaml]]" {
		t.Errorf("String() = %s", v.String())
	}
}
