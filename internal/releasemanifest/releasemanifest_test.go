package releasemanifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
)

const (
	testVersion = "1.2.3"
	agentRef    = "ghcr.io/allodium-co/dataplane/allodium-agent@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	issuerRef   = "ghcr.io/allodium-co/dataplane/issuer@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	marimoRef   = "ghcr.io/allodium-co/dataplane/marimo@sha256:3333333333333333333333333333333333333333333333333333333333333333"
	valkeyRef   = "valkey/valkey@sha256:4444444444444444444444444444444444444444444444444444444444444444"
	trinoRef    = "trinodb/trino@sha256:5555555555555555555555555555555555555555555555555555555555555555"
	postgresRef = "postgres@sha256:6666666666666666666666666666666666666666666666666666666666666666"
	polarisRef  = "apache/polaris@sha256:7777777777777777777777777777777777777777777777777777777777777777"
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
			Metadata:  &chart.Metadata{APIVersion: chart.APIVersionV2, Name: pc.Chart, Version: testVersion},
			Templates: []*chart.File{{Name: "templates/deployment.yaml", Data: []byte(podTemplate)}},
			Files:     []*chart.File{{Name: "release-steps.json", Data: steps}},
			Raw:       []*chart.File{{Name: chartutil.ValuesfileName, Data: values}},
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

func testOptions(dir string, kind release.Kind) GenerateOptions {
	return GenerateOptions{
		Inputs:   testInputs(dir),
		Sequence: 42,
		Channel:  release.ChannelStable,
		Kind:     kind,
		Source: release.Source{
			Repo:   "allodium-co/dataplane",
			Tag:    "v" + testVersion,
			Commit: strings.Repeat("a", 40),
		},
	}
}

func generateRaw(t *testing.T, dir string) []byte {
	t.Helper()
	m, err := Generate(testOptions(dir, release.KindFeature))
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
	if m.Rollout.RingDelayHours[release.RingLate] != 168 {
		t.Errorf("late ring delay = %d, want 168", m.Rollout.RingDelayHours[release.RingLate])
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
	m, err := Generate(testOptions(writeCharts(t, defaultSpecs()), release.KindFeature))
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

func TestGenerateSkipsUnchangedPolarisMigration(t *testing.T) {
	opts := testOptions(writeCharts(t, defaultSpecs()), release.KindFeature)
	opts.PreviousPolarisSchema = 6
	m, err := Generate(opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Migrations) != 0 {
		t.Errorf("migrations = %v, want none when the Polaris schema is unchanged", m.Migrations)
	}
}

func TestGenerateRefuses(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]chartSpec)
		kind   release.Kind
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
		{
			name:   "security release with a job step",
			mutate: func(map[string]chartSpec) {},
			kind:   release.KindSecurity,
			want:   "must not declare",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			specs := defaultSpecs()
			tc.mutate(specs)
			opts := testOptions(writeCharts(t, specs), release.KindFeature)
			if tc.kind != "" {
				opts.Kind = tc.kind
			}
			_, err := Generate(opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Generate err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestGenerateRefusesMissingArchiveAndPlan(t *testing.T) {
	if _, err := Generate(testOptions(t.TempDir(), release.KindFeature)); err == nil {
		t.Error("Generate with no archives succeeded")
	}
	dir := writeCharts(t, defaultSpecs())
	bad := filepath.Join(dir, "allodium-dataplane-issuer-"+testVersion+".tgz")
	if err := os.WriteFile(bad, []byte("not a tarball"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(testOptions(dir, release.KindFeature)); err == nil {
		t.Error("Generate with a corrupt archive succeeded")
	}
}

func TestGenerateSecurityReleaseHasZeroRingDelays(t *testing.T) {
	specs := defaultSpecs()
	specs["issuer"] = chartSpec{values: specs["issuer"].values, plan: plan("issuer", 0, applyStep("issuer-apply", "issuer"))}
	specs["compute"] = chartSpec{values: specs["compute"].values, plan: plan("compute", 0, applyStep("compute-apply", "compute"))}
	m, err := Generate(testOptions(writeCharts(t, specs), release.KindSecurity))
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	for ring, hours := range m.Rollout.RingDelayHours {
		if hours != 0 {
			t.Errorf("ring %s delay = %d, want 0 on a security release", ring, hours)
		}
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
			name:    "polaris schema change shipped with an issuer change",
			opts:    polarisChange("deployments/common/allodium-dataplane-issuer/templates/deployment.yaml"),
			wantErr: ErrPolarisNotAlone,
		},
		{
			name:    "polaris schema change shipped with agent code",
			opts:    polarisChange("charts/polaris/values.yaml", "internal/executor/warehouse.go"),
			wantErr: ErrPolarisNotAlone,
		},
		{
			name:    "feature release with security ring delays",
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

func polarisChange(paths ...string) func(*CheckOptions) {
	return func(o *CheckOptions) {
		o.PreviousPolarisSchema = 5
		o.ChangedPaths = paths
	}
}

func TestCheckAllowsPolarisChangeAlone(t *testing.T) {
	dir := writeCharts(t, defaultSpecs())
	raw := generateRaw(t, dir)
	opts := CheckOptions{Inputs: testInputs(dir)}
	polarisChange(
		"charts/polaris/values.yaml",
		"deployments/common/allodium-dataplane-compute/release-steps.json",
		"deployments/common/allodium-dataplane-issuer/tests/x_test.yaml",
		"internal/executor/warehouse_test.go",
		"docs/README.md",
		".github/workflows/ci.yml",
	)(&opts)
	if err := Check(raw, opts); err != nil {
		t.Fatalf("Check: %v", err)
	}
	opts.PreviousPolarisSchema = 6
	opts.ChangedPaths = []string{"deployments/common/allodium-dataplane-issuer/templates/deployment.yaml"}
	if err := Check(raw, opts); err != nil {
		t.Fatalf("Check with an unchanged Polaris schema: %v", err)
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
	dir := writeCharts(t, defaultSpecs())
	tmp := t.TempDir()
	out := filepath.Join(tmp, "m.json")
	values := writeFile(t, tmp, "v.yaml", "name: from-values\n")
	var stdout, stderr bytes.Buffer
	code := RunCLI([]string{
		"generate", "--charts-dir", dir, "--version", testVersion, "--sequence", "3", "--channel", "dev",
		"--source-repo", "allodium-co/dataplane", "--source-tag", "v1.2.3", "--source-commit", strings.Repeat("b", 40),
		"--values", "compute=" + values, "--out", out,
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("generate exit %d: %s", code, stderr.String())
	}
	changed := writeFile(t, tmp, "changed", "charts/polaris/values.yaml\n\n")
	code = RunCLI([]string{
		"check", "--manifest", out, "--charts-dir", dir, "--version", testVersion,
		"--values", "compute=" + values, "--changed-paths", changed, "--previous-polaris-schema", "5",
	}, &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), "OK") {
		t.Fatalf("check exit %d: %s", code, stderr.String())
	}
	stdout.Reset()
	code = RunCLI([]string{"generate", "--charts-dir", dir, "--version", testVersion, "--sequence", "3", "--channel", "dev",
		"--source-repo", "allodium-co/dataplane", "--source-tag", "v1.2.3", "--source-commit", strings.Repeat("b", 40)}, &stdout, &stderr)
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
