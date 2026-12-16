package releasemanifest

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const installFacts = `{"schemaVersion":1,"enabled":true,"namespaces":{"issuer":"acme-issuer","storage":"acme-storage","compute":"acme-compute"}}`

func installConfigMap(name string) map[string]any {
	return map[string]any{
		"type": "kubernetes_config_map",
		"name": "install_config",
		"values": map[string]any{
			"metadata": []any{map[string]any{"name": name}},
			"data": map[string]any{
				installconfig.SchemaVersionKey: "1",
				installconfig.InstallJSONKey:   installFacts,
			},
		},
	}
}

func releaseResource(rel HelmRelease) map[string]any {
	return map[string]any{
		"type":   "terraform_data",
		"name":   "helm_release_" + rel.Name,
		"values": map[string]any{"input": rel},
	}
}

func installReleases() []HelmRelease {
	var releases []HelmRelease
	for _, pc := range PlatformComponents {
		releases = append(releases, HelmRelease{
			Name: pc.Chart, Chart: pc.Chart, Version: testVersion, Namespace: "acme-" + pc.Name,
			Values: []string{"install: " + installFacts},
		})
	}
	return releases
}

func planJSON(t *testing.T, resources ...map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"planned_values": map[string]any{"root_module": map[string]any{
		"child_modules": []any{map[string]any{"resources": resources}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func installPlanJSON(t *testing.T, releases []HelmRelease) []byte {
	t.Helper()
	resources := []map[string]any{installConfigMap(installconfig.ConfigMapName)}
	for _, rel := range releases {
		resources = append(resources, releaseResource(rel))
	}
	return planJSON(t, resources...)
}

func compareReleases(t *testing.T, edit func([]HelmRelease) []HelmRelease) (InstallComparison, error) {
	t.Helper()
	dir := writeCharts(t, defaultSpecs())
	m, err := Generate(testOptions(dir, release.KindFeature))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := ParseInstallPlan(installPlanJSON(t, edit(installReleases())))
	if err != nil {
		t.Fatal(err)
	}
	return CompareInstall(context.Background(), m, plan, CompareInstallOptions{ChartsDir: dir, FirstPartyRegistry: DefaultFirstPartyRegistry})
}

func TestCompareInstallEqualCountsEveryComponent(t *testing.T) {
	got, err := compareReleases(t, func(r []HelmRelease) []HelmRelease { return r })
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Differences) != 0 {
		t.Errorf("differences = %v, want none", got.Differences)
	}
	if got.summary() != "issuer 1, storage 1, compute 1" {
		t.Errorf("summary = %q", got.summary())
	}
}

func TestCompareInstallReportsDifferences(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   []ObjectDifference
	}{
		{
			name:   "env value",
			values: []string{`env: {TRINO_OPA_IMAGE: "first"}`, `env: {TRINO_OPA_IMAGE: "last"}`},
			want: []ObjectDifference{{
				Component: "compute", Object: "Deployment/acme-compute/agent (apps/v1)",
				Path: "spec.template.spec.containers[name=main].env[name=TRINO_OPA_IMAGE].value",
				Helm: `"last"`, Signed: `""`,
			}},
		},
		{
			name:   "object on one side only",
			values: []string{"name: other"},
			want: []ObjectDifference{
				{Component: "compute", Object: "Deployment/acme-compute/agent (apps/v1)", Path: "(whole object)", Helm: "(absent)", Signed: "rendered"},
				{Component: "compute", Object: "Deployment/acme-compute/other (apps/v1)", Path: "(whole object)", Helm: "rendered", Signed: "(absent)"},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := compareReleases(t, func(r []HelmRelease) []HelmRelease {
				r[2].Values = append(r[2].Values, tc.values...)
				return r
			})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Differences, tc.want) {
				t.Errorf("differences = %v, want %v", got.Differences, tc.want)
			}
		})
	}
}

func TestCompareInstallRefusesUncomparableInstalls(t *testing.T) {
	tests := []struct {
		name string
		edit func([]HelmRelease) []HelmRelease
		want string
	}{
		{
			name: "component without a release",
			edit: func(r []HelmRelease) []HelmRelease { return r[:2] },
			want: "component compute: no helm release installs chart allodium-dataplane-compute",
		},
		{
			name: "release without a component",
			edit: func(r []HelmRelease) []HelmRelease {
				extra := r[0]
				extra.Name, extra.Chart = "extra", "extra-chart"
				return append(r, extra)
			},
			want: "helm release extra installs chart extra-chart, which no manifest component has",
		},
		{
			name: "chart installed twice",
			edit: func(r []HelmRelease) []HelmRelease { return append(r, r[0]) },
			want: "both install chart allodium-dataplane-issuer",
		},
		{
			name: "version mismatch",
			edit: func(r []HelmRelease) []HelmRelease {
				r[1].Version = "9.9.9"
				return r
			},
			want: "installs version 9.9.9, the manifest has " + testVersion,
		},
		{
			name: "values that are not YAML",
			edit: func(r []HelmRelease) []HelmRelease {
				r[0].Values = []string{"- ["}
				return r
			},
			want: "values document 0",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := compareReleases(t, tc.edit)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestCompareInstallRefusesComponentWithoutChart(t *testing.T) {
	_, err := matchReleases([]release.Component{{Name: "crds"}}, nil)
	if err == nil || !strings.Contains(err.Error(), "crds has no chart") {
		t.Errorf("err = %v, want it to name the chartless component", err)
	}
}

func TestCompareInstallRefusesUnreadableArchives(t *testing.T) {
	m, err := Generate(testOptions(writeCharts(t, defaultSpecs()), release.KindFeature))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := ParseInstallPlan(installPlanJSON(t, installReleases()))
	if err != nil {
		t.Fatal(err)
	}
	opts := CompareInstallOptions{ChartsDir: t.TempDir(), FirstPartyRegistry: DefaultFirstPartyRegistry}
	if _, err := CompareInstall(context.Background(), m, plan, opts); err == nil {
		t.Error("CompareInstall without archives succeeded")
	}
	if _, err := renderHelm(context.Background(), m.Components[0], plan.Releases[0], releaseverifier.NewDirChartSource(opts.ChartsDir)); err == nil {
		t.Error("renderHelm without archives succeeded")
	}
}

func TestCompareComponentRefusesVacuousRenders(t *testing.T) {
	one := []releaseverifier.RenderedObject{{Kind: "Job", Name: "a", Object: map[string]any{"kind": "Job"}}}
	tests := []struct {
		name         string
		helm, signed []releaseverifier.RenderedObject
		want         string
	}{
		{"empty helm render", nil, one, "the helm install renders no objects"},
		{"empty signed render", one, nil, "the signed release renders no objects"},
		{"both empty", nil, nil, "renders no objects"},
		{"object rendered twice", slices.Concat(one, one), one, "twice"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := compareComponent("issuer", tc.helm, tc.signed)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestDiffObjects(t *testing.T) {
	named := func(names ...string) []any {
		var items []any
		for _, n := range names {
			items = append(items, map[string]any{"name": n})
		}
		return items
	}
	tests := []struct {
		name         string
		helm, signed map[string]any
		want         []ObjectDifference
	}{
		{"null is not absent", map[string]any{"a": nil}, map[string]any{}, []ObjectDifference{{Path: "a", Helm: "null", Signed: "(absent)"}}},
		{"field only in the signed release", map[string]any{}, map[string]any{"a": 1.0}, []ObjectDifference{{Path: "a", Helm: "(absent)", Signed: "1"}}},
		{"type change", map[string]any{"a": "1"}, map[string]any{"a": 1.0}, []ObjectDifference{{Path: "a", Helm: `"1"`, Signed: "1"}}},
		{"helm chart label", map[string]any{"helm.sh/chart": "a"}, map[string]any{"helm.sh/chart": "b"}, []ObjectDifference{{Path: "helm.sh/chart", Helm: `"a"`, Signed: `"b"`}}},
		{"unnamed list items", map[string]any{"a": []any{"x", "y"}}, map[string]any{"a": []any{"x"}}, []ObjectDifference{{Path: "a[1]", Helm: `"y"`, Signed: "(absent)"}}},
		{"named item missing", map[string]any{"a": named("x", "y")}, map[string]any{"a": named("y")}, []ObjectDifference{{Path: "a[name=x]", Helm: `{"name":"x"}`, Signed: "(absent)"}}},
		{"named items reordered", map[string]any{"a": named("x", "y")}, map[string]any{"a": named("y", "x")}, []ObjectDifference{{Path: "a (order)", Helm: `[{"name":"x"},{"name":"y"}]`, Signed: `[{"name":"y"},{"name":"x"}]`}}},
		{"repeated name", map[string]any{"a": named("x", "x")}, map[string]any{"a": named("x")}, []ObjectDifference{{Path: "a[1]", Helm: `{"name":"x"}`, Signed: "(absent)"}}},
		{"multi-line text", map[string]any{"a": "x\ny\nz"}, map[string]any{"a": "x\nw\nz"}, []ObjectDifference{{Path: "a (first different line: 2)", Helm: `"y"`, Signed: `"w"`}}},
		{"multi-line text cut short", map[string]any{"a": "x\ny\nz"}, map[string]any{"a": "x\ny"}, []ObjectDifference{{Path: "a (first different line: 3)", Helm: `"z"`, Signed: "(absent)"}}},
		{"equal", map[string]any{"a": named("x")}, map[string]any{"a": named("x")}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := diffObjects(tc.helm, tc.signed); !slices.Equal(got, tc.want) {
				t.Errorf("diff = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseInstallPlanRefuses(t *testing.T) {
	facts := installConfigMap(installconfig.ConfigMapName)
	unknown := func(edit func(*HelmRelease)) map[string]any {
		rel := installReleases()[0]
		edit(&rel)
		return releaseResource(rel)
	}
	tests := []struct {
		name string
		raw  []byte
		want string
	}{
		{"not JSON", []byte("{"), "decode plan"},
		{"no install-config", planJSON(t, installConfigMap("other")), "0 ConfigMaps named install-config"},
		{"two install-configs", planJSON(t, facts, facts), "2 ConfigMaps named install-config"},
		{"ConfigMap without metadata", planJSON(t, map[string]any{"type": "kubernetes_config_map", "values": map[string]any{}}), "0 metadata blocks"},
		{"undecodable ConfigMap", planJSON(t, map[string]any{"type": "kubernetes_config_map", "values": "x"}), "decode plan ConfigMap"},
		{"undecodable release", planJSON(t, facts, map[string]any{"type": "terraform_data", "name": "helm_release_x", "values": "x"}), "decode plan release"},
		{"unknown namespace", planJSON(t, facts, unknown(func(r *HelmRelease) { r.Namespace = "" })), "namespace is empty or not known"},
		{"no values", planJSON(t, facts, unknown(func(r *HelmRelease) { r.Values = nil })), "values are empty or not known"},
		{"unknown values", planJSON(t, facts, unknown(func(r *HelmRelease) { r.Values = []string{""} })), "values are empty or not known"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseInstallPlan(tc.raw)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestParseInstallPlanIgnoresUnrelatedResources(t *testing.T) {
	plan, err := ParseInstallPlan(planJSON(t,
		installConfigMap(installconfig.ConfigMapName),
		installConfigMap("other"),
		map[string]any{"type": "terraform_data", "name": "unrelated", "values": map[string]any{}},
	))
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Releases) != 0 || plan.Config.Namespaces.Compute != "acme-compute" {
		t.Errorf("plan = %+v, want no releases and the install facts", plan)
	}
}

func TestCLICompareInstall(t *testing.T) {
	dir := writeCharts(t, defaultSpecs())
	tmp := t.TempDir()
	manifest := writeFile(t, tmp, "m.json", string(generateRaw(t, dir)))
	equal := writeFile(t, tmp, "equal.json", string(installPlanJSON(t, installReleases())))
	changed := installReleases()
	changed[2].Values = append(changed[2].Values, "env: {TRINO_IMAGE: other}")
	differs := writeFile(t, tmp, "differs.json", string(installPlanJSON(t, changed)))
	bad := writeFile(t, tmp, "bad.json", "{")
	missing := filepath.Join(tmp, "missing")
	tests := []struct {
		name           string
		args           []string
		want           int
		stdout, stderr string
	}{
		{"equal", []string{"--manifest", manifest, "--charts-dir", dir, "--plan", equal}, exitOK, "OK (objects compared: issuer 1, storage 1, compute 1)", ""},
		{"different", []string{"--manifest", manifest, "--charts-dir", dir, "--plan", differs}, exitFailed, "", "env[name=TRINO_IMAGE].value"},
		{"bad plan", []string{"--manifest", manifest, "--charts-dir", dir, "--plan", bad}, exitFailed, "", "decode plan"},
		{"missing plan", []string{"--manifest", manifest, "--charts-dir", dir, "--plan", missing}, exitFailed, "", "missing"},
		{"bad manifest", []string{"--manifest", bad, "--charts-dir", dir, "--plan", equal}, exitFailed, "", "bad.json"},
		{"missing manifest", []string{"--manifest", missing, "--charts-dir", dir, "--plan", equal}, exitFailed, "", "missing"},
		{"no plan flag", []string{"--manifest", manifest, "--charts-dir", dir}, exitUsage, "", "--plan is required"},
		{"unknown flag", []string{"--nope"}, exitUsage, "", "usage:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := RunCLI(append([]string{"compare-install"}, tc.args...), &stdout, &stderr); got != tc.want {
				t.Errorf("exit %d, want %d: %s", got, tc.want, stderr.String())
			}
			if !strings.Contains(stdout.String(), tc.stdout) || !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("stdout = %q, stderr = %q, want %q and %q", stdout.String(), stderr.String(), tc.stdout, tc.stderr)
			}
		})
	}
}
