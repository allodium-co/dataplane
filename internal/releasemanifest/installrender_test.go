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

const (
	installFacts = `{"schemaVersion":1,"enabled":true,"namespaces":{"issuer":"acme-issuer","storage":"acme-storage","compute":"acme-compute"}}`
	opaRef       = "openpolicyagent/opa@sha256:8888888888888888888888888888888888888888888888888888888888888888"
	mirror       = "registry.example.com/mirror"
)

func plannedConfigMap(name, facts string) map[string]any {
	return map[string]any{
		"type": "kubernetes_config_map",
		"name": "install_config",
		"values": map[string]any{
			"metadata": []any{map[string]any{"name": name}},
			"data": map[string]any{
				installconfig.SchemaVersionKey: "1",
				installconfig.InstallJSONKey:   facts,
			},
		},
	}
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

func installPlanJSON(t *testing.T) []byte {
	t.Helper()
	return planJSON(t, plannedConfigMap(installconfig.ConfigMapName, installFacts))
}

func installableSpecs() map[string]chartSpec {
	specs := defaultSpecs()
	specs["compute"].values["env"].(map[string]any)["TRINO_OPA_IMAGE"] = opaRef
	return specs
}

func renderPlannedInstall(t *testing.T, specs map[string]chartSpec, registry string, edit func(*release.Manifest)) ([]ComponentObjects, error) {
	t.Helper()
	dir := writeCharts(t, specs)
	m, err := Generate(testOptions(dir))
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(&m)
	}
	cfg, err := PlannedInstallConfig(installPlanJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	return RenderInstall(context.Background(), m, cfg, RenderInstallOptions{ChartsDir: dir, ImageRegistry: registry})
}

func TestRenderInstallCountsEveryComponent(t *testing.T) {
	got, err := renderPlannedInstall(t, installableSpecs(), DefaultFirstPartyRegistry, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := "issuer 1, storage 1, compute 1"; summarize(got) != want {
		t.Errorf("rendered %q, want %q", summarize(got), want)
	}
}

func TestRenderInstallRefuses(t *testing.T) {
	tests := []struct {
		name     string
		specs    map[string]chartSpec
		registry string
		edit     func(*release.Manifest)
		want     string
	}{
		{
			name:     "an empty policy sidecar image",
			specs:    defaultSpecs(),
			registry: DefaultFirstPartyRegistry,
			want:     `component compute: Deployment/agent container main env TRINO_OPA_IMAGE: ""`,
		},
		{
			name:     "a first-party image that does not come from the mirror",
			specs:    installableSpecs(),
			registry: mirror,
			want:     `component compute: Deployment/agent container main: "` + agentRef + `"`,
		},
		{
			name:     "an image the manifest does not list",
			specs:    installableSpecs(),
			registry: DefaultFirstPartyRegistry,
			edit:     func(m *release.Manifest) { m.Components[1].Images = nil },
			want:     `component storage: Deployment/postgres container main: "` + postgresRef + `"`,
		},
		{
			name:     "one image listed with two digests",
			specs:    installableSpecs(),
			registry: DefaultFirstPartyRegistry,
			edit: func(m *release.Manifest) {
				other := m.Components[1].Images[0]
				other.Digest = release.DigestBytes([]byte("other"))
				m.Components[2].Images = append(m.Components[2].Images, other)
			},
			want: ErrImageDigestConflict.Error(),
		},
		{
			name:     "an archive other than the manifest's",
			specs:    installableSpecs(),
			registry: DefaultFirstPartyRegistry,
			edit:     func(m *release.Manifest) { m.Components[0].Chart.Digest = release.DigestBytes([]byte("other")) },
			want:     releaseverifier.ErrChartDigestMismatch.Error(),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := renderPlannedInstall(t, tc.specs, tc.registry, tc.edit)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestRenderInstallLetsTheAgentUseOnlyAListedBuiltInImage(t *testing.T) {
	specs := installableSpecs()
	specs["compute"].values["env"].(map[string]any)["SPARK_AUTH_PROXY_IMAGE"] = ""
	if _, err := renderPlannedInstall(t, specs, DefaultFirstPartyRegistry, nil); err != nil {
		t.Errorf("a built-in image the manifest lists was refused: %v", err)
	}
	withoutEnvoy := func(m *release.Manifest) {
		compute := &m.Components[2]
		compute.Images = slices.DeleteFunc(compute.Images, func(i release.Image) bool { return i.Name == "envoy" })
	}
	_, err := renderPlannedInstall(t, specs, DefaultFirstPartyRegistry, withoutEnvoy)
	if err == nil || !strings.Contains(err.Error(), "env SPARK_AUTH_PROXY_IMAGE (agent built-in default)") {
		t.Errorf("err = %v, want it to name the built-in image the manifest does not list", err)
	}
}

func TestComponentProblems(t *testing.T) {
	object := func(namespace string) releaseverifier.RenderedObject {
		return releaseverifier.RenderedObject{APIVersion: "v1", Kind: "ConfigMap", Namespace: namespace, Name: "a"}
	}
	inside, outside, clusterScoped := object("acme-issuer"), object("kube-system"), object("")
	tests := []struct {
		name    string
		objects []releaseverifier.RenderedObject
		want    string
	}{
		{"an object in its own namespace", []releaseverifier.RenderedObject{inside}, ""},
		{"no objects", nil, "component issuer renders no objects"},
		{"another namespace", []releaseverifier.RenderedObject{outside}, "ConfigMap/kube-system/a (v1) is outside namespace acme-issuer"},
		{"no namespace", []releaseverifier.RenderedObject{clusterScoped}, "ConfigMap//a (v1) is outside namespace acme-issuer"},
		{"an object rendered twice", []releaseverifier.RenderedObject{inside, inside}, "ConfigMap/acme-issuer/a (v1) is rendered twice"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, err := range componentProblems("issuer", "acme-issuer", tc.objects, nil) {
				got = append(got, err.Error())
			}
			if tc.want == "" && len(got) > 0 {
				t.Errorf("problems = %q, want none", got)
			}
			if tc.want != "" && (len(got) != 1 || !strings.Contains(got[0], tc.want)) {
				t.Errorf("problems = %q, want one that contains %q", got, tc.want)
			}
		})
	}
}

func TestPlannedInstallConfigRefuses(t *testing.T) {
	facts := plannedConfigMap(installconfig.ConfigMapName, installFacts)
	tests := []struct {
		name string
		raw  []byte
		want string
	}{
		{"not JSON", []byte("{"), "decode plan"},
		{"no install-config", planJSON(t, plannedConfigMap("other", installFacts)), "0 ConfigMaps named install-config"},
		{"two install-configs", planJSON(t, facts, facts), "2 ConfigMaps named install-config"},
		{"ConfigMap without metadata", planJSON(t, map[string]any{"type": "kubernetes_config_map", "values": map[string]any{}}), "0 metadata blocks"},
		{"undecodable ConfigMap", planJSON(t, map[string]any{"type": "kubernetes_config_map", "values": "x"}), "decode plan ConfigMap"},
		{"a fact the applier does not know", planJSON(t, plannedConfigMap(installconfig.ConfigMapName, `{"schemaVersion":1,"chartRegistry":"x"}`)), `unknown field "chartRegistry"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PlannedInstallConfig(tc.raw)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestPlannedInstallConfigIgnoresOtherResources(t *testing.T) {
	cfg, err := PlannedInstallConfig(planJSON(t,
		plannedConfigMap(installconfig.ConfigMapName, installFacts),
		plannedConfigMap("other", "{"),
		map[string]any{"type": "terraform_data", "name": "install_checks", "values": map[string]any{}},
	))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Namespaces.Compute != "acme-compute" {
		t.Errorf("config = %+v, want the install facts", cfg)
	}
}

func TestCLIRenderInstall(t *testing.T) {
	dir := writeCharts(t, installableSpecs())
	tmp := t.TempDir()
	manifest := writeFile(t, tmp, "m.json", string(generateRaw(t, dir)))
	plan := writeFile(t, tmp, "plan.json", string(installPlanJSON(t)))
	bad := writeFile(t, tmp, "bad.json", "{")
	missing := filepath.Join(tmp, "missing")
	with := func(manifest, plan string, more ...string) []string {
		return slices.Concat([]string{"--manifest", manifest, "--charts-dir", dir, "--plan", plan}, more)
	}
	tests := []struct {
		name           string
		args           []string
		want           int
		stdout, stderr string
	}{
		{"renders", with(manifest, plan), exitOK, "OK (objects rendered: issuer 1, storage 1, compute 1)", ""},
		{"a registry with a trailing slash", with(manifest, plan, "--image-registry", DefaultFirstPartyRegistry+"/"), exitOK, "OK", ""},
		{"refused", with(manifest, plan, "--image-registry", mirror), exitFailed, "", ErrImageNotListed.Error()},
		{"bad plan", with(manifest, bad), exitFailed, "", "decode plan"},
		{"missing plan", with(manifest, missing), exitFailed, "", "missing"},
		{"bad manifest", with(bad, plan), exitFailed, "", "bad.json"},
		{"missing manifest", with(missing, plan), exitFailed, "", "missing"},
		{"no plan flag", []string{"--manifest", manifest, "--charts-dir", dir}, exitUsage, "", "--plan is required"},
		{"empty registry", with(manifest, plan, "--image-registry", ""), exitUsage, "", "--image-registry is required"},
		{"unknown flag", []string{"--nope"}, exitUsage, "", "usage:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := RunCLI(append([]string{"render-install"}, tc.args...), &stdout, &stderr); got != tc.want {
				t.Errorf("exit %d, want %d: %s", got, tc.want, stderr.String())
			}
			if !strings.Contains(stdout.String(), tc.stdout) || !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("stdout = %q, stderr = %q, want %q and %q", stdout.String(), stderr.String(), tc.stdout, tc.stderr)
			}
		})
	}
}
