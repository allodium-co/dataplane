package releaseverifier

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type staticKubeVersion string

func (v staticKubeVersion) KubeVersion(context.Context) (string, error) {
	return string(v), nil
}

func fullRequirements() release.Manifest {
	return release.Manifest{
		Version: "2.0.0",
		Requires: release.Requirements{
			Updater: 2, CRDRevision: 20, ConfigSchema: 3, UpgradeFromSequence: 7, Module: "1.5.0", Kubernetes: "1.31",
		},
		Migrations: []release.Migration{
			{ID: "a"}, {ID: "b", RequiresFromVersion: "1.5.0"}, {ID: "c", RequiresFromVersion: "1.2.0"},
		},
	}
}

func meetingInstall() RunningInstall {
	return RunningInstall{
		Updater: 2, CRDRevision: 20, ConfigSchema: 3, Version: "1.5.0", Sequence: 7, ModuleVersion: "1.5.0", KubeVersion: "v1.31.0+k3s1",
	}
}

func TestEvaluateRequirements(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		change  func(*RunningInstall)
		blocked []string
		message string
	}{
		"all met":              {func(*RunningInstall) {}, nil, ""},
		"newer install":        {func(r *RunningInstall) { r.CRDRevision, r.ModuleVersion, r.KubeVersion = 21, "v1.10.0", "v1.40.1" }, nil, ""},
		"fresh install":        {func(r *RunningInstall) { r.Fresh, r.Version, r.Sequence = true, "", 0 }, nil, ""},
		"old updater":          {func(r *RunningInstall) { r.Updater = 1 }, []string{"updater"}, "updater needs 2, this updater is 1"},
		"old CRDs":             {func(r *RunningInstall) { r.CRDRevision = 19 }, []string{"crd_revision"}, "crd_revision needs 20, the install has 19: apply the data-plane Terraform module again"},
		"unknown CRDs":         {func(r *RunningInstall) { r.CRDRevision = 0 }, []string{"crd_revision"}, "install-config has no valid crd_revision key: apply the data-plane Terraform module again"},
		"old config schema":    {func(r *RunningInstall) { r.ConfigSchema = 1 }, []string{"config_schema"}, "config_schema needs 3, the install has 1: apply the data-plane Terraform module again"},
		"unknown schema":       {func(r *RunningInstall) { r.ConfigSchema = 0 }, []string{"config_schema"}, "config_schema needs 3, unknown"},
		"old sequence":         {func(r *RunningInstall) { r.Sequence = 6 }, []string{"upgrade_from_sequence"}, "upgrade_from_sequence needs 7, the install has 6"},
		"unknown sequence":     {func(r *RunningInstall) { r.Sequence = 0 }, []string{"upgrade_from_sequence"}, "the sequence of the applied release is unknown"},
		"old module":           {func(r *RunningInstall) { r.ModuleVersion = "1.4.9" }, []string{"module"}, "module needs 1.5.0, the install has 1.4.9: apply the data-plane Terraform module again"},
		"module prerelease":    {func(r *RunningInstall) { r.ModuleVersion = "1.5.0-rc.1" }, []string{"module"}, "the install has 1.5.0-rc.1"},
		"unreadable module":    {func(r *RunningInstall) { r.ModuleVersion = "zzz" }, []string{"module"}, "the install has zzz"},
		"unknown module":       {func(r *RunningInstall) { r.ModuleVersion = "" }, []string{"module"}, "install-config has no module_version key: apply the data-plane Terraform module again"},
		"old cluster":          {func(r *RunningInstall) { r.KubeVersion = "v1.30.9-gke.1" }, []string{"kubernetes"}, "kubernetes needs 1.31, the cluster has v1.30.9-gke.1"},
		"unreadable cluster":   {func(r *RunningInstall) { r.KubeVersion = "v9.x" }, []string{"kubernetes"}, "the cluster has v9.x"},
		"short cluster":        {func(r *RunningInstall) { r.KubeVersion = "v9" }, []string{"kubernetes"}, "the cluster has v9"},
		"unknown cluster":      {func(r *RunningInstall) { r.KubeVersion = "" }, []string{"kubernetes"}, "the API server did not report the cluster's version"},
		"old applied version":  {func(r *RunningInstall) { r.Version = "1.4.0" }, []string{"requires_from_version"}, "requires_from_version needs 1.5.0, the install has 1.4.0: apply 1.5.0 first"},
		"unknown applied":      {func(r *RunningInstall) { r.Version = "" }, []string{"requires_from_version"}, "the applied version is unknown"},
		"several at once":      {func(r *RunningInstall) { r.CRDRevision, r.KubeVersion = 1, "" }, []string{"crd_revision", "kubernetes"}, "; kubernetes needs 1.31"},
		"nothing known at all": {func(r *RunningInstall) { *r = RunningInstall{} }, []string{"updater", "crd_revision", "config_schema", "upgrade_from_sequence", "module", "kubernetes", "requires_from_version"}, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			running := meetingInstall()
			tc.change(&running)
			got := EvaluateRequirements(fullRequirements(), running)
			if got.Status.Met != (len(tc.blocked) == 0) || !slices.Equal(got.Status.BlockedBy, tc.blocked) {
				t.Errorf("met = %t blockedBy = %v, want %v", got.Status.Met, got.Status.BlockedBy, tc.blocked)
			}
			if message := got.Message("2.0.0"); !strings.Contains(message, tc.message) {
				t.Errorf("message = %q, want it to contain %q", message, tc.message)
			}
		})
	}
}

func TestAReleaseThatRequiresNothingRunsOnAnUnknownInstall(t *testing.T) {
	t.Parallel()
	if got := EvaluateRequirements(release.Manifest{}, RunningInstall{}); !got.Status.Met {
		t.Errorf("blockedBy = %v", got.Status.BlockedBy)
	}
}

func TestNewRunningInstall(t *testing.T) {
	t.Parallel()
	facts := installconfig.Facts{Config: installconfig.Config{SchemaVersion: 1}, CRDRevision: 19, ModuleVersion: "1.4.0"}
	got := NewRunningInstall(facts, KnownInstall(InstalledRelease{Version: "1.2.0", Sequence: 3}, nil), 5)
	want := RunningInstall{Updater: releasetrust.UpdaterVersion, CRDRevision: 19, ConfigSchema: 1, ModuleVersion: "1.4.0", Version: "1.2.0", Sequence: 5}
	if got != want {
		t.Errorf("running install = %+v, want %+v", got, want)
	}
	if !NewRunningInstall(facts, FreshInstall(), 0).Fresh {
		t.Error("a fresh install is not marked fresh")
	}
}

func TestReadKubeVersion(t *testing.T) {
	t.Parallel()
	if got := ReadKubeVersion(t.Context(), nil); got != "" {
		t.Errorf("no reader = %q", got)
	}
	for name, tc := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"reported":   {http.StatusOK, `{"gitVersion":"v1.33.2"}`, "v1.33.2"},
		"forbidden":  {http.StatusForbidden, `{}`, ""},
		"empty":      {http.StatusOK, `{}`, ""},
		"unreadable": {http.StatusOK, `nope`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path != "/version" {
					t.Errorf("path = %s", req.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			reader := NewK8sKubeVersionReader(k8sclient.NewWithBaseURL(srv.URL, "", srv.Client()))
			if got := ReadKubeVersion(t.Context(), reader); got != tc.want {
				t.Errorf("version = %q, want %q", got, tc.want)
			}
		})
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	if got := ReadKubeVersion(t.Context(), NewK8sKubeVersionReader(k8sclient.NewWithBaseURL(gone.URL, "", gone.Client()))); got != "" {
		t.Errorf("unreachable API server = %q", got)
	}
}
