package releaseverifier

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
)

type memInstallConfigReader struct {
	mu    sync.Mutex
	cfg   installconfig.Config
	facts installconfig.Facts
	err   error
}

func (m *memInstallConfigReader) ReadFacts(context.Context) (installconfig.Facts, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return installconfig.Facts{}, m.err
	}
	facts := m.facts
	facts.Config = m.cfg
	return facts, nil
}

func (m *memInstallConfigReader) set(cfg installconfig.Config, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = cfg
	m.err = err
}

func sampleInstallConfig() installconfig.Config {
	return installconfig.Config{
		SchemaVersion:   installconfig.CurrentSchemaVersion,
		Enabled:         true,
		WorkspaceID:     "ws-1234567890",
		AgentID:         "ws-1234567890",
		Domain:          "lakehouse.acme.internal",
		ToolsDomain:     "tools.acme.internal",
		WorkspaceOrigin: "https://acme.app.allodium.io",
		Namespaces: installconfig.NamespacesConfig{
			Issuer:            "tenant-acme-issuer",
			Storage:           "tenant-acme-storage",
			Compute:           "tenant-acme-compute",
			IngressController: "ingress-nginx",
		},
		Catalog: installconfig.CatalogConfig{
			AdminGroup:    "lakehouse-admins",
			DropWithPurge: true,
		},
	}
}

func installAwareChartFiles(name, version string) map[string]string {
	return map[string]string{
		"Chart.yaml":  "apiVersion: v2\nname: " + name + "\nversion: " + version + "\n",
		"values.yaml": "install: {}\nimages: {}\n",
		"templates/configmap.yaml": strings.Join([]string{
			"apiVersion: v1",
			"kind: ConfigMap",
			"metadata:",
			"  name: install-echo",
			"data:",
			"  domain: {{ .Values.install.domain | default \"\" | quote }}",
			"  adminGroup: {{ (.Values.install.catalog | default dict).adminGroup | default \"\" | quote }}",
			"  agentImage: {{ (index (.Values.images | default dict) \"allodium-agent\" | default dict).ref | default \"\" | quote }}",
		}, "\n") + "\n",
	}
}

func TestBuildManifestImages(t *testing.T) {
	t.Parallel()
	m := release.Manifest{
		Components: []release.Component{
			{
				Name:      "compute",
				Namespace: NamespaceRoleCompute,
				Images: []release.Image{
					{Name: "allodium-agent", Digest: release.Digest(testDigest("1")), Origin: release.OriginFirstParty},
					{Name: "trino", Digest: release.Digest(testDigest("2")), Origin: release.OriginThirdParty, Upstream: "trinodb/trino:484"},
					{Name: "custom", Digest: release.Digest(testDigest("3")), Origin: release.OriginThirdParty, Upstream: "registry.example.com:5000/org/img:v1@sha256:" + strings.Repeat("0", 64)},
				},
			},
		},
	}

	got := BuildManifestImages(m, "")
	agent := mapValue(got, "allodium-agent")
	if stringValue(agent, "ref") != "ghcr.io/allodium-co/dataplane/allodium-agent@"+testDigest("1") {
		t.Fatalf("agent ref = %q", stringValue(agent, "ref"))
	}
	trino := mapValue(got, "trino")
	if stringValue(trino, "ref") != "trinodb/trino@"+testDigest("2") {
		t.Fatalf("trino ref = %q", stringValue(trino, "ref"))
	}
	custom := mapValue(got, "custom")
	if stringValue(custom, "repository") != "registry.example.com:5000/org/img" {
		t.Fatalf("custom repo = %q", stringValue(custom, "repository"))
	}

	local := BuildManifestImages(m, "localhost:5000/")
	if gotRef := stringValue(mapValue(local, "allodium-agent"), "ref"); gotRef != "localhost:5000/allodium-agent@"+testDigest("1") {
		t.Fatalf("local agent ref = %q", gotRef)
	}
}

func TestVerifier_InstallConfigLivePollAndSchemaBlock(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	chartRaw, chartMeta := buildTestChartArchive(t, "allodium-dataplane-compute", "1.0.0", installAwareChartFiles("allodium-dataplane-compute", "1.0.0"))
	feed.files["charts/allodium-dataplane-compute-1.0.0.tgz"] = chartRaw

	manifest := sampleManifest("1.0.0", 1, &chartMeta)
	manifest.Requires.ConfigSchema = 1
	feed.publish(manifest, true, feed.targetKeys[:2])

	ic := sampleInstallConfig()
	reader := &memInstallConfigReader{cfg: ic}
	cluster := &fakeClusterReader{
		objects: map[string]map[string]any{
			"v1|ConfigMap|tenant-compute|install-echo": {
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata": map[string]any{
					"name":        "install-echo",
					"labels":      map[string]any{"app.kubernetes.io/managed-by": "Helm"},
					"annotations": map[string]any{"meta.helm.sh/release-name": "allodium-dataplane-compute"},
				},
				"data": map[string]any{
					"domain":     "lakehouse.acme.internal",
					"adminGroup": "lakehouse-admins",
					"agentImage": "ghcr.io/allodium-co/dataplane/allodium-agent@" + testDigest("1"),
				},
			},
		},
	}

	store := newMemReleaseStore()
	v, err := NewVerifier(Config{
		PinnedRoot:    feed.pinnedRoot,
		Channel:       release.ChannelStable,
		InstallConfig: reader,
		Render:        RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:           func() time.Time { return now },
	}, feed.fsRepo(), nil, store, cluster, &memEventRecorder{}, NewMetrics())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	rel, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 1: %v", err)
	}
	if rel.Status.Phase != PhaseAvailable || rel.Status.Drift == nil || rel.Status.Drift.Drifted {
		t.Fatalf("poll 1 want zero drift Available, got phase=%s drift=%+v diff=%+v", rel.Status.Phase, rel.Status.Drift, rel.Status.Diff)
	}

	ic.Catalog.AdminGroup = "data-platform-admins"
	reader.set(ic, nil)
	rel2, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 2: %v", err)
	}
	if rel2.Status.Drift == nil || !rel2.Status.Drift.Drifted || rel2.Status.Drift.DriftedCount != 1 {
		t.Fatalf("poll 2 want drift=1 after fact change, got %+v", rel2.Status.Drift)
	}

	reader.set(ic, errors.New("configmap read failed"))
	if _, err := v.PollOnce(context.Background()); err == nil {
		t.Fatal("expected error when install-config reader fails")
	}
	reader.set(ic, nil)

	feedV2 := newTestFeedRepo(t, now)
	feedV2.files["charts/allodium-dataplane-compute-1.0.0.tgz"] = chartRaw
	manifestV2 := sampleManifest("2.0.0", 2, &chartMeta)
	manifestV2.Requires.ConfigSchema = 2
	feedV2.publish(manifestV2, true, feedV2.targetKeys[:2])
	v2, err := NewVerifier(Config{
		PinnedRoot:    feedV2.pinnedRoot,
		Channel:       release.ChannelStable,
		InstallConfig: reader,
		Render:        RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:           func() time.Time { return now },
	}, feedV2.fsRepo(), nil, newMemReleaseStore(), cluster, &memEventRecorder{}, NewMetrics())
	if err != nil {
		t.Fatalf("NewVerifier v2: %v", err)
	}
	rel3, err := v2.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 3: %v", err)
	}
	if rel3.Status.Phase != PhaseBlocked || rel3.Status.Reason != "requirements_unmet" {
		t.Fatalf("poll 3 want Blocked requirements_unmet, got %+v", rel3.Status)
	}
	if rel3.Status.Requirements == nil || !slices.Equal(rel3.Status.Requirements.BlockedBy, []string{"config_schema"}) {
		t.Fatalf("poll 3 blockedBy = %+v, want [config_schema]", rel3.Status.Requirements)
	}
}

func TestCLI_RenderAndDiffWithInstallConfig(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	feed := newTestFeedRepo(t, now)
	chartRaw, chartMeta := buildTestChartArchive(t, "allodium-dataplane-compute", "1.0.0", installAwareChartFiles("allodium-dataplane-compute", "1.0.0"))
	feed.files["charts/allodium-dataplane-compute-1.0.0.tgz"] = chartRaw
	feed.publish(sampleManifest("1.0.0", 1, &chartMeta), true, feed.targetKeys[:2])

	tmp := t.TempDir()
	feedDir := filepath.Join(tmp, "feed")
	feed.writeToDir(feedDir)
	rootPath := filepath.Join(tmp, "root.json")
	if err := os.WriteFile(rootPath, feed.pinnedRoot, 0o600); err != nil {
		t.Fatal(err)
	}
	ic := sampleInstallConfig()
	icRaw, _ := json.Marshal(ic)
	icPath := filepath.Join(tmp, "install.json")
	if err := os.WriteFile(icPath, icRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := RunCLIWithIO(context.Background(), []string{
		"render",
		"--feed-dir", feedDir,
		"--pinned-root", rootPath,
		"--namespace-map", "issuer=tenant-i,storage=tenant-s,compute=tenant-c",
		"--install-config-file", icPath,
	}, mapEnv(nil), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "lakehouse.acme.internal") {
		t.Fatalf("render with install-config-file code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), []string{
		"render",
		"--feed-dir", feedDir,
		"--pinned-root", rootPath,
		"--namespace-map", "issuer=tenant-i,storage=tenant-s,compute=tenant-c",
		"--install-config-file", filepath.Join(tmp, "missing.json"),
	}, mapEnv(nil), &out, &errBuf)
	if code != 2 {
		t.Fatalf("render missing install-config-file code=%d, want 2", code)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/allodium-updater/configmaps/install-config":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]string{
					installconfig.SchemaVersionKey: "1",
					installconfig.HandoffReadyKey:  installconfig.HandoffReadyValue,
					installconfig.InstallJSONKey:   string(icRaw),
				},
			})
		case "/api/v1/namespaces/tenant-c/configmaps/install-echo":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata": map[string]any{
					"name":        "install-echo",
					"labels":      map[string]any{"app.kubernetes.io/managed-by": "Helm"},
					"annotations": map[string]any{"meta.helm.sh/release-name": "allodium-dataplane-compute"},
				},
				"data": map[string]any{
					"domain":     "lakehouse.acme.internal",
					"adminGroup": "lakehouse-admins",
					"agentImage": "ghcr.io/allodium-co/dataplane/allodium-agent@" + testDigest("1"),
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tokenPath, caPath := writeTLSClientCreds(t, srv)

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), []string{
		"diff",
		"--feed-dir", feedDir,
		"--pinned-root", rootPath,
		"--namespace-map", "issuer=tenant-i,storage=tenant-s,compute=tenant-c",
		"--namespace", "allodium-updater",
		"--install-config-name", "install-config",
		"--k8s-api-server", srv.URL,
		"--k8s-token-file", tokenPath,
		"--k8s-ca-file", caPath,
	}, mapEnv(nil), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "drifted=0") || !strings.Contains(out.String(), "adoptable=1") {
		t.Fatalf("diff with install-config-name code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), []string{
		"diff",
		"--feed-dir", feedDir,
		"--pinned-root", rootPath,
		"--namespace-map", "issuer=tenant-i,storage=tenant-s,compute=tenant-c",
		"--namespace", "allodium-updater",
		"--install-config-name", "missing-cm",
		"--k8s-api-server", srv.URL,
		"--k8s-token-file", tokenPath,
		"--k8s-ca-file", caPath,
	}, mapEnv(nil), &out, &errBuf)
	if code != 1 {
		t.Fatalf("diff missing install-config-name code=%d, want 1", code)
	}

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), []string{
		"diff",
		"--feed-dir", feedDir,
		"--pinned-root", rootPath,
		"--namespace-map", "issuer=tenant-i,storage=tenant-s,compute=tenant-c",
		"--namespace", "allodium-updater",
		"--k8s-api-server", srv.URL,
		"--k8s-token-file", tokenPath,
		"--k8s-ca-file", caPath,
	}, mapEnv(nil), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "drifted=0") || !strings.Contains(out.String(), "adoptable=1") {
		t.Fatalf("diff default install-config-name code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), []string{
		"diff",
		"--feed-dir", feedDir,
		"--pinned-root", rootPath,
		"--namespace-map", "issuer=tenant-i,storage=tenant-s,compute=tenant-c",
		"--namespace", "allodium-updater",
		"--install-config-name", "",
		"--k8s-api-server", srv.URL,
		"--k8s-token-file", tokenPath,
		"--k8s-ca-file", caPath,
	}, mapEnv(nil), &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "install-config-name") {
		t.Fatalf("diff empty install-config-name code=%d err=%q, want 1", code, errBuf.String())
	}
}

func TestCLI_DaemonInstallConfigDefaultAndFailClosed(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	feed := newTestFeedRepo(t, now)
	chartRaw, chartMeta := buildTestChartArchive(t, "allodium-dataplane-compute", "1.0.0", installAwareChartFiles("allodium-dataplane-compute", "1.0.0"))
	feed.files["charts/allodium-dataplane-compute-1.0.0.tgz"] = chartRaw
	feed.publish(sampleManifest("1.0.0", 1, &chartMeta), true, feed.targetKeys[:2])

	tmp := t.TempDir()
	feedDir := filepath.Join(tmp, "feed")
	feed.writeToDir(feedDir)
	rootPath := filepath.Join(tmp, "root.json")
	if err := os.WriteFile(rootPath, feed.pinnedRoot, 0o600); err != nil {
		t.Fatal(err)
	}
	icRaw, _ := json.Marshal(sampleInstallConfig())

	var mu sync.Mutex
	serveInstallConfig := false
	var createdReleases []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases":
			var created Release
			_ = json.NewDecoder(r.Body).Decode(&created)
			createdReleases = append(createdReleases, created.Metadata.Name)
			w.WriteHeader(http.StatusCreated)
		case (r.Method == http.MethodPatch || r.Method == http.MethodPut) && strings.HasSuffix(r.URL.Path, "/status"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/allodium-updater/events":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/allodium-updater/configmaps/install-config":
			if !serveInstallConfig {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]string{
					installconfig.SchemaVersionKey: "1",
					installconfig.HandoffReadyKey:  installconfig.HandoffReadyValue,
					installconfig.InstallJSONKey:   string(icRaw),
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tokenPath, caPath := writeTLSClientCreds(t, srv)
	baseArgs := []string{
		"run", "--once",
		"--feed-dir", feedDir,
		"--pinned-root", rootPath,
		"--namespace", "allodium-updater",
		"--namespace-map", "issuer=tenant-i,storage=tenant-s,compute=tenant-c",
		"--k8s-api-server", srv.URL,
		"--k8s-token-file", tokenPath,
		"--k8s-ca-file", caPath,
		"--metrics-addr", "",
	}

	var out, errBuf bytes.Buffer
	code := RunCLIWithIO(context.Background(), append(slices.Clone(baseArgs), "--install-config-name", ""), mapEnv(nil), &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "install-config-name must not be empty") {
		t.Fatalf("run empty install-config-name code=%d err=%q, want startup error", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), baseArgs, mapEnv(nil), &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "install-config") {
		t.Fatalf("run missing install-config code=%d out=%q err=%q, want fail-closed exit 1", code, out.String(), errBuf.String())
	}
	mu.Lock()
	gotCreated := slices.Clone(createdReleases)
	serveInstallConfig = true
	mu.Unlock()
	if !slices.Equal(gotCreated, []string{"feed-stable"}) {
		t.Fatalf("Release CRs created when install-config is missing = %v, want only the failed poll on feed-stable", gotCreated)
	}

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), baseArgs, mapEnv(nil), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"phase": "Available"`) {
		t.Fatalf("run default install-config-name code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
