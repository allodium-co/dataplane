package releaseverifier

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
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
	"k8s.io/client-go/rest"
)

func writeTLSClientCreds(t *testing.T, srv *httptest.Server) (tokenPath, caPath string) {
	t.Helper()
	dir := t.TempDir()
	tokenPath = filepath.Join(dir, "token")
	caPath = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(tokenPath, []byte("test-sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return tokenPath, caPath
}

func setupCLIFeed(t *testing.T) (feedDir, chartDir, rootPath string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	feed := newTestFeedRepo(t, now)
	chartRaw, chartMeta := buildTestChartArchive(t, "allodium-agent", "1.0.0", standardChartFiles("allodium-agent", "1.0.0"))
	feed.files["charts/allodium-agent-1.0.0.tgz"] = chartRaw
	feed.publish(sampleManifest("1.0.0", 1, &chartMeta), true, feed.targetKeys[:2])

	feedDir = t.TempDir()
	feed.writeToDir(feedDir)

	chartDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(chartDir, "allodium-agent-1.0.0.tgz"), chartRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	rootPath = filepath.Join(feedDir, "metadata", "1.root.json")
	return feedDir, chartDir, rootPath
}

func newMockK8sTLSServer(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	releases := make(map[string]Release)
	allowListObj := map[string]any{
		"apiVersion": APIVersion,
		"kind":       ImageAllowListKind,
		"metadata":   map[string]any{"name": AllowListObjectName, "namespace": "allodium-updater", "resourceVersion": "1"},
		"spec":       map[string]any{},
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases":
			items := make([]Release, 0, len(releases))
			for _, rel := range releases {
				items = append(items, rel)
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(ReleaseList{Items: items})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/"):
			name := strings.TrimPrefix(r.URL.Path, "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/")
			rel, ok := releases[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(rel)
		case r.Method == http.MethodPost && r.URL.Path == "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases":
			raw, _ := io.ReadAll(r.Body)
			var rel Release
			_ = json.Unmarshal(raw, &rel)
			releases[rel.Metadata.Name] = rel
			w.WriteHeader(http.StatusCreated)
		case (r.Method == http.MethodPatch || r.Method == http.MethodPut) && strings.HasSuffix(r.URL.Path, "/status"):
			trimmed := strings.TrimPrefix(r.URL.Path, "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/")
			name := strings.TrimSuffix(trimmed, "/status")
			raw, _ := io.ReadAll(r.Body)
			var patch releaseStatusPatch
			_ = json.Unmarshal(raw, &patch)
			rel := releases[name]
			rel.Status = patch.Status
			releases[name] = rel
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/"):
			name := strings.TrimPrefix(r.URL.Path, "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/")
			delete(releases, name)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/allodium-updater/events":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releaseapprovals":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(ReleaseApprovalList{})
		case r.Method == http.MethodGet && r.URL.Path == "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/imageallowlists/"+AllowListObjectName:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(allowListObj)
		case r.Method == http.MethodPut && r.URL.Path == "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/imageallowlists/"+AllowListObjectName:
			raw, _ := io.ReadAll(r.Body)
			var updated map[string]any
			_ = json.Unmarshal(raw, &updated)
			allowListObj = updated
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/tenant-a/pods":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{
						"name":      "agent-0",
						"namespace": "tenant-a",
						"labels":    map[string]string{"app.kubernetes.io/component": "agent"},
					},
					"spec": map[string]any{
						"containers": []map[string]any{{"name": "agent", "image": "ghcr.io/allodium/agent@" + testDigest("a")}},
					},
					"status": map[string]any{"phase": "Running"},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/allodium-updater/configmaps/install-config":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "install-config", "namespace": "allodium-updater"},
				"data": map[string]string{
					"schema_version": "1",
					"handoff_ready":  "1",
					"install.json":   `{"schemaVersion":1,"enabled":true}`,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/tenant-a/configmaps/allodium-agent-cfg":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "allodium-agent-cfg", "namespace": "tenant-a"},
				"data":       map[string]any{"mode": "drifted", "extra": "base"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return srv
}

func mapEnv(values map[string]string) func(string) string {
	return func(k string) string { return values[k] }
}

func TestCLI_UnknownAndUsageErrors(t *testing.T) {
	t.Parallel()
	var out, errBuf bytes.Buffer
	if code := RunCLIWithIO(context.Background(), nil, nil, &out, &errBuf); code != 2 {
		t.Errorf("no args code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"unknown"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("unknown cmd code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"verify", "--output", "xml"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("verify bad output code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"status", "--output", "xml"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("status bad output code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"diff", "--output", "xml"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("diff bad output code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"run", "--bad-flag"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("run bad flag code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"render", "--bad-flag"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("render bad flag code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"verify", "--bad-flag"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("verify bad flag code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"status", "--bad-flag"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("status bad flag code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"diff", "--bad-flag"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("diff bad flag code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"approve"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("approve missing version code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"approve", "1.0.0", "1.0.1"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("approve extra args code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"approve", "   "}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("approve blank version code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"approve", "1.0.0", "--soak", "-1h"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("approve negative soak code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"approve", "1.0.0", "--output", "xml"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("approve bad output code = %d, want 2", code)
	}
	if code := RunCLIWithIO(context.Background(), []string{"approve", "--bad-flag"}, mapEnv(nil), &out, &errBuf); code != 2 {
		t.Errorf("approve bad flag code = %d, want 2", code)
	}
}

func TestCLI_VerifyRenderDiffStatusAndRun(t *testing.T) {
	t.Parallel()

	feedDir, chartDir, rootPath := setupCLIFeed(t)
	srv := newMockK8sTLSServer(t)
	t.Cleanup(srv.Close)
	tokenPath, caPath := writeTLSClientCreds(t, srv)

	valuesDir := t.TempDir()
	valuesFile := filepath.Join(valuesDir, "values.yaml")
	if err := os.WriteFile(valuesFile, []byte("defaults:\n  replicas: 2\ncomponents:\n  agent:\n    config:\n      mode: prod\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	flatValuesFile := filepath.Join(valuesDir, "flat.yaml")
	if err := os.WriteFile(flatValuesFile, []byte("replicas: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("verify text and json", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		code := RunCLIWithIO(context.Background(), []string{
			"verify", "--feed-dir", feedDir, "--pinned-root", rootPath, "--channel", "stable",
		}, mapEnv(nil), &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), "verified channel=stable version=1.0.0") {
			t.Fatalf("verify text code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		code = RunCLIWithIO(context.Background(), []string{
			"verify", "--feed-dir", feedDir, "--pinned-root", rootPath, "--output", "json",
		}, mapEnv(nil), &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), `"verified": true`) {
			t.Fatalf("verify json code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		code = RunCLIWithIO(context.Background(), []string{
			"verify", "--feed-dir", feedDir, "--pinned-root", rootPath, "--min-sequence", "99",
		}, mapEnv(nil), &out, &errBuf)
		if code != 1 || !strings.Contains(errBuf.String(), "refused") {
			t.Fatalf("verify refused code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	})

	const validNSMap = "issuer=tenant-issuer,storage=tenant-storage,compute=tenant-a"

	t.Run("render with chart-dir, values, and namespace-map", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		code := RunCLIWithIO(context.Background(), []string{
			"render",
			"--feed-dir", feedDir,
			"--pinned-root", rootPath,
			"--chart-dir", chartDir,
			"--values-file", valuesFile,
			"--namespace-map", validNSMap,
			"--kube-version", "1.30.0",
		}, mapEnv(nil), &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), "namespace: tenant-a") {
			t.Fatalf("render code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}

		out.Reset()
		errBuf.Reset()
		code = RunCLIWithIO(context.Background(), []string{
			"render", "--feed-dir", feedDir, "--pinned-root", rootPath, "--namespace-map", validNSMap, "--values-file", flatValuesFile,
		}, mapEnv(nil), &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), "replicas: 3") {
			t.Fatalf("render flat values code=%d err=%q", code, errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		code = RunCLIWithIO(context.Background(), []string{
			"render", "--feed-dir", feedDir, "--pinned-root", rootPath,
		}, mapEnv(nil), &out, &errBuf)
		if code == 0 || !strings.Contains(errBuf.String(), "invalid namespace map") {
			t.Fatalf("render missing namespace-map code=%d err=%q", code, errBuf.String())
		}
	})

	t.Run("diff text and json against TLS k8s mock", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		args := []string{
			"diff",
			"--feed-dir", feedDir,
			"--pinned-root", rootPath,
			"--chart-dir", chartDir,
			"--namespace-map", validNSMap,
			"--k8s-api-server", srv.URL,
			"--k8s-token-file", tokenPath,
			"--k8s-ca-file", caPath,
		}
		code := RunCLIWithIO(context.Background(), args, mapEnv(nil), &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), "drifted=1") || !strings.Contains(out.String(), "data.mode") {
			t.Fatalf("diff text code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		code = RunCLIWithIO(context.Background(), append(args, "--output", "json"), mapEnv(nil), &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), `"driftedCount": 1`) {
			t.Fatalf("diff json code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	})

	t.Run("run --once, status table & json, and continuous run", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		env := mapEnv(map[string]string{
			"VERIFIER_PINNED_ROOT":     rootPath,
			"VERIFIER_MIN_SEQUENCE":    "1",
			"VERIFIER_CHANNEL":         "stable",
			"VERIFIER_NAMESPACE":       "allodium-updater",
			"VERIFIER_NAMESPACE_MAP":   validNSMap,
			"VERIFIER_RUNNING_VERSION": "0.9.0",
			"VERIFIER_POLL_INTERVAL":   "10ms",
			"VERIFIER_METRICS_ADDR":    "127.0.0.1:0",
			"VERIFIER_POD_NAME":        "verifier-0",
			"VERIFIER_K8S_API_SERVER":  srv.URL,
			"VERIFIER_K8S_TOKEN_FILE":  tokenPath,
			"VERIFIER_K8S_CA_FILE":     caPath,
		})
		code := RunCLIWithIO(context.Background(), []string{
			"run", "--feed-dir", feedDir, "--once",
		}, env, &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), `"phase": "Available"`) {
			t.Fatalf("run --once code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		code = RunCLIWithIO(context.Background(), []string{"status"}, env, &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), "release-1.0.0") || !strings.Contains(out.String(), "Available") {
			t.Fatalf("status table code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		code = RunCLIWithIO(context.Background(), []string{"status", "--output", "json"}, env, &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), `"release-1.0.0"`) {
			t.Fatalf("status json code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}

		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel()
		out.Reset()
		errBuf.Reset()
		code = RunCLIWithIO(ctx, []string{"run", "--feed-dir", feedDir, "--metrics-addr", ""}, env, &out, &errBuf)
		if code != 0 && code != 1 {
			t.Fatalf("continuous run code=%d err=%q", code, errBuf.String())
		}
	})

	t.Run("run --once rejects invalid namespace maps", func(t *testing.T) {
		badMaps := []struct {
			name    string
			nsMap   string
			wantErr string
		}{
			{"empty", "", "missing required namespace role"},
			{"incomplete", "issuer=i,compute=c", "storage"},
			{"extended", "issuer=i,storage=s,compute=c,updater=u", "unknown namespace role"},
			{"duplicate", "issuer=i,storage=s,compute=c,compute=c2", "duplicate namespace mapping"},
			{"updater target", "issuer=i,storage=s,compute=allodium-updater", "cannot map to updater namespace"},
		}
		for _, tc := range badMaps {
			var out, errBuf bytes.Buffer
			env := mapEnv(map[string]string{
				"VERIFIER_PINNED_ROOT":    rootPath,
				"VERIFIER_NAMESPACE":      "allodium-updater",
				"VERIFIER_NAMESPACE_MAP":  tc.nsMap,
				"VERIFIER_METRICS_ADDR":   "127.0.0.1:0",
				"VERIFIER_K8S_API_SERVER": srv.URL,
				"VERIFIER_K8S_TOKEN_FILE": tokenPath,
				"VERIFIER_K8S_CA_FILE":    caPath,
			})
			code := RunCLIWithIO(context.Background(), []string{"run", "--feed-dir", feedDir, "--once"}, env, &out, &errBuf)
			if code == 0 || !strings.Contains(errBuf.String(), tc.wantErr) {
				t.Errorf("%s: code=%d err=%q, want non-zero with %q", tc.name, code, errBuf.String(), tc.wantErr)
			}
		}
	})

	t.Run("run --once offline with allowlist flags reports current release", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		env := mapEnv(map[string]string{
			"VERIFIER_NAMESPACE":             "allodium-updater",
			"VERIFIER_NAMESPACE_MAP":         validNSMap,
			"VERIFIER_RUNNING_VERSION":       "0.9.0",
			"VERIFIER_UPDATE_POLICY":         "manual",
			"VERIFIER_ALLOWLIST_NAME":        AllowListObjectName,
			"VERIFIER_PLATFORM_NAMESPACES":   "tenant-a, , tenant-a",
			"VERIFIER_EXTRA_ALLOWED_DIGESTS": testDigest("b"),
			"VERIFIER_PINNED_ROOT":           rootPath,
			"VERIFIER_METRICS_ADDR":          "127.0.0.1:0",
			"VERIFIER_K8S_API_SERVER":        srv.URL,
			"VERIFIER_K8S_TOKEN_FILE":        tokenPath,
			"VERIFIER_K8S_CA_FILE":           caPath,
		})
		code := RunCLIWithIO(context.Background(), []string{"run", "--once"}, env, &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), `"name": "current"`) || !strings.Contains(out.String(), `"phase": "Current"`) {
			t.Fatalf("offline run --once code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	})
}

func TestCLI_ConfigErrorHelpers(t *testing.T) {
	t.Parallel()

	if _, err := parseNamespaceMap("bad-entry"); err == nil {
		t.Error("expected namespace map parse error")
	}
	if _, err := parseNamespaceMap("issuer=a,"); err == nil {
		t.Error("expected trailing empty entry parse error")
	}
	if _, err := parseNamespaceMap("issuer=a,issuer=b"); err == nil {
		t.Error("expected duplicate role parse error")
	}
	parsedMap, err := parseNamespaceMap(" issuer = tenant-i , storage = tenant-s , compute = tenant-c ")
	if err != nil || parsedMap["issuer"] != "tenant-i" || parsedMap["storage"] != "tenant-s" || parsedMap["compute"] != "tenant-c" {
		t.Errorf("parseNamespaceMap trimmed = (%v, %v)", parsedMap, err)
	}
	if err := ValidateNamespaceMapExcludesUpdater(parsedMap, ""); err != nil {
		t.Errorf("ValidateNamespaceMapExcludesUpdater empty updater = %v, want nil", err)
	}
	if err := ValidateNamespaceMapExcludesUpdater(parsedMap, "tenant-s"); err == nil {
		t.Error("expected error when role maps to updater namespace")
	}
	if _, _, err := loadValuesFile("/nonexistent/values.yaml"); err == nil {
		t.Error("expected missing values file error")
	}
	badYAML := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(badYAML, []byte("a: [unclosed"), 0o600)
	if _, _, err := loadValuesFile(badYAML); err == nil {
		t.Error("expected invalid YAML error")
	}
	if _, _, err := loadFeedConfig(feedFlags{}); err == nil {
		t.Error("expected missing feed error")
	}
	if _, _, err := loadFeedConfig(feedFlags{feedURL: "https://example.com"}); err == nil {
		t.Error("expected missing pinned root error")
	}
	if _, _, err := loadFeedConfig(feedFlags{feedURL: "https://example.com", pinnedRoot: "/no/such/root.json"}); err == nil {
		t.Error("expected missing root file error")
	}
	if _, err := openChartSource(chartFlags{chartBaseURL: "https://charts.example.com", chartPrefix: "charts"}, nil); err != nil {
		t.Errorf("openChartSource valid URL err = %v", err)
	}
	if _, err := openChartSource(chartFlags{chartBaseURL: "ftp://bad"}, nil); err == nil {
		t.Error("expected invalid chart URL error")
	}
	if _, err := startMetricsServer(context.Background(), "127.0.0.1:999999", NewMetrics(), nil); err == nil {
		t.Error("expected invalid listen address error")
	}
	if got := envInt64(mapEnv(map[string]string{"N": "bad"}), "N", 7); got != 7 {
		t.Errorf("envInt64 fallback = %d, want 7", got)
	}
	if got := envDuration(mapEnv(map[string]string{"D": "bad"}), "D", time.Minute); got != time.Minute {
		t.Errorf("envDuration fallback = %v, want 1m", got)
	}
	if _, _, err := parseDaemonPolicyFlags("bogus", ""); err == nil {
		t.Error("expected invalid update policy error")
	}
	if _, _, err := parseDaemonPolicyFlags("manual", "not-a-digest"); err == nil {
		t.Error("expected invalid extra digest error")
	}
	if _, err := loadOfflineConfig(feedFlags{pinnedRoot: "/no/such/root.json", channel: "stable"}); err == nil {
		t.Error("expected offline missing pinned root error")
	}
	if _, err := loadOfflineConfig(feedFlags{channel: "bad-channel"}); err == nil {
		t.Error("expected offline invalid channel error")
	}
	if _, _, err := loadDaemonFeedOrOffline(daemonFlags{}, nil); err == nil {
		t.Error("expected error when neither feed nor allowlist is configured")
	}
	if got := parseCommaList(""); got != nil {
		t.Errorf("parseCommaList empty = %v, want nil", got)
	}
}

func writeTestKubeconfig(t *testing.T, path, serverURL string, caPEM []byte, contextName, token string) {
	t.Helper()
	caB64 := base64.StdEncoding.EncodeToString(caPEM)
	content := strings.Join([]string{
		"apiVersion: v1",
		"kind: Config",
		"current-context: " + contextName,
		"clusters:",
		"  - name: test-cluster",
		"    cluster:",
		"      server: " + serverURL,
		"      certificate-authority-data: " + caB64,
		"contexts:",
		"  - name: " + contextName,
		"    context:",
		"      cluster: test-cluster",
		"      user: admin-user",
		"users:",
		"  - name: admin-user",
		"    user:",
		"      token: " + token,
		"",
	}, "\n")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestCLI_ApproveWithKubeconfig(t *testing.T) {
	t.Parallel()

	digestA := testDigest("a")
	firstVerified := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second).Format(time.RFC3339)

	var mu sync.Mutex
	var gotAuthHeaders []string
	releases := map[string]Release{
		"release-1.2.0": {
			APIVersion: APIVersion,
			Kind:       ReleaseKind,
			Metadata:   ObjectMeta{Name: "release-1.2.0", Namespace: "allodium-updater"},
			Status: ReleaseStatus{
				Phase:                 PhaseAvailable,
				Verified:              true,
				Version:               "1.2.0",
				Digest:                digestA,
				PinnedRootFingerprint: testDigest("e"),
				FirstVerifiedAt:       firstVerified,
			},
		},
		"release-1.3.0": {
			APIVersion: APIVersion,
			Kind:       ReleaseKind,
			Metadata:   ObjectMeta{Name: "release-1.3.0", Namespace: "allodium-updater"},
			Status: ReleaseStatus{
				Phase:                 PhaseAvailable,
				Verified:              true,
				Version:               "1.3.0",
				Digest:                testDigest("b"),
				PinnedRootFingerprint: testDigest("e"),
				Hold:                  &HoldInfo{Digest: testDigest("b"), Reason: "security investigation"},
			},
		},
	}
	approvals := make(map[string]ReleaseApproval)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotAuthHeaders = append(gotAuthHeaders, r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(ReleaseList{Items: []Release{releases["release-1.2.0"]}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/"):
			name := strings.TrimPrefix(r.URL.Path, "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/")
			rel, ok := releases[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(rel)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releaseapprovals/"):
			name := strings.TrimPrefix(r.URL.Path, "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releaseapprovals/")
			a, ok := approvals[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(a)
		case r.Method == http.MethodPost && r.URL.Path == "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releaseapprovals":
			raw, _ := io.ReadAll(r.Body)
			var a ReleaseApproval
			_ = json.Unmarshal(raw, &a)
			if _, exists := approvals[a.Metadata.Name]; exists {
				w.WriteHeader(http.StatusConflict)
				return
			}
			approvals[a.Metadata.Name] = a
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	kubeDir := t.TempDir()
	kubeconfigPath := filepath.Join(kubeDir, "admin.kubeconfig")
	writeTestKubeconfig(t, kubeconfigPath, srv.URL, caPEM, "admin-ctx", "kubeconfig-admin-token")

	var out, errBuf bytes.Buffer
	code := RunCLIWithIO(context.Background(), []string{
		"approve", "1.2.0",
		"--kubeconfig", kubeconfigPath,
		"--context", "admin-ctx",
		"--reason", "approved for rollout",
		"--soak", "72h",
	}, mapEnv(nil), &out, &errBuf)
	if code != 0 {
		t.Fatalf("approve flags-after-version code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "approved version=1.2.0 name=approval-1.2.0 digest="+digestA) ||
		!strings.Contains(out.String(), `reason="approved for rollout"`) ||
		(!strings.Contains(out.String(), "soakRemaining=69h") && !strings.Contains(out.String(), "soakRemaining=70h")) {
		t.Errorf("approve text output = %q", out.String())
	}

	mu.Lock()
	for _, hdr := range gotAuthHeaders {
		if hdr != "Bearer kubeconfig-admin-token" {
			t.Errorf("Authorization header = %q, want Bearer kubeconfig-admin-token", hdr)
		}
	}
	mu.Unlock()

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), []string{
		"approve",
		"--kubeconfig", kubeconfigPath,
		"--skip-soak",
		"1.2.0",
	}, mapEnv(nil), &out, &errBuf)
	if code != 0 {
		t.Fatalf("approve --skip-soak flags-before-version code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "name=approval-1.2.0-skip-soak") || !strings.Contains(out.String(), "(skipped)") {
		t.Errorf("approve --skip-soak output = %q", out.String())
	}

	homeDir := t.TempDir()
	writeTestKubeconfig(t, filepath.Join(homeDir, ".kube", "config"), srv.URL, caPEM, "home-ctx", "home-token")
	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), []string{
		"approve", "1.3.0", "--output", "json",
	}, mapEnv(map[string]string{"HOME": homeDir}), &out, &errBuf)
	if code != 0 {
		t.Fatalf("approve json with HOME kubeconfig code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "active hold (security investigation)") {
		t.Errorf("expected active hold warning on stderr, got %q", errBuf.String())
	}
	var parsed approveCLIOutput
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("decode approve json: %v (%s)", err, out.String())
	}
	if parsed.Name != "approval-1.3.0" || parsed.Version != "1.3.0" || parsed.SoakRemaining != "unknown" || !parsed.Held || parsed.HoldReason != "security investigation" {
		t.Errorf("parsed json = %+v", parsed)
	}

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), []string{
		"status", "--kubeconfig", kubeconfigPath,
	}, mapEnv(nil), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "release-1.2.0") {
		t.Fatalf("status via kubeconfig code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), []string{
		"approve", "9.9.9", "--kubeconfig", kubeconfigPath,
	}, mapEnv(nil), &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "not found") {
		t.Fatalf("approve missing release code=%d err=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = RunCLIWithIO(context.Background(), []string{
		"approve", "1.2.0",
	}, mapEnv(nil), &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "--kubeconfig") {
		t.Fatalf("approve without kubeconfig or HOME code=%d err=%q", code, errBuf.String())
	}

	tokenPath, caPath := writeTLSClientCreds(t, srv)
	if client, err := buildAdminK8sClient(k8sFlags{apiServer: srv.URL, tokenFile: tokenPath, caFile: caPath}, mapEnv(nil)); err != nil || client == nil {
		t.Errorf("buildAdminK8sClient with apiServer = (%v, %v)", client, err)
	}

	out.Reset()
	errBuf.Reset()
	if err := writeApproveOutput(failingWriter{}, &errBuf, "json", ApproveResult{}); err == nil {
		t.Error("expected write error for failing json writer")
	}
	out.Reset()
	errBuf.Reset()
	res := ApproveResult{
		Approval: ReleaseApproval{
			Metadata: ObjectMeta{Name: "approval-1.3.0"},
			Spec:     ReleaseApprovalSpec{Version: "1.3.0", Digest: testDigest("b"), SkipSoak: true},
		},
		SoakKnown: false,
	}
	writeApproveText(&out, res)
	if !strings.Contains(out.String(), "soakRemaining=unknown") || strings.Contains(out.String(), "(skipped)") {
		t.Errorf("unknown soak text = %q", out.String())
	}
}

func TestCLI_InterleavedFlagsAndKubeconfigErrors(t *testing.T) {
	t.Parallel()

	var skip bool
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.BoolVar(&skip, "skip-soak", false, "")
	pos, err := parseInterleavedFlags(fs, []string{"1.0.0", "--", "--skip-soak"})
	if err != nil || skip || !slices.Equal(pos, []string{"1.0.0", "--skip-soak"}) {
		t.Errorf("after -- positional: pos=%v skip=%v err=%v", pos, skip, err)
	}

	skip = false
	fs2 := flag.NewFlagSet("test2", flag.ContinueOnError)
	fs2.BoolVar(&skip, "skip-soak", false, "")
	pos, err = parseInterleavedFlags(fs2, []string{"--skip-soak", "--", "--literal"})
	if err != nil || !skip || !slices.Equal(pos, []string{"--literal"}) {
		t.Errorf("flags then -- then flag-like: pos=%v skip=%v err=%v", pos, skip, err)
	}

	skip = false
	var kube string
	fs3 := flag.NewFlagSet("test3", flag.ContinueOnError)
	fs3.StringVar(&kube, "kubeconfig", "", "")
	fs3.BoolVar(&skip, "skip-soak", false, "")
	pos, err = parseInterleavedFlags(fs3, []string{"--kubeconfig", "admin.yaml", "--", "1.2.0", "--skip-soak"})
	if err != nil || skip || kube != "admin.yaml" || !slices.Equal(pos, []string{"1.2.0", "--skip-soak"}) {
		t.Errorf("value-flag then -- then positional and flag: pos=%v skip=%v kube=%q err=%v", pos, skip, kube, err)
	}

	skip = false
	var reason string
	fs4 := flag.NewFlagSet("test4", flag.ContinueOnError)
	fs4.StringVar(&reason, "reason", "", "")
	fs4.BoolVar(&skip, "skip-soak", false, "")
	pos, err = parseInterleavedFlags(fs4, []string{"--reason", "--", "1.2.0", "--skip-soak"})
	if err != nil || !skip || reason != "--" || !slices.Equal(pos, []string{"1.2.0"}) {
		t.Errorf("value-flag taking -- as value: pos=%v skip=%v reason=%q err=%v", pos, skip, reason, err)
	}

	if isValueFlag(fs4, "--reason=x") || isValueFlag(fs4, "--unknown") || isValueFlag(fs4, "--skip-soak") || !isValueFlag(fs4, "--reason") {
		t.Error("unexpected isValueFlag classification")
	}

	if _, err := buildKubeconfigClient(filepath.Join(t.TempDir(), "missing.yaml"), ""); err == nil {
		t.Error("expected missing kubeconfig error")
	}
	badKC := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(badKC, []byte("clusters: [unclosed"), 0o600)
	if _, err := buildKubeconfigClient(badKC, ""); err == nil {
		t.Error("expected malformed kubeconfig error")
	}
	if _, err := k8sClientFromRESTConfig(&rest.Config{
		Host:            "://bad-url",
		TLSClientConfig: rest.TLSClientConfig{CAData: []byte("not-a-cert")},
	}); err == nil {
		t.Error("expected rest.HTTPClientFor error")
	}
	if _, err := k8sClientFromRESTConfig(&rest.Config{Host: "://bad-url"}); err == nil {
		t.Error("expected DefaultServerUrlFor error")
	}
}

func TestCLI_DaemonPolicyGateFlagsAndWiring(t *testing.T) {
	t.Parallel()

	feedDir, _, rootPath := setupCLIFeed(t)
	srv := newMockK8sTLSServer(t)
	t.Cleanup(srv.Close)
	tokenPath, caPath := writeTLSClientCreds(t, srv)

	_, pubPEM := mustGenerateEd25519(t)
	keyDir := t.TempDir()
	validKeyFile := filepath.Join(keyDir, "keys.pem")
	if err := os.WriteFile(validKeyFile, []byte(pubPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	invalidKeyFile := filepath.Join(keyDir, "bad.pem")
	if err := os.WriteFile(invalidKeyFile, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	const validNSMap = "issuer=tenant-issuer,storage=tenant-storage,compute=tenant-a"

	t.Run("parses env vars honors zero soak and wires Approvals and ServerClock", func(t *testing.T) {
		t.Parallel()
		var errBuf bytes.Buffer
		env := mapEnv(map[string]string{
			"VERIFIER_PINNED_ROOT":             rootPath,
			"VERIFIER_NAMESPACE":               "allodium-updater",
			"VERIFIER_NAMESPACE_MAP":           validNSMap,
			"VERIFIER_UPDATE_POLICY":           "manual",
			"VERIFIER_RELEASE_VERSION":         "1.0.0",
			"VERIFIER_RING":                    "early",
			"VERIFIER_SECURITY_SOAK":           "0s",
			"VERIFIER_FEATURE_SOAK":            "0h",
			"VERIFIER_APPROVAL_SOAK":           "24h",
			"VERIFIER_COSIGN_PUBLIC_KEYS_FILE": validKeyFile,
			"VERIFIER_K8S_API_SERVER":          srv.URL,
			"VERIFIER_K8S_TOKEN_FILE":          tokenPath,
			"VERIFIER_K8S_CA_FILE":             caPath,
		})
		flags, err := parseDaemonFlags([]string{"--feed-dir", feedDir}, env, &errBuf)
		if err != nil {
			t.Fatalf("parseDaemonFlags: %v", err)
		}
		v, err := buildDaemonVerifier(flags)
		if err != nil {
			t.Fatalf("buildDaemonVerifier: %v", err)
		}
		if v.cfg.ReleaseVersion != "1.0.0" || v.cfg.Ring != release.RingEarly {
			t.Errorf("version/ring = (%q, %q), want (1.0.0, early)", v.cfg.ReleaseVersion, v.cfg.Ring)
		}
		if v.cfg.SecuritySoak == nil || *v.cfg.SecuritySoak != 0 ||
			v.cfg.FeatureSoak == nil || *v.cfg.FeatureSoak != 0 ||
			v.cfg.ApprovalSoak == nil || *v.cfg.ApprovalSoak != 24*time.Hour {
			t.Errorf("soaks = (%v, %v, %v), want (0s, 0s, 24h)", v.cfg.SecuritySoak, v.cfg.FeatureSoak, v.cfg.ApprovalSoak)
		}
		if len(v.cfg.CosignPublicKeys) != 1 || v.cfg.CosignPublicKeys[0] != pubPEM {
			t.Errorf("cosign keys not loaded: %+v", v.cfg.CosignPublicKeys)
		}
		if _, ok := v.cfg.Approvals.(*K8sReleaseApprovalStore); !ok {
			t.Errorf("Approvals = %T, want *K8sReleaseApprovalStore", v.cfg.Approvals)
		}
		if _, ok := v.cfg.ServerClock.(*K8sServerClock); !ok {
			t.Errorf("ServerClock = %T, want *K8sServerClock", v.cfg.ServerClock)
		}
	})

	t.Run("run --once with manual release_version promotes release", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		env := mapEnv(map[string]string{
			"VERIFIER_PINNED_ROOT":     rootPath,
			"VERIFIER_NAMESPACE":       "allodium-updater",
			"VERIFIER_NAMESPACE_MAP":   validNSMap,
			"VERIFIER_RUNNING_VERSION": "0.9.0",
			"VERIFIER_UPDATE_POLICY":   "manual",
			"VERIFIER_RELEASE_VERSION": "1.0.0",
			"VERIFIER_RING":            "late",
			"VERIFIER_SECURITY_SOAK":   "0s",
			"VERIFIER_FEATURE_SOAK":    "0s",
			"VERIFIER_APPROVAL_SOAK":   "0s",
			"VERIFIER_METRICS_ADDR":    "127.0.0.1:0",
			"VERIFIER_K8S_API_SERVER":  srv.URL,
			"VERIFIER_K8S_TOKEN_FILE":  tokenPath,
			"VERIFIER_K8S_CA_FILE":     caPath,
		})
		code := RunCLIWithIO(context.Background(), []string{"run", "--feed-dir", feedDir, "--once"}, env, &out, &errBuf)
		if code != 0 {
			t.Fatalf("run --once code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
		var rel Release
		if err := json.Unmarshal(out.Bytes(), &rel); err != nil {
			t.Fatalf("unmarshal release: %v (%s)", err, out.String())
		}
		if rel.Status.Gate == nil || !rel.Status.Gate.Promoted || rel.Status.Gate.Ring != string(release.RingLate) {
			t.Fatalf("gate = %+v, want promoted late ring", rel.Status.Gate)
		}
	})

	t.Run("rejects invalid ring soak durations and cosign key files", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			env  map[string]string
		}{
			{"invalid ring", map[string]string{"VERIFIER_RING": "canary"}},
			{"invalid security soak", map[string]string{"VERIFIER_SECURITY_SOAK": "not-a-duration"}},
			{"negative security soak", map[string]string{"VERIFIER_SECURITY_SOAK": "-1h"}},
			{"invalid feature soak", map[string]string{"VERIFIER_FEATURE_SOAK": "bad"}},
			{"negative feature soak", map[string]string{"VERIFIER_FEATURE_SOAK": "-5m"}},
			{"invalid approval soak", map[string]string{"VERIFIER_APPROVAL_SOAK": "bad"}},
			{"negative approval soak", map[string]string{"VERIFIER_APPROVAL_SOAK": "-1s"}},
			{"missing cosign file", map[string]string{"VERIFIER_COSIGN_PUBLIC_KEYS_FILE": filepath.Join(keyDir, "missing.pem")}},
			{"invalid cosign PEM", map[string]string{"VERIFIER_COSIGN_PUBLIC_KEYS_FILE": invalidKeyFile}},
			{"invalid release version", map[string]string{"VERIFIER_RELEASE_VERSION": "not-semver"}},
		}
		for _, tc := range cases {
			baseEnv := map[string]string{
				"VERIFIER_PINNED_ROOT":    rootPath,
				"VERIFIER_NAMESPACE":      "allodium-updater",
				"VERIFIER_NAMESPACE_MAP":  validNSMap,
				"VERIFIER_METRICS_ADDR":   "127.0.0.1:0",
				"VERIFIER_K8S_API_SERVER": srv.URL,
				"VERIFIER_K8S_TOKEN_FILE": tokenPath,
				"VERIFIER_K8S_CA_FILE":    caPath,
			}
			for k, v := range tc.env {
				baseEnv[k] = v
			}
			var out, errBuf bytes.Buffer
			code := RunCLIWithIO(context.Background(), []string{"run", "--feed-dir", feedDir, "--once"}, mapEnv(baseEnv), &out, &errBuf)
			if code == 0 {
				t.Errorf("%s: expected non-zero exit code, got 0 (out=%s)", tc.name, out.String())
			}
		}
	})
}
