// Package k8stest runs a real Kubernetes API server for tests: kube-apiserver
// and etcd from envtest, with no nodes, no scheduler and no controller
// manager, and this repo's CRDs (charts/allodium-agent/crds) installed. It
// shows what an httptest fake cannot: structural-schema validation rejecting
// a write with 422, pruning of fields the schema does not list, defaulting,
// and the status subresource. A test reaches it through the production
// *k8sclient.Client, built with k8sclient.NewWithBaseURL, so the code under
// test talks to it exactly as it talks to a cluster.
//
// One API server serves a whole test binary: its TestMain calls
// os.Exit(k8stest.Main(m)). It starts on the first test that asks for it, so
// a run that filters every such test out pays nothing.
//
// The binaries come from `make envtest`, which puts them under
// bin/envtest/k8s; KUBEBUILDER_ASSETS overrides that. Without them a test
// skips, unless ENVTEST_REQUIRED=1, which .claude/scripts/gate.sh and CI set
// so a broken lookup fails instead of silently skipping the suite. Binaries
// that are present but fail to start are always a failure.
//
// A test binary that panics, or hits go test's -timeout, exits without
// reaching Main's stop, and leaves its kube-apiserver and etcd running; kill
// them by hand (pgrep -fl 'kube-apiserver|etcd').
//
// The package name ends in "test" so scripts/crap.json leaves it out of the
// CRAP gate. It is imported only by tests, so envtest never reaches the agent
// binary.
package k8stest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/util/version"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/allodium-co/dataplane/internal/k8sclient"
)

// requiredEnv names the variable that turns a missing-binaries skip into a
// failure.
const requiredEnv = "ENVTEST_REQUIRED"

// crdDir is where the agent chart ships its CRDs, relative to the repo root.
// The tests install those files, not a copy, so they check the schema a
// customer gets.
const crdDir = "charts/allodium-agent/crds"

var (
	startOnce sync.Once
	env       *envtest.Environment
	cfg       *rest.Config
	// skipReason is set when no binaries were found: every test then skips
	// or, under ENVTEST_REQUIRED=1, fails with it.
	skipReason string
	// startErr is set when the binaries were found but the API server did
	// not come up, or the CRDs did not install.
	startErr error

	nsSeq atomic.Int64
)

// Main runs a test binary's tests and then stops the API server if one of
// them started it, whether or not they passed. A failed stop fails the run,
// since it leaves kube-apiserver or etcd running on the machine.
func Main(m *testing.M) int {
	code := m.Run()
	if env != nil {
		if err := env.Stop(); err != nil {
			fmt.Fprintf(os.Stderr, "k8stest: stop envtest: %v\n", err)
			if code == 0 {
				code = 1
			}
		}
	}
	return code
}

// start boots the API server once per binary. It records why it could not
// rather than failing, because it has no *testing.T of its own: config turns
// the record into a skip or a failure for each test that asks.
func start() {
	// envtest logs through controller-runtime's logger, which complains on
	// stderr if nothing was ever set. Errors still come back as values.
	ctrllog.SetLogger(logr.Discard())

	root, err := repoRoot()
	if err != nil {
		startErr = err
		return
	}
	assets := assetsDir(root)
	if assets == "" {
		skipReason = "no envtest binaries (kube-apiserver, etcd): run `make envtest`, or set KUBEBUILDER_ASSETS"
		return
	}
	e := &envtest.Environment{
		BinaryAssetsDirectory: assets,
		CRDDirectoryPaths:     []string{filepath.Join(root, crdDir)},
		ErrorIfCRDPathMissing: true,
	}
	c, err := e.Start()
	if err != nil {
		startErr = fmt.Errorf("start envtest from %s: %w", assets, err)
		// Start can fail after etcd or the API server came up, for instance
		// on a CRD that does not install; stop whatever is running.
		_ = e.Stop()
		return
	}
	env, cfg = e, c
}

// config returns the running API server's client config, starting it on
// first use, or ends the test: a skip without binaries, a failure if they
// are required or would not start.
func config(t testing.TB) *rest.Config {
	t.Helper()
	startOnce.Do(start)
	switch {
	case startErr != nil:
		t.Fatalf("k8stest: %v", startErr)
	case skipReason != "" && os.Getenv(requiredEnv) == "1":
		t.Fatalf("k8stest: %s (%s=1 requires them)", skipReason, requiredEnv)
	case skipReason != "":
		t.Skipf("k8stest: %s", skipReason)
	}
	return cfg
}

// Client returns a production *k8sclient.Client for the test API server.
// envtest authenticates its admin user with a client certificate carried by
// the HTTP client, so the bearer token is left empty: the API server treats
// an empty bearer as no token and authenticates by the certificate.
func Client(t testing.TB) *k8sclient.Client {
	t.Helper()
	c := config(t)
	httpClient, err := rest.HTTPClientFor(c)
	if err != nil {
		t.Fatalf("k8stest: HTTP client for envtest: %v", err)
	}
	// The same per-request bound k8sclient.New gives a client in a pod.
	httpClient.Timeout = 15 * time.Second
	// The config's Host may lack a scheme; this is how client-go resolves it.
	base, _, err := rest.DefaultServerUrlFor(c)
	if err != nil {
		t.Fatalf("k8stest: API server URL: %v", err)
	}
	return k8sclient.NewWithBaseURL(strings.TrimSuffix(base.String(), "/"), "", httpClient)
}

// Namespace creates a namespace for one test and returns its name, so tests
// sharing a binary's API server never see each other's objects. It is deleted
// when the test ends; with no controller manager to finalize it, it stays
// Terminating until the API server stops, which no test observes.
func Namespace(t testing.TB) string {
	t.Helper()
	k8s := Client(t)
	name := fmt.Sprintf("k8stest-%d", nsSeq.Add(1))
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata":   map[string]any{"name": name},
	})
	if err != nil {
		t.Fatalf("k8stest: marshal namespace: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	st, err := k8s.Post(ctx, "/api/v1/namespaces", body)
	if err != nil || st != http.StatusCreated {
		t.Fatalf("k8stest: create namespace %s: HTTP %d, %v", name, st, err)
	}
	t.Cleanup(func() {
		// t.Context() is already cancelled when cleanups run.
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := k8s.Delete(ctx, "/api/v1/namespaces/"+name); err != nil {
			t.Errorf("k8stest: delete namespace %s: %v", name, err)
		}
	})
	return name
}

// ServiceAccountAccess creates the ServiceAccount ns/name and returns what
// a pod running as it is given to reach the API server: the server's https
// base URL, and the paths of files holding the CA that signs its
// certificate and a token the TokenRequest API issued for the account, as
// the kubelet mounts them. The API server authenticates that token as
// system:serviceaccount:<ns>:<name>, so what the account may do is what the
// test grants it with RBAC, and nothing by default.
func ServiceAccountAccess(t testing.TB, ns, name string) (apiServer, caFile, tokenFile string) {
	t.Helper()
	c := config(t)
	base, _, err := rest.DefaultServerUrlFor(c)
	if err != nil {
		t.Fatalf("k8stest: API server URL: %v", err)
	}
	k8s := Client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sa, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": name}})
	if st, err := k8s.Post(ctx, "/api/v1/namespaces/"+ns+"/serviceaccounts", sa); err != nil || st != http.StatusCreated {
		t.Fatalf("k8stest: create ServiceAccount %s/%s: HTTP %d, %v", ns, name, st, err)
	}
	token := requestToken(ctx, t, c, strings.TrimSuffix(base.String(), "/")+"/api/v1/namespaces/"+ns+"/serviceaccounts/"+name+"/token")
	dir := t.TempDir()
	caFile, tokenFile = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	if err := os.WriteFile(caFile, c.CAData, 0o600); err != nil {
		t.Fatalf("k8stest: write CA: %v", err)
	}
	if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
		t.Fatalf("k8stest: write token: %v", err)
	}
	return strings.TrimSuffix(base.String(), "/"), caFile, tokenFile
}

func BoundServiceAccountToken(t testing.TB, ns, saName, podName, podUID, audience string) string {
	t.Helper()
	c := config(t)
	base, _, err := rest.DefaultServerUrlFor(c)
	if err != nil {
		t.Fatalf("k8stest: API server URL: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	httpClient, err := rest.HTTPClientFor(c)
	if err != nil {
		t.Fatalf("k8stest: HTTP client for envtest: %v", err)
	}
	spec := map[string]any{
		"expirationSeconds": 600,
	}
	if audience != "" {
		spec["audiences"] = []string{audience}
	}
	if podName != "" {
		spec["boundObjectRef"] = map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"name":       podName,
			"uid":        podUID,
		}
	}
	body, err := json.Marshal(map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenRequest",
		"spec":       spec,
	})
	if err != nil {
		t.Fatalf("k8stest: marshal token request: %v", err)
	}
	endpoint := strings.TrimSuffix(base.String(), "/") + "/api/v1/namespaces/" + ns + "/serviceaccounts/" + saName + "/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("k8stest: token request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("k8stest: token request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Status struct {
			Token string `json:"token"`
		} `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusCreated || out.Status.Token == "" {
		t.Fatalf("k8stest: bound token request: HTTP %d, %v", resp.StatusCode, err)
	}
	return out.Status.Token
}

// requestToken asks the TokenRequest API at url for a token of an hour, as
// the admin user, and returns it.
func requestToken(ctx context.Context, t testing.TB, c *rest.Config, url string) string {
	t.Helper()
	httpClient, err := rest.HTTPClientFor(c)
	if err != nil {
		t.Fatalf("k8stest: HTTP client for envtest: %v", err)
	}
	body := `{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":3600}}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("k8stest: token request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("k8stest: token request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Status struct {
			Token string `json:"token"`
		} `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusCreated || out.Status.Token == "" {
		t.Fatalf("k8stest: token request: HTTP %d, %v", resp.StatusCode, err)
	}
	return out.Status.Token
}

// assetsDir is where the envtest binaries are: KUBEBUILDER_ASSETS when set,
// otherwise the newest version `make envtest` installed for this platform
// under root/bin/envtest/k8s, or "" when there is none.
func assetsDir(root string) string {
	if dir := os.Getenv("KUBEBUILDER_ASSETS"); dir != "" {
		return dir
	}
	suffix := "-" + runtime.GOOS + "-" + runtime.GOARCH
	dirs, _ := filepath.Glob(filepath.Join(root, "bin", "envtest", "k8s", "*"+suffix))
	type candidate struct {
		dir string
		ver *version.Version
	}
	var found []candidate
	for _, d := range dirs {
		v, err := version.ParseGeneric(strings.TrimSuffix(filepath.Base(d), suffix))
		if err != nil {
			continue
		}
		found = append(found, candidate{d, v})
	}
	if len(found) == 0 {
		return ""
	}
	sort.Slice(found, func(i, j int) bool { return found[i].ver.LessThan(found[j].ver) })
	return found[len(found)-1].dir
}

// repoRoot walks up from the working directory, which `go test` sets to the
// package's own directory, to the directory holding go.mod, so the harness
// finds the CRDs and binaries from a package at any depth.
func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("find repo root: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("find repo root: no go.mod above the working directory")
		}
		dir = parent
	}
}
