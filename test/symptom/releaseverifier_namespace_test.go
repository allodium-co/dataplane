package symptom

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"maps"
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
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const reasonUnmappedNamespace = "unmapped_namespace"

type alwaysPromoteGate struct{}

func (alwaysPromoteGate) Evaluate(
	context.Context,
	releaseverifier.UpdatePolicy,
	releaseverifier.Install,
	release.Manifest,
	release.Digest,
	time.Time,
	time.Time,
) releaseverifier.PolicyGateDecision {
	return releaseverifier.PolicyGateDecision{
		SoakSatisfied: true,
		Approved:      true,
		Cosigned:      true,
	}
}

type recordingFeedServer struct {
	mu       sync.Mutex
	repo     *testReleaseRepo
	srv      *httptest.Server
	requests []string
}

func newRecordingFeedServer(t *testing.T, repo *testReleaseRepo) (*recordingFeedServer, releasetrust.Repository) {
	t.Helper()
	rfs := &recordingFeedServer{repo: repo}
	rfs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		key := strings.TrimPrefix(req.URL.Path, "/")
		rfs.mu.Lock()
		rfs.requests = append(rfs.requests, key)
		data, ok := rfs.repo.files[key]
		rfs.mu.Unlock()
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(rfs.srv.Close)
	httpRepo, err := releasetrust.NewHTTPRepository(rfs.srv.URL, rfs.srv.Client())
	if err != nil {
		t.Fatalf("NewHTTPRepository: %v", err)
	}
	return rfs, httpRepo
}

func (r *recordingFeedServer) resetRequests() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = nil
}

func (r *recordingFeedServer) chartRequests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, p := range r.requests {
		if strings.HasPrefix(p, "charts/") {
			out = append(out, p)
		}
	}
	return out
}

func setupMultiNamespaceVerifierRBAC(t *testing.T, updaterNS string, platformNS ...string) (*k8sclient.Client, string, string, string) {
	t.Helper()
	apiServer, caFile, tokenFile := k8stest.ServiceAccountAccess(t, updaterNS, "release-verifier")
	applyRoleAndBinding(t, updaterNS, "release-verifier-updater", updaterNS, releaseverifier.UpdaterNamespaceRBACRules())
	for _, ns := range platformNS {
		applyRoleAndBinding(t, ns, "release-verifier-readonly", updaterNS, releaseverifier.PlatformReadOnlyRBACRules())
	}
	saClient, err := k8sclient.NewFromFiles(apiServer, tokenFile, caFile)
	if err != nil {
		t.Fatalf("k8sclient.NewFromFiles: %v", err)
	}
	waitReleaseCRDReady(t, saClient, updaterNS)
	return saClient, apiServer, caFile, tokenFile
}

func buildSimpleConfigMapChartTGZ(t *testing.T, chartName, version, cmName string) ([]byte, release.Chart) {
	t.Helper()
	files := map[string]string{
		"Chart.yaml": "apiVersion: v2\nname: " + chartName + "\nversion: " + version + "\n",
		"templates/configmap.yaml": strings.Join([]string{
			"apiVersion: v1",
			"kind: ConfigMap",
			"metadata:",
			"  name: " + cmName,
			"data:",
			"  role: " + chartName,
		}, "\n") + "\n",
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, rel := range slices.Sorted(maps.Keys(files)) {
		content := []byte(files[rel])
		hdr := &tar.Header{
			Name: chartName + "/" + rel,
			Mode: 0o644,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", rel, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("write tar body %s: %v", rel, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	raw := buf.Bytes()
	return raw, release.Chart{
		Name:    chartName,
		Version: version,
		Digest:  release.DigestBytes(raw),
	}
}

func createAllowList(t *testing.T, ns string) {
	t.Helper()
	admin := k8stest.Client(t)
	body, err := json.Marshal(releaseverifier.ImageAllowList{
		APIVersion: releaseverifier.APIVersion,
		Kind:       releaseverifier.ImageAllowListKind,
		Metadata:   releaseverifier.ObjectMeta{Name: releaseverifier.AllowListObjectName, Namespace: ns},
	})
	if err != nil {
		t.Fatalf("marshal ImageAllowList %s: %v", ns, err)
	}
	path := "/apis/" + releaseverifier.APIVersion + "/namespaces/" + ns + "/" + releaseverifier.ImageAllowListResource
	if st, err := admin.Post(timeout(t, 15*time.Second), path, body); err != nil || st != http.StatusCreated {
		t.Fatalf("create ImageAllowList %s: HTTP %d, %v", ns, st, err)
	}
}

func getAllowListSpec(t *testing.T, ns string) releaseverifier.ImageAllowListSpec {
	t.Helper()
	admin := k8stest.Client(t)
	path := "/apis/" + releaseverifier.APIVersion + "/namespaces/" + ns + "/" + releaseverifier.ImageAllowListResource + "/" + releaseverifier.AllowListObjectName
	raw, st, err := admin.Get(timeout(t, 15*time.Second), path)
	if err != nil || st != http.StatusOK {
		t.Fatalf("GET ImageAllowList %s/%s: HTTP %d, %v", ns, releaseverifier.AllowListObjectName, st, err)
	}
	var obj releaseverifier.ImageAllowList
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal ImageAllowList %s/%s: %v", ns, releaseverifier.AllowListObjectName, err)
	}
	return obj.Spec
}

func assertReleaseNotFound(t *testing.T, updaterNS, name string) {
	t.Helper()
	admin := k8stest.Client(t)
	path := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + updaterNS + "/releases/" + name
	_, st, err := admin.Get(timeout(t, 15*time.Second), path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	if st != http.StatusNotFound {
		t.Fatalf("GET %s = HTTP %d, want 404", path, st)
	}
}

func TestReleaseVerifierRefusesUnmappedComponentNamespacesBeforeRenderOrPromotion(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	issuerNS := k8stest.Namespace(t)
	storageNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupMultiNamespaceVerifierRBAC(t, updaterNS, issuerNS, storageNS, computeNS)

	baselineDigest := "sha256:" + strings.Repeat("a", 64)
	createAllowList(t, updaterNS)
	createEnvtestPod(t, computeNS, "agent-baseline-0", "agent", "agent", "ghcr.io/allodium/agent@"+baselineDigest)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	rfs, httpRepo := newRecordingFeedServer(t, repo)

	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot:         repo.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.1.0",
			PlatformNamespaces: []string{issuerNS, storageNS, computeNS},
			Render: releaseverifier.RenderOptions{
				NamespaceMap: map[string]string{
					"issuer":  issuerNS,
					"storage": storageNS,
					"compute": computeNS,
				},
			},
			PolicyGate: alwaysPromoteGate{},
			AllowList:  releaseverifier.NewK8sAllowListStore(saClient, updaterNS, releaseverifier.AllowListObjectName),
			Pods:       releaseverifier.NewK8sPodReader(saClient),
			Now:        func() time.Time { return now },
		},
		httpRepo,
		releaseverifier.NewRepoChartSource(httpRepo, "charts"),
		releaseverifier.NewK8sReleaseStore(saClient, updaterNS),
		releaseverifier.NewK8sClusterReader(saClient),
		releaseverifier.NewK8sEventRecorder(saClient, updaterNS, "verifier-0", func() time.Time { return now }),
		releaseverifier.NewMetrics(),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	refusedCases := []struct {
		version string
		seq     int64
		target  string
		digest  string
	}{
		{"1.2.1", 11, "kube-system", "sha256:" + strings.Repeat("b", 64)},
		{"1.2.2", 12, "allodium-dataplane-compute", "sha256:" + strings.Repeat("c", 64)},
		{"1.2.3", 13, updaterNS, "sha256:" + strings.Repeat("d", 64)},
	}

	baselineKey := releaseverifier.AllowListKey(computeNS, "agent")
	for _, tc := range refusedCases {
		chartRaw, chartMeta := buildSimpleConfigMapChartTGZ(t, "rogue-chart", tc.version, "rogue-cm")
		m := verifierManifest(tc.version, tc.seq, chartMeta)
		m.Components[0].Namespace = tc.target
		m.Components[0].Images = []release.Image{{
			Name:   "trino",
			Digest: release.Digest(tc.digest),
			Origin: release.OriginThirdParty,
		}}

		rfs.mu.Lock()
		repo.files["charts/rogue-chart-"+tc.version+".tgz"] = chartRaw
		repo.publishRelease(m, repo.targetKeys[:2], true)
		rfs.mu.Unlock()
		rfs.resetRequests()

		if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
			t.Fatalf("PollOnce(%s): %v", tc.target, err)
		}

		got := getReleaseFromEnvtest(t, updaterNS, "feed-stable")
		if got.Status.Phase != releaseverifier.PhaseRefused || got.Status.Verified || got.Status.Stale || got.Status.Reason != reasonUnmappedNamespace {
			t.Fatalf("target %q: feed-stable status = %+v, want refused reason=%s", tc.target, got.Status, reasonUnmappedNamespace)
		}
		var sawFailedNSCheck bool
		for _, chk := range got.Status.Checks {
			if chk.Name == "namespaces" && chk.Status == releaseverifier.CheckFailed && chk.Reason == reasonUnmappedNamespace {
				sawFailedNSCheck = true
			}
		}
		if !sawFailedNSCheck {
			t.Errorf("target %q: checks = %+v, want failed namespaces check with reason %s", tc.target, got.Status.Checks, reasonUnmappedNamespace)
		}

		relGot := getReleaseFromEnvtest(t, updaterNS, "release-"+tc.version)
		if relGot.Status.Phase != releaseverifier.PhaseRefused || relGot.Status.Verified || relGot.Status.Reason != reasonUnmappedNamespace {
			t.Errorf("target %q: release-%s = %+v, want Refused/%s and not verified", tc.target, tc.version, relGot.Status, reasonUnmappedNamespace)
		}

		if fetched := rfs.chartRequests(); len(fetched) != 0 {
			t.Errorf("target %q: chart archives fetched for refused release: %v", tc.target, fetched)
		}

		allowSpec := getAllowListSpec(t, updaterNS)
		if !slices.Equal(allowSpec.Components[baselineKey], []string{baselineDigest}) {
			t.Errorf("target %q: allowlist[%s] = %v, want ONLY baseline [%s]", tc.target, baselineKey, allowSpec.Components[baselineKey], baselineDigest)
		}
		for k, digests := range allowSpec.Components {
			for _, rc := range refusedCases {
				if slices.Contains(digests, rc.digest) {
					t.Errorf("target %q: allowlist[%s] contains refused digest %s", tc.target, k, rc.digest)
				}
			}
		}
	}

	issuerChartRaw, issuerChart := buildSimpleConfigMapChartTGZ(t, "issuer-chart", "1.2.4", "issuer-cfg")
	storageChartRaw, storageChart := buildSimpleConfigMapChartTGZ(t, "storage-chart", "1.2.4", "storage-cfg")
	computeChartRaw, computeChart := buildSimpleConfigMapChartTGZ(t, "compute-chart", "1.2.4", "compute-cfg")

	issuerDigest := "sha256:" + strings.Repeat("1", 64)
	storageDigest := "sha256:" + strings.Repeat("2", 64)
	computeDigest := "sha256:" + strings.Repeat("3", 64)

	controlManifest := sampleManifest("1.2.4", 14, 1)
	controlManifest.Disruption = release.DisruptionNone
	controlManifest.Components = []release.Component{
		{
			Name:      "issuer-svc",
			Module:    release.ModuleBase,
			Namespace: "issuer",
			Chart:     &issuerChart,
			Images: []release.Image{{
				Name:   "allodium-issuer",
				Digest: release.Digest(issuerDigest),
				Origin: release.OriginFirstParty,
			}},
		},
		{
			Name:      "storage-svc",
			Module:    release.ModuleBase,
			Namespace: "storage",
			Chart:     &storageChart,
			Images: []release.Image{{
				Name:   "allodium-storage",
				Digest: release.Digest(storageDigest),
				Origin: release.OriginFirstParty,
			}},
		},
		{
			Name:      "agent",
			Module:    release.ModuleBase,
			Namespace: "compute",
			Chart:     &computeChart,
			Images: []release.Image{{
				Name:   "trino",
				Digest: release.Digest(computeDigest),
				Origin: release.OriginThirdParty,
			}},
		},
	}

	rfs.mu.Lock()
	repo.files["charts/issuer-chart-1.2.4.tgz"] = issuerChartRaw
	repo.files["charts/storage-chart-1.2.4.tgz"] = storageChartRaw
	repo.files["charts/compute-chart-1.2.4.tgz"] = computeChartRaw
	repo.publishRelease(controlManifest, repo.targetKeys[:2], true)
	rfs.mu.Unlock()
	rfs.resetRequests()

	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("control PollOnce: %v", err)
	}

	ctrl := getReleaseFromEnvtest(t, updaterNS, "release-1.2.4")
	if ctrl.Status.Phase != releaseverifier.PhaseAvailable || !ctrl.Status.Verified {
		t.Fatalf("control release status = %+v, want Available verified", ctrl.Status)
	}
	var sawPassedNSCheck bool
	for _, chk := range ctrl.Status.Checks {
		if chk.Status != releaseverifier.CheckPassed {
			t.Errorf("control check %s = %s, want passed", chk.Name, chk.Status)
		}
		if chk.Name == "namespaces" {
			sawPassedNSCheck = true
		}
	}
	if !sawPassedNSCheck {
		t.Errorf("control checks = %+v, missing passed namespaces check", ctrl.Status.Checks)
	}

	if ctrl.Status.Diff == nil {
		t.Fatal("control release Status.Diff is nil")
	}
	diffNamespaces := make(map[string]bool)
	for _, obj := range ctrl.Status.Diff.Objects {
		diffNamespaces[obj.Namespace] = true
	}
	for _, wantNS := range []string{issuerNS, storageNS, computeNS} {
		if !diffNamespaces[wantNS] {
			t.Errorf("control diff namespaces = %v, missing %q", diffNamespaces, wantNS)
		}
	}

	allowSpec := getAllowListSpec(t, updaterNS)
	warehouseKey := releaseverifier.AllowListKey(computeNS, "trino-coordinator")
	if !slices.Equal(allowSpec.Components[warehouseKey], []string{computeDigest}) {
		t.Errorf("allowlist[%s] = %v, want [%s]", warehouseKey, allowSpec.Components[warehouseKey], computeDigest)
	}
	if !slices.Equal(allowSpec.Components[baselineKey], []string{baselineDigest}) {
		t.Errorf("allowlist[%s] = %v, want baseline [%s]", baselineKey, allowSpec.Components[baselineKey], baselineDigest)
	}
	for key := range allowSpec.Components {
		if !strings.HasPrefix(key, computeNS+"__") {
			t.Errorf("allowlist[%s] = %v, want promoted digests only in %s", key, allowSpec.Components[key], computeNS)
		}
	}
}

func TestReleaseVerifierRefusesToStartWithIncompleteOrExtendedNamespaceMap(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	issuerNS := k8stest.Namespace(t)
	storageNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	_, apiServer, caFile, tokenFile := setupMultiNamespaceVerifierRBAC(t, updaterNS, issuerNS, storageNS, computeNS)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	chartRaw, chartMeta := buildVerifierChartTGZ(t)
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	repo.publishRelease(verifierManifest("1.2.0", 10, chartMeta), repo.targetKeys[:2], true)

	lfs, _ := newLiveFeedServer(t, repo)
	upsertInstallConfigMap(t, updaterNS, sampleInstallConfig(issuerNS, storageNS, computeNS), true)
	rootPath := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(rootPath, repo.pinnedRoot, 0o600); err != nil {
		t.Fatalf("write root.json: %v", err)
	}

	runOnceWithMap := func(nsMap string) (int, string, string) {
		env := map[string]string{
			"VERIFIER_FEED_URL":       lfs.srv.URL,
			"VERIFIER_PINNED_ROOT":    rootPath,
			"VERIFIER_CHANNEL":        "stable",
			"VERIFIER_NAMESPACE":      updaterNS,
			"VERIFIER_NAMESPACE_MAP":  nsMap,
			"VERIFIER_METRICS_ADDR":   "127.0.0.1:0",
			"VERIFIER_K8S_API_SERVER": apiServer,
			"VERIFIER_K8S_TOKEN_FILE": tokenFile,
			"VERIFIER_K8S_CA_FILE":    caFile,
		}
		var out, errBuf bytes.Buffer
		code := releaseverifier.RunCLIWithIO(
			timeout(t, 15*time.Second),
			[]string{"run", "--once"},
			func(k string) string { return env[k] },
			&out,
			&errBuf,
		)
		return code, out.String(), errBuf.String()
	}

	invalidCases := []struct {
		name  string
		nsMap string
	}{
		{"empty", ""},
		{"incomplete missing storage", "issuer=" + issuerNS + ",compute=" + computeNS},
		{"extended updater role", "issuer=" + issuerNS + ",storage=" + storageNS + ",compute=" + computeNS + ",updater=" + updaterNS},
		{"concrete extra role", "issuer=" + issuerNS + ",storage=" + storageNS + ",compute=" + computeNS + ",allodium-dataplane-compute=" + computeNS},
		{"role mapped to updater namespace", "issuer=" + issuerNS + ",storage=" + storageNS + ",compute=" + updaterNS},
	}

	for _, tc := range invalidCases {
		code, outStr, errStr := runOnceWithMap(tc.nsMap)
		if code == 0 {
			t.Errorf("%s (%q): exited 0 (stdout=%q), want non-zero refusal", tc.name, tc.nsMap, outStr)
		}
		if strings.TrimSpace(errStr) == "" {
			t.Errorf("%s (%q): expected clear error message on stderr, got empty", tc.name, tc.nsMap)
		}
	}

	validMap := "issuer=" + issuerNS + ",storage=" + storageNS + ",compute=" + computeNS
	code, outStr, errStr := runOnceWithMap(validMap)
	if code != 0 || !strings.Contains(outStr, `"phase": "Available"`) {
		t.Fatalf("valid map %q: code=%d stdout=%q stderr=%q", validMap, code, outStr, errStr)
	}
}
