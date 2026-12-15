package symptom

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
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
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"go.yaml.in/yaml/v3"
)

func setupVerifierRBAC(t *testing.T, updaterNS, computeNS string) (*k8sclient.Client, string, string, string) {
	t.Helper()
	apiServer, caFile, tokenFile := k8stest.ServiceAccountAccess(t, updaterNS, "release-verifier")
	applyRoleAndBinding(t, updaterNS, "release-verifier-updater", updaterNS, releaseverifier.UpdaterNamespaceRBACRules())
	applyRoleAndBinding(t, computeNS, "release-verifier-readonly", updaterNS, releaseverifier.PlatformReadOnlyRBACRules())
	saClient, err := k8sclient.NewFromFiles(apiServer, tokenFile, caFile)
	if err != nil {
		t.Fatalf("k8sclient.NewFromFiles: %v", err)
	}
	waitReleaseCRDReady(t, saClient, updaterNS)
	waitImageAllowListCRDReady(t, updaterNS)
	return saClient, apiServer, caFile, tokenFile
}

func waitReleaseCRDReady(t *testing.T, saClient *k8sclient.Client, updaterNS string) {
	t.Helper()
	path := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + updaterNS + "/releases"
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, st, err := saClient.Get(timeout(t, 5*time.Second), path)
		if err == nil && st == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("wait Release CRD ready at %s: HTTP %d, %v", path, st, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitImageAllowListCRDReady(t *testing.T, updaterNS string) {
	t.Helper()
	admin := k8stest.Client(t)
	path := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + updaterNS + "/" + releaseverifier.ImageAllowListResource
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, st, err := admin.Get(timeout(t, 5*time.Second), path)
		if err == nil && st == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("wait ImageAllowList CRD ready at %s: HTTP %d, %v", path, st, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func applyRoleAndBinding(t *testing.T, targetNS, roleName, saNS string, rules []releaseverifier.PolicyRule) {
	t.Helper()
	k8s := k8stest.Client(t)
	ctx := timeout(t, 15*time.Second)

	roleBody, err := json.Marshal(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata":   map[string]any{"name": roleName, "namespace": targetNS},
		"rules":      rules,
	})
	if err != nil {
		t.Fatalf("marshal Role: %v", err)
	}
	if st, err := k8s.Post(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+targetNS+"/roles", roleBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create Role %s/%s: HTTP %d, %v", targetNS, roleName, st, err)
	}

	rbBody, err := json.Marshal(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   map[string]any{"name": roleName, "namespace": targetNS},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "Role",
			"name":     roleName,
		},
		"subjects": []map[string]any{{
			"kind":      "ServiceAccount",
			"name":      "release-verifier",
			"namespace": saNS,
		}},
	})
	if err != nil {
		t.Fatalf("marshal RoleBinding: %v", err)
	}
	if st, err := k8s.Post(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+targetNS+"/rolebindings", rbBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create RoleBinding %s/%s: HTTP %d, %v", targetNS, roleName, st, err)
	}
}

func buildVerifierChartTGZ(t *testing.T) ([]byte, release.Chart) {
	t.Helper()
	const (
		name    = "allodium-dataplane-compute"
		version = "1.2.0"
	)
	files := map[string]string{
		"Chart.yaml": "apiVersion: v2\nname: " + name + "\nversion: " + version + "\n",
		"values.yaml": strings.Join([]string{
			"replicas: 1",
			"imageTag: " + version,
			"mode: prod",
		}, "\n") + "\n",
		"templates/deployment.yaml": strings.Join([]string{
			"apiVersion: apps/v1",
			"kind: Deployment",
			"metadata:",
			"  name: agent-web",
			"  labels:",
			"    app.kubernetes.io/name: agent-web",
			"spec:",
			"  replicas: {{ .Values.replicas }}",
			"  selector:",
			"    matchLabels:",
			"      app.kubernetes.io/name: agent-web",
			"  template:",
			"    metadata:",
			"      labels:",
			"        app.kubernetes.io/name: agent-web",
			"    spec:",
			"      containers:",
			"        - name: agent",
			"          image: ghcr.io/allodium/agent:{{ .Values.imageTag }}",
			"          env:",
			"            - name: LOG_LEVEL",
			"              value: info",
		}, "\n") + "\n",
		"templates/configmap.yaml": strings.Join([]string{
			"apiVersion: v1",
			"kind: ConfigMap",
			"metadata:",
			"  name: agent-config",
			"  labels:",
			"    app.kubernetes.io/name: agent-web",
			"data:",
			"  mode: {{ .Values.mode | quote }}",
			"  channel: stable",
		}, "\n") + "\n",
		"templates/secret.yaml": strings.Join([]string{
			"apiVersion: v1",
			"kind: Secret",
			"metadata:",
			"  name: agent-secret",
			"stringData:",
			"  unused: secret-value",
		}, "\n") + "\n",
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, rel := range slices.Sorted(maps.Keys(files)) {
		content := []byte(files[rel])
		hdr := &tar.Header{
			Name: name + "/" + rel,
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
		Name:    name,
		Version: version,
		Digest:  release.DigestBytes(raw),
	}
}

func verifierManifest(version string, seq int64, chart release.Chart) release.Manifest {
	m := sampleManifest(version, seq, release.KindFeature, 1)
	m.Disruption = release.DisruptionNone
	m.Components[0].Chart = &chart
	m.Steps = []release.Step{{
		Name:           "apply-agent",
		Kind:           release.StepApply,
		Component:      "agent",
		TimeoutSeconds: 120,
	}}
	return m
}

type liveFeedServer struct {
	mu   sync.RWMutex
	repo *testReleaseRepo
	srv  *httptest.Server
}

func newLiveFeedServer(t *testing.T, repo *testReleaseRepo) (*liveFeedServer, releasetrust.Repository) {
	t.Helper()
	lfs := &liveFeedServer{repo: repo}
	lfs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		key := strings.TrimPrefix(req.URL.Path, "/")
		lfs.mu.RLock()
		data, ok := lfs.repo.files[key]
		lfs.mu.RUnlock()
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(lfs.srv.Close)
	httpRepo, err := releasetrust.NewHTTPRepository(lfs.srv.URL, lfs.srv.Client())
	if err != nil {
		t.Fatalf("NewHTTPRepository: %v", err)
	}
	return lfs, httpRepo
}

func getReleaseFromEnvtest(t *testing.T, updaterNS, name string) releaseverifier.Release {
	t.Helper()
	admin := k8stest.Client(t)
	path := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + updaterNS + "/releases/" + name
	raw, st, err := admin.Get(timeout(t, 15*time.Second), path)
	if err != nil || st != http.StatusOK {
		t.Fatalf("GET %s: HTTP %d, %v (%s)", path, st, err, string(raw))
	}
	var rel releaseverifier.Release
	if err := json.Unmarshal(raw, &rel); err != nil {
		t.Fatalf("unmarshal Release %s: %v", name, err)
	}
	return rel
}

func scrapeMetricsText(t *testing.T, m *releaseverifier.Metrics, ready func() bool) string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
	releaseverifier.NewHTTPHandler(m, ready).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", rec.Code)
	}
	return rec.Body.String()
}

func hasNamespaceEvent(t *testing.T, ns, eventType, reason, releaseName string) bool {
	t.Helper()
	admin := k8stest.Client(t)
	raw, st, err := admin.Get(timeout(t, 15*time.Second), "/api/v1/namespaces/"+ns+"/events")
	if err != nil || st != http.StatusOK {
		t.Fatalf("list events: HTTP %d, %v", st, err)
	}
	var list struct {
		Items []struct {
			Type           string `json:"type"`
			Reason         string `json:"reason"`
			InvolvedObject struct {
				Kind string `json:"kind"`
				Name string `json:"name"`
			} `json:"involvedObject"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatalf("decode events: %v", err)
	}
	for _, ev := range list.Items {
		if ev.Type == eventType && ev.Reason == reason && ev.InvolvedObject.Kind == releaseverifier.ReleaseKind && ev.InvolvedObject.Name == releaseName {
			return true
		}
	}
	return false
}

func TestReleaseVerifierReportsVerifiedReleaseWithDiffAndCLI(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, apiServer, caFile, tokenFile := setupVerifierRBAC(t, updaterNS, computeNS)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	chartRaw, chartMeta := buildVerifierChartTGZ(t)
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	repo.publishRelease(verifierManifest("1.2.0", 10, chartMeta), repo.targetKeys[:2], true)

	lfs, httpRepo := newLiveFeedServer(t, repo)
	metrics := releaseverifier.NewMetrics()
	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.1.0",
			Render: releaseverifier.RenderOptions{
				NamespaceMap: fullNamespaceMap(computeNS),
			},
			Now: func() time.Time { return now },
		},
		httpRepo,
		releaseverifier.NewRepoChartSource(httpRepo, "charts"),
		releaseverifier.NewK8sReleaseStore(saClient, updaterNS),
		releaseverifier.NewK8sClusterReader(saClient),
		releaseverifier.NewK8sEventRecorder(saClient, updaterNS, "verifier-0", func() time.Time { return now }),
		metrics,
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}

	got := getReleaseFromEnvtest(t, updaterNS, "release-1.2.0")
	if got.Status.Phase != releaseverifier.PhaseAvailable || !got.Status.Verified || got.Status.Stale {
		t.Fatalf("status = %+v, want Available verified non-stale", got.Status)
	}
	if got.Status.Version != "1.2.0" || got.Status.Sequence != 10 || got.Status.FirstVerifiedAt == "" {
		t.Fatalf("identity/timestamps = %+v", got.Status)
	}
	if got.Status.Requirements == nil || !got.Status.Requirements.Met {
		t.Fatalf("requirements = %+v, want met=true", got.Status.Requirements)
	}
	if got.Status.Plan == nil || len(got.Status.Plan.Steps) != 1 {
		t.Fatalf("plan = %+v, want 1 step", got.Status.Plan)
	}
	for _, chk := range got.Status.Checks {
		if chk.Status != releaseverifier.CheckPassed {
			t.Errorf("check %s = %s, want passed", chk.Name, chk.Status)
		}
	}
	if got.Status.Diff == nil || got.Status.Diff.RenderedCount != 2 || got.Status.Diff.CreatedCount != 2 {
		t.Fatalf("diff = %+v, want rendered=2 created=2", got.Status.Diff)
	}
	if !hasNamespaceEvent(t, updaterNS, "Normal", "ReleaseVerified", "release-1.2.0") {
		t.Error("expected Normal/ReleaseVerified event referencing release-1.2.0")
	}

	metricsText := scrapeMetricsText(t, metrics, v.Ready)
	for _, want := range []string{
		"allodium_release_verifier_newest_verified_sequence 10",
		"allodium_release_verifier_feed_stale 0",
	} {
		if !strings.Contains(metricsText, want) {
			t.Errorf("/metrics missing %q", want)
		}
	}

	rootPath := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(rootPath, repo.pinnedRoot, 0o600); err != nil {
		t.Fatal(err)
	}
	noEnv := func(string) string { return "" }

	var out, errBuf bytes.Buffer
	if code := releaseverifier.RunCLIWithIO(timeout(t, 15*time.Second), []string{
		"verify", "--feed-url", lfs.srv.URL, "--pinned-root", rootPath, "--channel", "stable",
	}, noEnv, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "version=1.2.0") {
		t.Fatalf("CLI verify code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := releaseverifier.RunCLIWithIO(timeout(t, 15*time.Second), []string{
		"render", "--feed-url", lfs.srv.URL, "--pinned-root", rootPath, "--namespace-map", "issuer=tenant-issuer,storage=tenant-storage,compute=" + computeNS,
	}, noEnv, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "kind: Deployment") || !strings.Contains(out.String(), "namespace: "+computeNS) {
		t.Fatalf("CLI render code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	upsertInstallConfigMap(t, updaterNS, sampleInstallConfig("tenant-issuer", "tenant-storage", computeNS), true)

	out.Reset()
	errBuf.Reset()
	if code := releaseverifier.RunCLIWithIO(timeout(t, 15*time.Second), []string{
		"diff",
		"--feed-url", lfs.srv.URL,
		"--pinned-root", rootPath,
		"--namespace", updaterNS,
		"--namespace-map", "issuer=tenant-issuer,storage=tenant-storage,compute=" + computeNS,
		"--k8s-api-server", apiServer,
		"--k8s-token-file", tokenFile,
		"--k8s-ca-file", caFile,
	}, noEnv, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "rendered=2 created=2") {
		t.Fatalf("CLI diff code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := releaseverifier.RunCLIWithIO(timeout(t, 15*time.Second), []string{
		"status",
		"--namespace", updaterNS,
		"--k8s-api-server", apiServer,
		"--k8s-token-file", tokenFile,
		"--k8s-ca-file", caFile,
	}, noEnv, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "release-1.2.0") || !strings.Contains(out.String(), "Available") {
		t.Fatalf("CLI status code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestReleaseVerifierRefusesInvalidAndStaleReleasesWithReasons(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)

	baseTime := time.Now().UTC().Truncate(time.Second)
	store := releaseverifier.NewK8sReleaseStore(saClient, updaterNS)
	cluster := releaseverifier.NewK8sClusterReader(saClient)
	events := releaseverifier.NewK8sEventRecorder(saClient, updaterNS, "verifier-0", func() time.Time { return baseTime })

	baseRepo := newTestReleaseRepo(t, baseTime)
	chartRaw, chartMeta := buildVerifierChartTGZ(t)
	baseRepo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	baseRepo.publishRelease(verifierManifest("1.2.0", 10, chartMeta), baseRepo.targetKeys[:2], true)

	_, baseHTTPRepo := newLiveFeedServer(t, baseRepo)
	baseVerifier, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot: baseRepo.pinnedRoot,
			Channel:    release.ChannelStable,
			Render:     releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)},
			Now:        func() time.Time { return baseTime },
		},
		baseHTTPRepo,
		releaseverifier.NewRepoChartSource(baseHTTPRepo, "charts"),
		store,
		cluster,
		events,
		releaseverifier.NewMetrics(),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := baseVerifier.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("initial PollOnce: %v", err)
	}

	pollBadFeed := func(t *testing.T, repo *testReleaseRepo, nowFn func() time.Time) (releaseverifier.Release, *releaseverifier.Metrics) {
		t.Helper()
		_, hRepo := newLiveFeedServer(t, repo)
		m := releaseverifier.NewMetrics()
		v, err := releaseverifier.NewVerifier(
			releaseverifier.Config{
				PinnedRoot: repo.pinnedRoot,
				Channel:    release.ChannelStable,
				Render:     releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)},
				Now:        nowFn,
			},
			hRepo,
			releaseverifier.NewRepoChartSource(hRepo, "charts"),
			store,
			cluster,
			releaseverifier.NewK8sEventRecorder(saClient, updaterNS, "verifier-0", nowFn),
			m,
		)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}
		if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		return getReleaseFromEnvtest(t, updaterNS, "feed-stable"), m
	}

	singleSigRepo := newTestReleaseRepo(t, baseTime)
	singleSigRepo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	singleSigRepo.publishRelease(verifierManifest("1.2.1", 11, chartMeta), singleSigRepo.targetKeys[:1], true)
	got, _ := pollBadFeed(t, singleSigRepo, func() time.Time { return baseTime })
	if got.Status.Phase != releaseverifier.PhaseRefused || got.Status.Verified || got.Status.Stale || got.Status.Reason != string(releasetrust.ReasonInsufficientSignatures) {
		t.Errorf("single-sig status = %+v", got.Status)
	}

	tamperedManifestRepo := newTestReleaseRepo(t, baseTime)
	tamperedManifestRepo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	tgt := tamperedManifestRepo.publishRelease(verifierManifest("1.2.1", 11, chartMeta), tamperedManifestRepo.targetKeys[:2], true)
	idx := strings.LastIndex(tgt.Path, "/")
	hashedPath := "targets/" + tgt.Path[:idx+1] + tgt.Hashes[release.HashSHA256] + "." + tgt.Path[idx+1:]
	tamperedManifestRepo.files[hashedPath] = append(append([]byte(nil), tamperedManifestRepo.files[hashedPath]...), ' ')
	got, _ = pollBadFeed(t, tamperedManifestRepo, func() time.Time { return baseTime })
	if got.Status.Phase != releaseverifier.PhaseRefused || got.Status.Stale || got.Status.Reason != string(releasetrust.ReasonTampered) {
		t.Errorf("tampered manifest status = %+v", got.Status)
	}

	tamperedChartRepo := newTestReleaseRepo(t, baseTime)
	alteredChart := append([]byte(nil), chartRaw...)
	alteredChart[len(alteredChart)-1] ^= 0xff
	tamperedChartRepo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = alteredChart
	tamperedChartRepo.publishRelease(verifierManifest("1.2.1", 11, chartMeta), tamperedChartRepo.targetKeys[:2], true)
	got, _ = pollBadFeed(t, tamperedChartRepo, func() time.Time { return baseTime })
	if got.Status.Phase != releaseverifier.PhaseRefused || got.Status.Stale || got.Status.Reason != string(releasetrust.ReasonTampered) {
		t.Errorf("tampered chart status = %+v", got.Status)
	}

	rollbackRepo := baseRepo.clone()
	clear(rollbackRepo.targets)
	rollbackRepo.publishRelease(verifierManifest("1.1.9", 9, chartMeta), rollbackRepo.targetKeys[:2], true)
	got, _ = pollBadFeed(t, rollbackRepo, func() time.Time { return baseTime })
	if got.Status.Phase != releaseverifier.PhaseRefused || got.Status.Stale || got.Status.Reason != string(releasetrust.ReasonRollback) {
		t.Errorf("rollback status = %+v", got.Status)
	}

	heldRepo := newTestReleaseRepo(t, baseTime)
	heldRepo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	heldTgt := heldRepo.publishRelease(verifierManifest("1.2.1", 11, chartMeta), heldRepo.targetKeys[:2], true)
	holdObj := releasetrust.Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   heldTgt.Digest(),
		Reason:   "halt rollout",
		IssuedAt: baseTime.Add(-time.Hour).Format(time.RFC3339),
		Expires:  baseTime.Add(24 * time.Hour).Format(time.RFC3339),
	}
	holdRaw, err := releasetrust.SignHold(holdObj, heldRepo.targetKeys[0].signer)
	if err != nil {
		t.Fatalf("SignHold: %v", err)
	}
	holdPath, err := releasetrust.HoldPath(heldTgt.Digest())
	if err != nil {
		t.Fatalf("HoldPath: %v", err)
	}
	heldRepo.files[holdPath] = holdRaw
	got, _ = pollBadFeed(t, heldRepo, func() time.Time { return baseTime })
	if got.Status.Phase != releaseverifier.PhaseRefused || got.Status.Stale || got.Status.Reason != string(releasetrust.ReasonHeld) || got.Status.Hold == nil || got.Status.Hold.Reason != "halt rollout" {
		t.Errorf("held status = %+v", got.Status)
	}

	expiredTime := baseTime.Add(10 * 24 * time.Hour)
	staleGot, staleMetrics := pollBadFeed(t, baseRepo, func() time.Time { return expiredTime })
	if staleGot.Status.Phase != releaseverifier.PhaseStale || staleGot.Status.Verified || !staleGot.Status.Stale || staleGot.Status.Reason != string(releasetrust.ReasonStale) || staleGot.Status.Reason == string(releasetrust.ReasonTampered) {
		t.Errorf("stale status = %+v", staleGot.Status)
	}
	if staleGot.Status.Hold != nil {
		t.Errorf("stale status retained prior hold metadata: %+v", staleGot.Status.Hold)
	}
	if !strings.Contains(scrapeMetricsText(t, staleMetrics, nil), "allodium_release_verifier_feed_stale 1") {
		t.Error("expected allodium_release_verifier_feed_stale 1")
	}
	if !hasNamespaceEvent(t, updaterNS, "Warning", "FeedStale", "feed-stable") {
		t.Error("expected Warning/FeedStale event referencing feed-stable")
	}

	preserved := getReleaseFromEnvtest(t, updaterNS, "release-1.2.0")
	if preserved.Status.Phase != releaseverifier.PhaseAvailable || !preserved.Status.Verified || preserved.Status.Version != "1.2.0" {
		t.Errorf("prior verified release-1.2.0 was overwritten: %+v", preserved.Status)
	}
}

func TestReleaseVerifierReportsHelmAdoptionAndHandEditDrift(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)
	admin := k8stest.Client(t)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	chartRaw, chartMeta := buildVerifierChartTGZ(t)
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	repo.publishRelease(verifierManifest("1.2.0", 10, chartMeta), repo.targetKeys[:2], true)

	deployBody, _ := json.Marshal(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "agent-web",
			"namespace": computeNS,
			"labels": map[string]any{
				"app.kubernetes.io/name":       "agent-web",
				"app.kubernetes.io/managed-by": "Helm",
			},
			"annotations": map[string]any{
				"meta.helm.sh/release-name":      "pl-compute",
				"meta.helm.sh/release-namespace": computeNS,
			},
		},
		"spec": map[string]any{
			"replicas": 1,
			"selector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "agent-web"}},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"app.kubernetes.io/name": "agent-web"}},
				"spec": map[string]any{
					"containers": []map[string]any{{
						"name":  "agent",
						"image": "ghcr.io/allodium/agent:1.2.0",
						"env":   []map[string]any{{"name": "LOG_LEVEL", "value": "info"}},
					}},
				},
			},
		},
	})
	if st, err := admin.Post(timeout(t, 15*time.Second), "/apis/apps/v1/namespaces/"+computeNS+"/deployments", deployBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create live Deployment: HTTP %d, %v", st, err)
	}

	cmBody, _ := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      "agent-config",
			"namespace": computeNS,
			"labels": map[string]any{
				"app.kubernetes.io/name":       "agent-web",
				"app.kubernetes.io/managed-by": "Helm",
			},
			"annotations": map[string]any{
				"meta.helm.sh/release-name":      "pl-compute",
				"meta.helm.sh/release-namespace": computeNS,
			},
		},
		"data": map[string]any{"mode": "prod", "channel": "stable"},
	})
	if st, err := admin.Post(timeout(t, 15*time.Second), "/api/v1/namespaces/"+computeNS+"/configmaps", cmBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create live ConfigMap: HTTP %d, %v", st, err)
	}

	currentTime := now
	_, httpRepo := newLiveFeedServer(t, repo)
	metrics := releaseverifier.NewMetrics()
	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Render:     releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)},
			Now:        func() time.Time { return currentTime },
		},
		httpRepo,
		releaseverifier.NewRepoChartSource(httpRepo, "charts"),
		releaseverifier.NewK8sReleaseStore(saClient, updaterNS),
		releaseverifier.NewK8sClusterReader(saClient),
		releaseverifier.NewK8sEventRecorder(saClient, updaterNS, "verifier-0", func() time.Time { return currentTime }),
		metrics,
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("first PollOnce: %v", err)
	}
	first := getReleaseFromEnvtest(t, updaterNS, "release-1.2.0")
	if first.Status.Diff == nil || first.Status.Diff.AdoptableCount != 2 || first.Status.Diff.DriftedCount != 0 {
		t.Fatalf("first diff = %+v, want adoptable=2 drifted=0", first.Status.Diff)
	}
	if first.Status.Drift == nil || first.Status.Drift.Drifted {
		t.Fatalf("first drift = %+v, want drifted=false", first.Status.Drift)
	}
	for _, obj := range first.Status.Diff.Objects {
		if obj.Action != releaseverifier.DiffActionUnchanged || obj.Adoption != releaseverifier.AdoptionAdoptable || obj.HelmRelease != "pl-compute" {
			t.Errorf("adoptable object = %+v", obj)
		}
	}
	firstVerifiedAt := first.Status.FirstVerifiedAt
	if firstVerifiedAt == "" {
		t.Fatal("firstVerifiedAt must be set")
	}

	if err := admin.Patch(timeout(t, 15*time.Second), "/apis/apps/v1/namespaces/"+computeNS+"/deployments/agent-web", []byte(`{"spec":{"replicas":3}}`)); err != nil {
		t.Fatalf("patch Deployment: %v", err)
	}
	if err := admin.Patch(timeout(t, 15*time.Second), "/api/v1/namespaces/"+computeNS+"/configmaps/agent-config", []byte(`{"data":{"mode":"hotfix"}}`)); err != nil {
		t.Fatalf("patch ConfigMap: %v", err)
	}

	currentTime = now.Add(5 * time.Minute)
	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("second PollOnce: %v", err)
	}
	second := getReleaseFromEnvtest(t, updaterNS, "release-1.2.0")
	if second.Status.Diff == nil || second.Status.Diff.DriftedCount != 2 {
		t.Fatalf("second diff = %+v, want drifted=2", second.Status.Diff)
	}
	if second.Status.Drift == nil || !second.Status.Drift.Drifted || second.Status.Drift.DriftedCount != 2 {
		t.Fatalf("second drift = %+v, want drifted=true count=2", second.Status.Drift)
	}
	if second.Status.FirstVerifiedAt != firstVerifiedAt {
		t.Errorf("firstVerifiedAt changed from %q to %q", firstVerifiedAt, second.Status.FirstVerifiedAt)
	}

	var seenReplicas, seenDataMode bool
	for _, obj := range second.Status.Drift.Objects {
		if obj.Action != releaseverifier.DiffActionUpdate || obj.Adoption != releaseverifier.AdoptionDrifted {
			t.Errorf("drifted object = %+v", obj)
		}
		for _, ch := range obj.Changes {
			if obj.Kind == "Deployment" && ch.Path == "spec.replicas" {
				seenReplicas = true
			}
			if obj.Kind == "ConfigMap" && ch.Path == "data.mode" {
				seenDataMode = true
			}
		}
	}
	if !seenReplicas || !seenDataMode {
		t.Errorf("missing expected field diffs: replicas=%v data.mode=%v (drift=%+v)", seenReplicas, seenDataMode, second.Status.Drift)
	}
	if !hasNamespaceEvent(t, updaterNS, "Warning", "ReleaseDrifted", "release-1.2.0") {
		t.Error("expected Warning/ReleaseDrifted event referencing release-1.2.0")
	}
	if !strings.Contains(scrapeMetricsText(t, metrics, v.Ready), "allodium_release_verifier_drifted_objects 2") {
		t.Error("expected allodium_release_verifier_drifted_objects 2")
	}

	if err := admin.Patch(timeout(t, 15*time.Second), "/apis/apps/v1/namespaces/"+computeNS+"/deployments/agent-web", []byte(`{"spec":{"replicas":1}}`)); err != nil {
		t.Fatalf("remediate Deployment: %v", err)
	}
	if err := admin.Patch(timeout(t, 15*time.Second), "/api/v1/namespaces/"+computeNS+"/configmaps/agent-config", []byte(`{"data":{"mode":"prod"}}`)); err != nil {
		t.Fatalf("remediate ConfigMap: %v", err)
	}
	currentTime = now.Add(10 * time.Minute)
	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("third PollOnce: %v", err)
	}
	remediated := getReleaseFromEnvtest(t, updaterNS, "release-1.2.0")
	if remediated.Status.Drift == nil || remediated.Status.Drift.Drifted || remediated.Status.Drift.DriftedCount != 0 || len(remediated.Status.Drift.Objects) != 0 {
		t.Fatalf("remediated drift retained stale objects: %+v", remediated.Status.Drift)
	}
}

func TestReleaseVerifierCannotCreateWorkloadsOrReadSecrets(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)
	admin := k8stest.Client(t)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	chartRaw, chartMeta := buildVerifierChartTGZ(t)
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	repo.publishRelease(verifierManifest("1.2.0", 10, chartMeta), repo.targetKeys[:2], true)

	_, httpRepo := newLiveFeedServer(t, repo)
	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Render:     releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)},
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
	if rel, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil || rel.Status.Phase != releaseverifier.PhaseAvailable {
		t.Fatalf("control PollOnce = %+v, %v", rel.Status, err)
	}

	deployPayload, _ := json.Marshal(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "probe-deploy"},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": map[string]any{"app": "probe"}},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"app": "probe"}},
				"spec": map[string]any{
					"containers": []map[string]any{{"name": "c", "image": "busybox"}},
				},
			},
		},
	})
	if st, err := admin.Post(timeout(t, 15*time.Second), "/apis/apps/v1/namespaces/"+computeNS+"/deployments", deployPayload); err != nil || st != http.StatusCreated {
		t.Fatalf("seed target Deployment: HTTP %d, %v", st, err)
	}

	ctx := timeout(t, 15*time.Second)
	if st, err := saClient.Post(ctx, "/apis/apps/v1/namespaces/"+computeNS+"/deployments", deployPayload); err != nil || st != http.StatusForbidden {
		t.Errorf("POST Deployment in computeNS = HTTP %d, err %v; want 403", st, err)
	}
	if st, err := saClient.Post(ctx, "/apis/apps/v1/namespaces/"+updaterNS+"/deployments", deployPayload); err != nil || st != http.StatusForbidden {
		t.Errorf("POST Deployment in updaterNS = HTTP %d, err %v; want 403", st, err)
	}
	if err := saClient.Patch(ctx, "/apis/apps/v1/namespaces/"+computeNS+"/deployments/probe-deploy", []byte(`{"spec":{"replicas":2}}`)); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("PATCH Deployment in computeNS = %v; want 403 error", err)
	}
	if _, st, err := saClient.Get(ctx, "/api/v1/namespaces/"+computeNS+"/secrets"); err != nil || st != http.StatusForbidden {
		t.Errorf("GET Secrets in computeNS = HTTP %d, err %v; want 403", st, err)
	}
	if _, st, err := saClient.Get(ctx, "/api/v1/namespaces/"+updaterNS+"/secrets"); err != nil || st != http.StatusForbidden {
		t.Errorf("GET Secrets in updaterNS = HTTP %d, err %v; want 403", st, err)
	}
}

func createEnvtestConfigMap(t *testing.T, ns, name string, data map[string]string) {
	t.Helper()
	admin := k8stest.Client(t)
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": name, "namespace": ns},
		"data":       data,
	})
	if err != nil {
		t.Fatalf("marshal ConfigMap %s/%s: %v", ns, name, err)
	}
	if st, err := admin.Post(timeout(t, 15*time.Second), "/api/v1/namespaces/"+ns+"/configmaps", body); err != nil || st != http.StatusCreated {
		t.Fatalf("create ConfigMap %s/%s: HTTP %d, %v", ns, name, st, err)
	}
}

func createEnvtestImageAllowList(t *testing.T, ns, name string, spec releaseverifier.ImageAllowListSpec) {
	t.Helper()
	admin := k8stest.Client(t)
	body, err := json.Marshal(releaseverifier.ImageAllowList{
		APIVersion: releaseverifier.APIVersion,
		Kind:       releaseverifier.ImageAllowListKind,
		Metadata:   releaseverifier.ObjectMeta{Name: name, Namespace: ns},
		Spec:       spec,
	})
	if err != nil {
		t.Fatalf("marshal ImageAllowList %s/%s: %v", ns, name, err)
	}
	path := "/apis/" + releaseverifier.APIVersion + "/namespaces/" + ns + "/" + releaseverifier.ImageAllowListResource
	if st, err := admin.Post(timeout(t, 15*time.Second), path, body); err != nil || st != http.StatusCreated {
		t.Fatalf("create ImageAllowList %s/%s: HTTP %d, %v", ns, name, st, err)
	}
}

func getEnvtestImageAllowListSpec(t *testing.T, ns, name string) releaseverifier.ImageAllowListSpec {
	t.Helper()
	admin := k8stest.Client(t)
	path := "/apis/" + releaseverifier.APIVersion + "/namespaces/" + ns + "/" + releaseverifier.ImageAllowListResource + "/" + name
	raw, st, err := admin.Get(timeout(t, 15*time.Second), path)
	if err != nil || st != http.StatusOK {
		t.Fatalf("GET ImageAllowList %s/%s: HTTP %d, %v", ns, name, st, err)
	}
	var obj releaseverifier.ImageAllowList
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal ImageAllowList %s/%s: %v", ns, name, err)
	}
	return obj.Spec
}

func createEnvtestPod(t *testing.T, ns, name, component, containerName, image string) {
	t.Helper()
	admin := k8stest.Client(t)
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      name,
			"namespace": ns,
			"labels":    map[string]string{"app.kubernetes.io/component": component},
		},
		"spec": map[string]any{
			"containers": []map[string]any{{
				"name":  containerName,
				"image": image,
			}},
		},
	})
	if err != nil {
		t.Fatalf("marshal Pod %s/%s: %v", ns, name, err)
	}
	if st, err := admin.Post(timeout(t, 15*time.Second), "/api/v1/namespaces/"+ns+"/pods", body); err != nil || st != http.StatusCreated {
		t.Fatalf("create Pod %s/%s: HTTP %d, %v", ns, name, st, err)
	}
}

func TestReleaseVerifierAllowListPodDriftAndLeastPrivilegeRBAC(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)

	baselineDigest := "sha256:" + strings.Repeat("a", 64)
	newerDigest := "sha256:" + strings.Repeat("b", 64)
	rogueDigest := "sha256:" + strings.Repeat("c", 64)

	createEnvtestImageAllowList(t, updaterNS, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{})
	createEnvtestConfigMap(t, updaterNS, "updater-pinned-root", map[string]string{"root.json": "{}"})
	createEnvtestPod(t, computeNS, "agent-baseline-0", "agent", "agent", "ghcr.io/allodium/agent@"+baselineDigest)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	chartRaw, chartMeta := buildVerifierChartTGZ(t)
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	newerManifest := verifierManifest("1.2.0", 10, chartMeta)
	newerManifest.Components[0].Images = []release.Image{{
		Name:   "trino",
		Digest: release.Digest(newerDigest),
		Origin: release.OriginThirdParty,
	}}
	repo.publishRelease(newerManifest, repo.targetKeys[:2], true)

	_, httpRepo := newLiveFeedServer(t, repo)
	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot:         repo.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.1.0",
			PlatformNamespaces: []string{computeNS},
			Render:             releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)},
			AllowList:          releaseverifier.NewK8sAllowListStore(saClient, updaterNS, releaseverifier.AllowListObjectName),
			Pods:               releaseverifier.NewK8sPodReader(saClient),
			Now:                func() time.Time { return now },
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

	rel1, err := v.PollOnce(timeout(t, 15*time.Second))
	if err != nil || rel1.Status.Phase != releaseverifier.PhaseAvailable {
		t.Fatalf("first PollOnce = (%+v, %v), want Available", rel1.Status, err)
	}

	key := releaseverifier.AllowListKey(computeNS, "agent")
	spec1 := getEnvtestImageAllowListSpec(t, updaterNS, releaseverifier.AllowListObjectName)
	if !slices.Equal(spec1.Components[key], []string{baselineDigest}) {
		t.Fatalf("allowlist.spec.components[%s] = %v, want ONLY baseline digest %q (newer feed digest %q must not be promoted in U1)", key, spec1.Components[key], baselineDigest, newerDigest)
	}
	if promoted, listed := spec1.Components[releaseverifier.AllowListKey(computeNS, "trino-coordinator")]; listed {
		t.Fatalf("allowlist lists %v for warehouses, want nothing from an unpromoted release", promoted)
	}
	if spec1.BaselineVersion != "1.1.0" {
		t.Fatalf("allowlist.spec.baselineVersion = %q, want 1.1.0", spec1.BaselineVersion)
	}

	cur1 := getReleaseFromEnvtest(t, updaterNS, releaseverifier.CurrentReleaseObjectName)
	if cur1.Status.Phase != releaseverifier.PhaseCurrent || cur1.Status.Verified || cur1.Status.Version != "1.1.0" {
		t.Fatalf("Release/current before rogue pod = %+v", cur1.Status)
	}
	if cur1.Status.Drift == nil || cur1.Status.Drift.Drifted || cur1.Status.Drift.DriftedCount != 0 {
		t.Fatalf("Release/current drift before rogue pod = %+v, want driftedCount=0", cur1.Status.Drift)
	}

	createEnvtestPod(t, computeNS, "agent-rogue-0", "agent", "agent", "ghcr.io/allodium/evil@"+rogueDigest)

	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("second PollOnce: %v", err)
	}

	spec2 := getEnvtestImageAllowListSpec(t, updaterNS, releaseverifier.AllowListObjectName)
	if !slices.Equal(spec2.Components[key], []string{baselineDigest}) {
		t.Fatalf("allowlist.spec.components[%s] after rogue pod = %v, want ONLY baseline digest %q", key, spec2.Components[key], baselineDigest)
	}

	cur2 := getReleaseFromEnvtest(t, updaterNS, releaseverifier.CurrentReleaseObjectName)
	if cur2.Status.Drift == nil || !cur2.Status.Drift.Drifted || cur2.Status.Drift.DriftedCount != 1 || len(cur2.Status.Drift.Objects) != 1 {
		t.Fatalf("Release/current drift after rogue pod = %+v, want driftedCount=1", cur2.Status.Drift)
	}
	driftedObj := cur2.Status.Drift.Objects[0]
	if driftedObj.Kind != "Pod" || driftedObj.Namespace != computeNS || driftedObj.Name != "agent-rogue-0" || len(driftedObj.Changes) != 1 || driftedObj.Changes[0].Path != "spec.containers[name=agent].image" {
		t.Fatalf("unexpected drifted pod entry: %+v", driftedObj)
	}
	if !hasNamespaceEvent(t, updaterNS, "Warning", "ReleaseDrifted", releaseverifier.CurrentReleaseObjectName) {
		t.Error("expected Warning/ReleaseDrifted event referencing current")
	}

	ctx := timeout(t, 15*time.Second)
	if _, st, err := saClient.Get(ctx, "/api/v1/namespaces/"+computeNS+"/secrets"); err != nil || st != http.StatusForbidden {
		t.Errorf("GET Secrets in computeNS = HTTP %d, err %v; want 403", st, err)
	}
	if _, st, err := saClient.Get(ctx, "/api/v1/namespaces/"+updaterNS+"/secrets"); err != nil || st != http.StatusForbidden {
		t.Errorf("GET Secrets in updaterNS = HTTP %d, err %v; want 403", st, err)
	}
	deployPayload, _ := json.Marshal(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "blocked-deploy"},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": map[string]any{"app": "blocked"}},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"app": "blocked"}},
				"spec":     map[string]any{"containers": []map[string]any{{"name": "c", "image": "busybox"}}},
			},
		},
	})
	if st, err := saClient.Post(ctx, "/apis/apps/v1/namespaces/"+computeNS+"/deployments", deployPayload); err != nil || st != http.StatusForbidden {
		t.Errorf("POST Deployment in computeNS = HTTP %d, err %v; want 403", st, err)
	}
	pinnedRootPayload, _ := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "updater-pinned-root", "namespace": updaterNS},
		"data":       map[string]string{"root.json": "tampered"},
	})
	if st, err := saClient.Put(ctx, "/api/v1/namespaces/"+updaterNS+"/configmaps/updater-pinned-root", pinnedRootPayload); err != nil || st != http.StatusForbidden {
		t.Errorf("PUT updater-pinned-root ConfigMap = HTTP %d, err %v; want 403", st, err)
	}
	if err := saClient.Patch(ctx, "/api/v1/namespaces/"+updaterNS+"/configmaps/updater-pinned-root", []byte(`{"data":{"root.json":"tampered"}}`)); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("PATCH updater-pinned-root ConfigMap = %v; want 403 error", err)
	}

	cmAllowListPath := "/api/v1/namespaces/" + updaterNS + "/configmaps/" + releaseverifier.AllowListObjectName
	if _, st, err := saClient.Get(ctx, cmAllowListPath); err != nil || st != http.StatusForbidden {
		t.Errorf("GET %s = HTTP %d, err %v; want 403", cmAllowListPath, st, err)
	}
	cmAllowListPayload, _ := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": releaseverifier.AllowListObjectName, "namespace": updaterNS},
		"data":       map[string]string{},
	})
	if st, err := saClient.Put(ctx, cmAllowListPath, cmAllowListPayload); err != nil || st != http.StatusForbidden {
		t.Errorf("PUT %s = HTTP %d, err %v; want 403", cmAllowListPath, st, err)
	}

	ialBasePath := "/apis/" + releaseverifier.APIVersion + "/namespaces/" + updaterNS + "/" + releaseverifier.ImageAllowListResource
	otherAllowListPayload, _ := json.Marshal(releaseverifier.ImageAllowList{
		APIVersion: releaseverifier.APIVersion,
		Kind:       releaseverifier.ImageAllowListKind,
		Metadata:   releaseverifier.ObjectMeta{Name: "other-allowlist", Namespace: updaterNS},
	})
	if st, err := saClient.Post(ctx, ialBasePath, otherAllowListPayload); err != nil || st != http.StatusForbidden {
		t.Errorf("POST %s = HTTP %d, err %v; want 403", ialBasePath, st, err)
	}
	if err := saClient.Delete(ctx, ialBasePath+"/"+releaseverifier.AllowListObjectName); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("DELETE %s/%s = %v; want 403 error", ialBasePath, releaseverifier.AllowListObjectName, err)
	}
	if _, st, err := saClient.Get(ctx, ialBasePath+"/other-allowlist"); err != nil || st != http.StatusForbidden {
		t.Errorf("GET %s/other-allowlist = HTTP %d, err %v; want 403", ialBasePath, st, err)
	}
	if st, err := saClient.Put(ctx, ialBasePath+"/other-allowlist", otherAllowListPayload); err != nil || st != http.StatusForbidden {
		t.Errorf("PUT %s/other-allowlist = HTTP %d, err %v; want 403", ialBasePath, st, err)
	}
}

func newTokenHTTPClient(t *testing.T, caFile, tokenFile string) (*http.Client, string) {
	t.Helper()
	caBytes, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatalf("read CA file: %v", err)
	}
	tokenBytes, err := os.ReadFile(tokenFile)
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		t.Fatal("append CA cert to pool failed")
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}, strings.TrimSpace(string(tokenBytes))
}

func grantPodCreateAccess(t *testing.T, ns, saName string) (*http.Client, string, string) {
	t.Helper()
	apiServer, caFile, tokenFile := k8stest.ServiceAccountAccess(t, ns, saName)
	admin := k8stest.Client(t)
	ctx := timeout(t, 15*time.Second)

	roleName := saName + "-role"
	roleBody, err := json.Marshal(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata":   map[string]any{"name": roleName, "namespace": ns},
		"rules": []map[string]any{{
			"apiGroups": []string{""},
			"resources": []string{"pods"},
			"verbs":     []string{"create", "get", "list"},
		}},
	})
	if err != nil {
		t.Fatalf("marshal pod-creator Role: %v", err)
	}
	if st, err := admin.Post(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+ns+"/roles", roleBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create pod-creator Role: HTTP %d, %v", st, err)
	}

	rbBody, err := json.Marshal(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   map[string]any{"name": roleName, "namespace": ns},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "Role",
			"name":     roleName,
		},
		"subjects": []map[string]any{{
			"kind":      "ServiceAccount",
			"name":      saName,
			"namespace": ns,
		}},
	})
	if err != nil {
		t.Fatalf("marshal pod-creator RoleBinding: %v", err)
	}
	if st, err := admin.Post(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+ns+"/rolebindings", rbBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create pod-creator RoleBinding: HTTP %d, %v", st, err)
	}

	httpClient, token := newTokenHTTPClient(t, caFile, tokenFile)
	return httpClient, apiServer, token
}

func postPodWithWarnings(t *testing.T, client *http.Client, apiServer, token, ns, name, component, image string, dryRun bool) (int, []string, string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      name,
			"namespace": ns,
			"labels":    map[string]string{"app.kubernetes.io/component": component},
		},
		"spec": map[string]any{
			"containers": []map[string]any{{
				"name":  "app",
				"image": image,
			}},
		},
	})
	if err != nil {
		t.Fatalf("marshal Pod %s/%s: %v", ns, name, err)
	}
	endpoint := apiServer + "/api/v1/namespaces/" + ns + "/pods"
	if dryRun {
		endpoint += "?dryRun=All"
	}
	req, err := http.NewRequestWithContext(timeout(t, 15*time.Second), http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("new Pod request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST Pod %s/%s: %v", ns, name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Values("Warning"), string(body)
}

func installUpdaterDigestVAP(t *testing.T, policyName, bindingName, updaterNS, computeNS string) {
	t.Helper()
	rawYAML, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "files", "updater-image-digests-policy.yaml"))
	if err != nil {
		t.Fatalf("read updater-image-digests-policy.yaml: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		t.Fatalf("unmarshal policy YAML: %v", err)
	}
	meta, ok := doc["metadata"].(map[string]any)
	if !ok {
		t.Fatalf("policy metadata missing or wrong type: %T", doc["metadata"])
	}
	meta["name"] = policyName
	policyBody, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal VAP JSON: %v", err)
	}

	admin := k8stest.Client(t)
	ctx := timeout(t, 15*time.Second)
	policyPath := "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies"
	if st, err := admin.Post(ctx, policyPath, policyBody); err != nil || st != http.StatusCreated {
		t.Fatalf("POST ValidatingAdmissionPolicy %s: HTTP %d, %v", policyName, st, err)
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = admin.Delete(cleanCtx, policyPath+"/"+policyName)
	})

	createUpdaterDigestVAPBinding(t, policyName, bindingName, updaterNS, computeNS)
}

func createUpdaterDigestVAPBinding(t *testing.T, policyName, bindingName, updaterNS, computeNS string) {
	t.Helper()
	admin := k8stest.Client(t)
	ctx := timeout(t, 15*time.Second)
	bindingBody, err := json.Marshal(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1",
		"kind":       "ValidatingAdmissionPolicyBinding",
		"metadata":   map[string]any{"name": bindingName},
		"spec": map[string]any{
			"policyName":        policyName,
			"validationActions": []string{"Audit", "Warn"},
			"paramRef": map[string]any{
				"name":                    releaseverifier.AllowListObjectName,
				"namespace":               updaterNS,
				"parameterNotFoundAction": "Deny",
			},
			"matchResources": map[string]any{
				"namespaceSelector": map[string]any{
					"matchLabels": map[string]string{
						"kubernetes.io/metadata.name": computeNS,
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal VAPBinding JSON: %v", err)
	}
	bindingPath := "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings"
	if st, err := admin.Post(ctx, bindingPath, bindingBody); err != nil || st != http.StatusCreated {
		t.Fatalf("POST ValidatingAdmissionPolicyBinding %s: HTTP %d, %v", bindingName, st, err)
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = admin.Delete(cleanCtx, bindingPath+"/"+bindingName)
	})
}

func deleteUpdaterDigestVAPBindingAndWait(t *testing.T, bindingName string) {
	t.Helper()
	admin := k8stest.Client(t)
	bindingPath := "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/" + bindingName
	if err := admin.Delete(timeout(t, 15*time.Second), bindingPath); err != nil {
		t.Fatalf("DELETE ValidatingAdmissionPolicyBinding %s: %v", bindingName, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, st, err := admin.Get(timeout(t, 5*time.Second), bindingPath)
		if err == nil && st == http.StatusNotFound {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ValidatingAdmissionPolicyBinding %s still present after delete: HTTP %d, %v", bindingName, st, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func waitVAPActive(t *testing.T, client *http.Client, apiServer, token, ns string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, warnings, body := postPodWithWarnings(t, client, apiServer, token, ns, "vap-probe", "gateway", "ghcr.io/allodium/gateway:unpinned", true)
		if st == http.StatusCreated && len(warnings) > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("VAP did not activate in time: last HTTP %d warnings=%v body=%s", st, warnings, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestUpdaterAdmissionPolicyWarnsOnUnlistedDigestAndAdmitsListed(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)
	podClient, apiServer, podToken := grantPodCreateAccess(t, computeNS, "pod-creator")

	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)

	createEnvtestImageAllowList(t, updaterNS, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{})
	createEnvtestPod(t, computeNS, "gateway-baseline-0", "gateway", "gateway", "ghcr.io/allodium/gateway@"+digestA)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	chartRaw, chartMeta := buildVerifierChartTGZ(t)
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	repo.publishRelease(verifierManifest("1.2.0", 10, chartMeta), repo.targetKeys[:2], true)

	_, httpRepo := newLiveFeedServer(t, repo)
	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot:         repo.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.1.0",
			PlatformNamespaces: []string{computeNS},
			Render:             releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)},
			AllowList:          releaseverifier.NewK8sAllowListStore(saClient, updaterNS, releaseverifier.AllowListObjectName),
			Pods:               releaseverifier.NewK8sPodReader(saClient),
			Now:                func() time.Time { return now },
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
	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("initial PollOnce: %v", err)
	}

	policyName := "allodium-updater-image-digests." + updaterNS
	installUpdaterDigestVAP(t, policyName, policyName, updaterNS, computeNS)
	waitVAPActive(t, podClient, apiServer, podToken, computeNS)

	stListed, warnListed, bodyListed := postPodWithWarnings(
		t, podClient, apiServer, podToken, computeNS, "gateway-listed-1", "gateway", "mirror.internal/allodium/gateway@"+digestA, false,
	)
	if stListed != http.StatusCreated {
		t.Fatalf("listed Pod CREATE = HTTP %d (%s), want 201", stListed, bodyListed)
	}
	if len(warnListed) != 0 {
		t.Errorf("listed Pod CREATE returned unexpected Warning headers: %v", warnListed)
	}

	stUnlisted, warnUnlisted, bodyUnlisted := postPodWithWarnings(
		t, podClient, apiServer, podToken, computeNS, "gateway-unlisted-2", "gateway", "ghcr.io/allodium/gateway@"+digestB, false,
	)
	if stUnlisted != http.StatusCreated {
		t.Fatalf("unlisted Pod CREATE in audit mode = HTTP %d (%s), want 201", stUnlisted, bodyUnlisted)
	}
	if !strings.Contains(strings.Join(warnUnlisted, "\n"), "not in the release verifier allow-list") {
		t.Errorf("unlisted Pod CREATE Warning headers = %v, want substring %q", warnUnlisted, "not in the release verifier allow-list")
	}

	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("second PollOnce: %v", err)
	}
	cur := getReleaseFromEnvtest(t, updaterNS, releaseverifier.CurrentReleaseObjectName)
	if cur.Status.Drift == nil || !cur.Status.Drift.Drifted || cur.Status.Drift.DriftedCount != 1 || len(cur.Status.Drift.Objects) != 1 {
		t.Fatalf("Release/current drift = %+v, want driftedCount=1", cur.Status.Drift)
	}
	if cur.Status.Drift.Objects[0].Name != "gateway-unlisted-2" {
		t.Fatalf("drifted object name = %q, want gateway-unlisted-2", cur.Status.Drift.Objects[0].Name)
	}

	deleteUpdaterDigestVAPBindingAndWait(t, policyName)
	createUpdaterDigestVAPBinding(t, policyName, policyName, updaterNS, computeNS)
	waitVAPActive(t, podClient, apiServer, podToken, computeNS)

	stReboundListed, warnReboundListed, bodyReboundListed := postPodWithWarnings(
		t, podClient, apiServer, podToken, computeNS, "gateway-listed-3", "gateway", "mirror.internal/allodium/gateway@"+digestA, false,
	)
	if stReboundListed != http.StatusCreated {
		t.Fatalf("rebound listed Pod CREATE = HTTP %d (%s), want 201", stReboundListed, bodyReboundListed)
	}
	if len(warnReboundListed) != 0 {
		t.Errorf("rebound listed Pod CREATE returned unexpected Warning headers: %v", warnReboundListed)
	}

	stReboundUnlisted, warnReboundUnlisted, bodyReboundUnlisted := postPodWithWarnings(
		t, podClient, apiServer, podToken, computeNS, "gateway-unlisted-4", "gateway", "ghcr.io/allodium/gateway@"+digestB, false,
	)
	if stReboundUnlisted != http.StatusCreated {
		t.Fatalf("rebound unlisted Pod CREATE = HTTP %d (%s), want 201", stReboundUnlisted, bodyReboundUnlisted)
	}
	if !strings.Contains(strings.Join(warnReboundUnlisted, "\n"), "not in the release verifier allow-list") {
		t.Errorf("rebound unlisted Pod CREATE Warning headers = %v, want substring %q", warnReboundUnlisted, "not in the release verifier allow-list")
	}

	stOtherComp, warnOtherComp, bodyOtherComp := postPodWithWarnings(
		t, podClient, apiServer, podToken, computeNS, "other-component-probe", "other", "ghcr.io/allodium/gateway@"+digestA, true,
	)
	if stOtherComp != http.StatusCreated {
		t.Fatalf("other-component Pod dry-run = HTTP %d (%s), want 201", stOtherComp, bodyOtherComp)
	}
	if !strings.Contains(strings.Join(warnOtherComp, "\n"), "not in the release verifier allow-list") {
		t.Errorf("other-component Pod Warning headers = %v, want substring %q", warnOtherComp, "not in the release verifier allow-list")
	}
}

func assertStagingRootRole(t *testing.T, root *metadata.Metadata[metadata.RootType], roleName string, wantThreshold, wantKeyCount int) {
	t.Helper()
	role, ok := root.Signed.Roles[roleName]
	if !ok || role == nil {
		t.Fatalf("staging-root.json missing role %q", roleName)
	}
	if role.Threshold != wantThreshold || len(role.KeyIDs) != wantKeyCount {
		t.Fatalf("staging-root.json role %q = (threshold=%d, keys=%d), want (threshold=%d, keys=%d)",
			roleName, role.Threshold, len(role.KeyIDs), wantThreshold, wantKeyCount)
	}
}

func TestStagingRootParsesWithReleaseTrust(t *testing.T) {
	const wantDigest = release.Digest("sha256:d40f58e79c25878983fbfe8ea287667cc7a4985fc55e775f646309177766b09a")

	raw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "files", "staging-root.json"))
	if err != nil {
		t.Fatalf("read staging-root.json: %v", err)
	}
	if got := release.DigestBytes(raw); got != wantDigest {
		t.Fatalf("staging-root.json digest = %s, want published staging root %s", got, wantDigest)
	}
	root, err := metadata.Root().FromBytes(raw)
	if err != nil {
		t.Fatalf("parse staging-root.json: %v", err)
	}
	if err := root.VerifyDelegate(metadata.ROOT, root); err != nil {
		t.Fatalf("verify staging-root.json self-signatures: %v", err)
	}
	if root.Signed.Version != 1 || !root.Signed.ConsistentSnapshot {
		t.Fatalf("staging-root.json version=%d consistent_snapshot=%v, want version=1 consistent_snapshot=true",
			root.Signed.Version, root.Signed.ConsistentSnapshot)
	}
	assertStagingRootRole(t, root, metadata.ROOT, 2, 3)
	assertStagingRootRole(t, root, metadata.TARGETS, 2, 3)
	assertStagingRootRole(t, root, metadata.SNAPSHOT, 1, 1)
	assertStagingRootRole(t, root, metadata.TIMESTAMP, 1, 1)
	sigsumCfg, found, err := releasetrust.ExtractRootSigsumConfig(root)
	if err != nil || !found || sigsumCfg.Mode != releasetrust.LogProofWarn {
		t.Fatalf("staging root sigsum config = (%+v, %v, %v), want warn mode", sigsumCfg, found, err)
	}
}

func extractUpdaterNamespaceMapEntries(t *testing.T, updaterTF string) []string {
	t.Helper()
	deployIdx := strings.Index(updaterTF, `resource "kubernetes_deployment" "updater"`)
	if deployIdx < 0 {
		t.Fatal("updater.tf missing resource kubernetes_deployment.updater")
	}
	re := regexp.MustCompile(`(?s)env\s*\{\s*name\s*=\s*"VERIFIER_NAMESPACE_MAP"\s*value\s*=\s*join\(\s*","\s*,\s*\[(.*?)\]\s*\)\s*\}`)
	m := re.FindStringSubmatch(updaterTF[deployIdx:])
	if len(m) < 2 {
		t.Fatal("updater.tf deployment/release-verifier missing VERIFIER_NAMESPACE_MAP env block with join(\",\", [...])")
	}
	itemRe := regexp.MustCompile(`"([^"]+)"`)
	matches := itemRe.FindAllStringSubmatch(m[1], -1)
	entries := make([]string, 0, len(matches))
	for _, match := range matches {
		entries = append(entries, match[1])
	}
	return entries
}

func TestUpdaterModuleSetsLogicalRoleNamespaceMap(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "updater.tf"))
	if err != nil {
		t.Fatalf("read updater.tf: %v", err)
	}
	gotEntries := extractUpdaterNamespaceMapEntries(t, string(raw))
	wantEntries := []string{
		"issuer=${kubernetes_namespace.pl_issuer.metadata[0].name}",
		"storage=${kubernetes_namespace.pl_storage.metadata[0].name}",
		"compute=${kubernetes_namespace.pl_compute.metadata[0].name}",
	}
	if !slices.Equal(gotEntries, wantEntries) {
		t.Fatalf("updater.tf VERIFIER_NAMESPACE_MAP entries = %q, want %q", gotEntries, wantEntries)
	}

	renderedEnv := strings.Join(gotEntries, ",")
	renderedEnv = strings.ReplaceAll(renderedEnv, "${kubernetes_namespace.pl_issuer.metadata[0].name}", "tenant-acme-issuer")
	renderedEnv = strings.ReplaceAll(renderedEnv, "${kubernetes_namespace.pl_storage.metadata[0].name}", "tenant-acme-storage")
	renderedEnv = strings.ReplaceAll(renderedEnv, "${kubernetes_namespace.pl_compute.metadata[0].name}", "tenant-acme-compute")

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	chartRaw, chartMeta := buildVerifierChartTGZ(t)
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	repo.publishRelease(verifierManifest("1.2.0", 10, chartMeta), repo.targetKeys[:2], true)

	lfs, _ := newLiveFeedServer(t, repo)
	rootPath := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(rootPath, repo.pinnedRoot, 0o600); err != nil {
		t.Fatal(err)
	}
	envMap := map[string]string{
		"VERIFIER_NAMESPACE_MAP": renderedEnv,
	}
	var out, errBuf bytes.Buffer
	code := releaseverifier.RunCLIWithIO(
		timeout(t, 15*time.Second),
		[]string{"render", "--feed-url", lfs.srv.URL, "--pinned-root", rootPath},
		func(k string) string { return envMap[k] },
		&out,
		&errBuf,
	)
	if code != 0 || !strings.Contains(out.String(), "namespace: tenant-acme-compute") {
		t.Fatalf("CLI render with VERIFIER_NAMESPACE_MAP=%q code=%d out=%q err=%q", renderedEnv, code, out.String(), errBuf.String())
	}
}

type symptomVersionPolicyGate struct {
	allowVersion string
}

func (g symptomVersionPolicyGate) Evaluate(
	_ context.Context,
	_ releaseverifier.UpdatePolicy,
	manifest release.Manifest,
	_ release.Digest,
	_, _ time.Time,
) releaseverifier.PolicyGateDecision {
	if manifest.Version == g.allowVersion {
		return releaseverifier.PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}
	}
	return releaseverifier.PolicyGateDecision{}
}

func twoMinorVerifierManifest(version string, seq int64, kind release.Kind, crdRev int, imageDigest string) release.Manifest {
	m := sampleManifest(version, seq, kind, 1)
	m.Requires.CRDRevision = crdRev
	m.Components[0].Chart = nil
	m.Components[0].Images = []release.Image{{
		Name:   "trino",
		Digest: release.Digest(imageDigest),
		Origin: release.OriginThirdParty,
	}}
	return m
}

func listEnvtestReleases(t *testing.T, store releaseverifier.ReleaseStore) map[string]releaseverifier.Release {
	t.Helper()
	items, err := store.List(timeout(t, 15*time.Second))
	if err != nil {
		t.Fatalf("list releases: %v", err)
	}
	byName := make(map[string]releaseverifier.Release, len(items))
	for _, item := range items {
		byName[item.Metadata.Name] = item
	}
	return byName
}

func newSymptomTwoMinorVerifier(
	t *testing.T,
	h *cliFeedHarness,
	cfg releaseverifier.Config,
	store releaseverifier.ReleaseStore,
) *releaseverifier.Verifier {
	t.Helper()
	cfg.PinnedRoot = h.pinnedRoot
	cfg.Channel = release.ChannelStable
	if len(cfg.Render.NamespaceMap) == 0 {
		cfg.Render.NamespaceMap = fullNamespaceMap("tenant-compute")
	}
	cfg.Now = func() time.Time { return h.now }
	v, err := releaseverifier.NewVerifier(cfg, h.fsRepo(), nil, store, nil, nil, releaseverifier.NewMetrics())
	if err != nil {
		t.Fatalf("NewVerifier(%s): %v", cfg.RunningVersion, err)
	}
	return v
}

func assertEnvtestReleaseAbsent(t *testing.T, label string, items map[string]releaseverifier.Release, names ...string) {
	t.Helper()
	for _, name := range names {
		if rel, exists := items[name]; exists {
			t.Fatalf("%s: unexpected Release %q present: %+v", label, name, rel.Status)
		}
	}
}

func assertEnvtestReleaseAvailable(t *testing.T, updaterNS, name, wantKind, wantDeclaredKind string) {
	t.Helper()
	rel := getReleaseFromEnvtest(t, updaterNS, name)
	if rel.Status.Phase != releaseverifier.PhaseAvailable || !rel.Status.Verified {
		t.Fatalf("%s/%s status = %+v, want Available verified", updaterNS, name, rel.Status)
	}
	if rel.Status.Kind != wantKind {
		t.Fatalf("%s/%s kind = %q, want %q", updaterNS, name, rel.Status.Kind, wantKind)
	}
	if wantDeclaredKind != "" && rel.Status.DeclaredKind != wantDeclaredKind {
		t.Fatalf("%s/%s declaredKind = %q, want %q", updaterNS, name, rel.Status.DeclaredKind, wantDeclaredKind)
	}
}

func TestReleaseVerifierTwoSupportedMinorsReportsCandidatesWithoutRefusal(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	h := newCLIFeedHarness(t, now)

	img142 := "sha256:" + strings.Repeat("a", 64)
	img151 := "sha256:" + strings.Repeat("b", 64)
	img143 := "sha256:" + strings.Repeat("c", 64)
	img152 := "sha256:" + strings.Repeat("d", 64)

	m142 := twoMinorVerifierManifest("1.4.2", 8, release.KindFeature, 1, img142)
	m151 := twoMinorVerifierManifest("1.5.1", 10, release.KindFeature, 2, img151)
	m143 := twoMinorVerifierManifest("1.4.3", 11, release.KindSecurity, 1, img143)
	m152 := twoMinorVerifierManifest("1.5.2", 12, release.KindSecurity, 2, img152)

	d142 := h.publish(m142)
	h.publish(m151)
	h.publish(m143)
	h.verifyRepo()

	ns151 := k8stest.Namespace(t)
	comp151 := k8stest.Namespace(t)
	sa151, _, _, _ := setupVerifierRBAC(t, ns151, comp151)
	store151 := releaseverifier.NewK8sReleaseStore(sa151, ns151)
	v151 := newSymptomTwoMinorVerifier(t, h, releaseverifier.Config{
		RunningVersion:    "1.5.1",
		InstalledManifest: &m151,
	}, store151)
	if _, err := v151.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("1.5.1 PollOnce: %v", err)
	}
	assertEnvtestReleaseAbsent(t, "1.5.1 before 1.5.2", listEnvtestReleases(t, store151), "feed-stable", "release-1.4.3")

	ns142 := k8stest.Namespace(t)
	comp142 := k8stest.Namespace(t)
	sa142, _, _, _ := setupVerifierRBAC(t, ns142, comp142)
	createEnvtestImageAllowList(t, ns142, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{})
	createEnvtestPod(t, comp142, "agent-142-0", "agent", "agent", "ghcr.io/allodium/agent@"+img142)
	store142 := releaseverifier.NewK8sReleaseStore(sa142, ns142)
	v142 := newSymptomTwoMinorVerifier(t, h, releaseverifier.Config{
		RunningVersion:     "1.4.2",
		InstalledManifest:  &m142,
		PlatformNamespaces: []string{comp142},
		Render:             releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(comp142)},
		PolicyGate:         symptomVersionPolicyGate{allowVersion: "1.4.3"},
		AllowList:          releaseverifier.NewK8sAllowListStore(sa142, ns142, releaseverifier.AllowListObjectName),
		Pods:               releaseverifier.NewK8sPodReader(sa142),
	}, store142)
	if _, err := v142.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("1.4.2 PollOnce: %v", err)
	}
	assertEnvtestReleaseAvailable(t, ns142, "release-1.4.3", string(release.KindSecurity), string(release.KindSecurity))
	assertEnvtestReleaseAvailable(t, ns142, "release-1.5.1", string(release.KindFeature), string(release.KindFeature))
	assertEnvtestReleaseAbsent(t, "1.4.2 dual candidates", listEnvtestReleases(t, store142), "feed-stable")

	allowKey := releaseverifier.AllowListKey(comp142, "trino-coordinator")
	ialSpec := getEnvtestImageAllowListSpec(t, ns142, releaseverifier.AllowListObjectName)
	if !slices.Contains(ialSpec.Components[allowKey], img143) {
		t.Fatalf("allowlist[%s] = %v, want promoted 1.4.3 digest %s", allowKey, ialSpec.Components[allowKey], img143)
	}
	if slices.Contains(ialSpec.Components[allowKey], img151) {
		t.Fatalf("allowlist[%s] = %v, must not contain withheld 1.5.1 digest %s", allowKey, ialSpec.Components[allowKey], img151)
	}

	ns143 := k8stest.Namespace(t)
	comp143 := k8stest.Namespace(t)
	sa143, _, _, _ := setupVerifierRBAC(t, ns143, comp143)
	store143 := releaseverifier.NewK8sReleaseStore(sa143, ns143)
	v143 := newSymptomTwoMinorVerifier(t, h, releaseverifier.Config{
		RunningVersion:    "1.4.3",
		InstalledManifest: &m143,
	}, store143)
	if _, err := v143.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("1.4.3 initial PollOnce: %v", err)
	}
	assertEnvtestReleaseAbsent(t, "1.4.3 before 1.5.2", listEnvtestReleases(t, store143), "feed-stable", "release-1.5.1")

	h.publish(m152)
	h.verifyRepo()

	if _, err := v143.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("1.4.3 PollOnce after 1.5.2: %v", err)
	}
	assertEnvtestReleaseAvailable(t, ns143, "release-1.5.2", string(release.KindFeature), string(release.KindSecurity))

	if _, err := v151.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("1.5.1 PollOnce after 1.5.2: %v", err)
	}
	assertEnvtestReleaseAvailable(t, ns151, "release-1.5.2", string(release.KindSecurity), string(release.KindSecurity))

	h.revoke(d142, "1.4.2", 8, 11, "critical security defect in 1.4.2")
	nsRec := k8stest.Namespace(t)
	compRec := k8stest.Namespace(t)
	saRec, _, _, _ := setupVerifierRBAC(t, nsRec, compRec)
	storeRec := releaseverifier.NewK8sReleaseStore(saRec, nsRec)
	if _, err := storeRec.Upsert(timeout(t, 15*time.Second), releaseverifier.Release{
		APIVersion: releaseverifier.APIVersion,
		Kind:       releaseverifier.ReleaseKind,
		Metadata:   releaseverifier.ObjectMeta{Name: "release-1.4.2"},
		Spec: releaseverifier.ReleaseSpec{
			Channel:  string(release.ChannelStable),
			Version:  "1.4.2",
			Sequence: 8,
			Digest:   string(d142),
		},
		Status: releaseverifier.ReleaseStatus{
			Phase:    releaseverifier.PhaseAvailable,
			Verified: true,
			Version:  "1.4.2",
			Sequence: 8,
			Channel:  string(release.ChannelStable),
			Digest:   string(d142),
		},
	}); err != nil {
		t.Fatalf("seed revoked release-1.4.2: %v", err)
	}
	vRec := newSymptomTwoMinorVerifier(t, h, releaseverifier.Config{
		RunningVersion:    "1.4.2",
		InstalledManifest: &m142,
	}, storeRec)
	if _, err := vRec.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("revoked 1.4.2 recovery PollOnce: %v", err)
	}
	assertEnvtestReleaseAvailable(t, nsRec, "release-1.4.3", string(release.KindSecurity), string(release.KindSecurity))
	assertEnvtestReleaseAvailable(t, nsRec, "release-1.5.2", string(release.KindFeature), string(release.KindSecurity))
	assertEnvtestReleaseAbsent(t, "revoked 1.4.2 recovery", listEnvtestReleases(t, storeRec), "feed-stable", "release-1.5.1")
}

func fullNamespaceMap(computeNS string) map[string]string {
	return map[string]string{
		"issuer":  "tenant-issuer",
		"storage": "tenant-storage",
		"compute": computeNS,
	}
}
