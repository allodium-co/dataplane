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
				NamespaceMap: map[string]string{"compute": computeNS},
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
		"render", "--feed-url", lfs.srv.URL, "--pinned-root", rootPath, "--namespace-map", "compute=" + computeNS,
	}, noEnv, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "kind: Deployment") || !strings.Contains(out.String(), "namespace: "+computeNS) {
		t.Fatalf("CLI render code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := releaseverifier.RunCLIWithIO(timeout(t, 15*time.Second), []string{
		"diff",
		"--feed-url", lfs.srv.URL,
		"--pinned-root", rootPath,
		"--namespace-map", "compute=" + computeNS,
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
			Render:     releaseverifier.RenderOptions{NamespaceMap: map[string]string{"compute": computeNS}},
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
				Render:     releaseverifier.RenderOptions{NamespaceMap: map[string]string{"compute": computeNS}},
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

	rollbackRepo := newTestReleaseRepo(t, baseTime)
	rollbackRepo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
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
			Render:     releaseverifier.RenderOptions{NamespaceMap: map[string]string{"compute": computeNS}},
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
			Render:     releaseverifier.RenderOptions{NamespaceMap: map[string]string{"compute": computeNS}},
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
