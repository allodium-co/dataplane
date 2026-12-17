package symptom

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	applierServiceAccount = "release-applier"
	applierHolder         = "release-applier-0"
	versionBeforeUpdater  = "0.9.0"
	applierTickBudget     = 60 * time.Second
	kubeletSyncInterval   = 10 * time.Millisecond
)

var appDigest = "sha256:" + strings.Repeat("2", 64)

type kubeResource struct {
	kind   string
	group  string
	plural string
}

var (
	jobResource        = kubeResource{"Job", "/apis/batch/v1", "jobs"}
	deploymentResource = kubeResource{"Deployment", "/apis/apps/v1", "deployments"}
	statefulResource   = kubeResource{"StatefulSet", "/apis/apps/v1", "statefulsets"}
	configMapResource  = kubeResource{"ConfigMap", "/api/v1", "configmaps"}
	claimResource      = kubeResource{"PersistentVolumeClaim", "/api/v1", "persistentvolumeclaims"}
	netpolResource     = kubeResource{"NetworkPolicy", "/apis/networking.k8s.io/v1", "networkpolicies"}
	secretResource     = kubeResource{"Secret", "/api/v1", "secrets"}

	platformResources = []kubeResource{
		jobResource, deploymentResource, statefulResource, configMapResource, claimResource, netpolResource, secretResource,
		{"CronJob", "/apis/batch/v1", "cronjobs"},
		{"Service", "/api/v1", "services"},
		{"PodDisruptionBudget", "/apis/policy/v1", "poddisruptionbudgets"},
	}
)

func (r kubeResource) collection(ns string) string {
	return r.group + "/namespaces/" + ns + "/" + r.plural
}

func (r kubeResource) item(ns, name string) string {
	return r.collection(ns) + "/" + name
}

type kubeObject struct {
	Metadata struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		UID               string            `json:"uid"`
		ResourceVersion   string            `json:"resourceVersion"`
		Generation        int64             `json:"generation"`
		DeletionTimestamp string            `json:"deletionTimestamp"`
		Labels            map[string]string `json:"labels"`
		Annotations       map[string]string `json:"annotations"`
	} `json:"metadata"`
	Data map[string]string `json:"data"`
	Spec struct {
		Replicas int64 `json:"replicas"`
		Template struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Image string `json:"image"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64 `json:"observedGeneration"`
		AvailableReplicas  int64 `json:"availableReplicas"`
		Conditions         []struct {
			Type string `json:"type"`
		} `json:"conditions"`
	} `json:"status"`
}

type cluster struct {
	t     *testing.T
	admin *k8sclient.Client
}

func (c cluster) list(ctx context.Context, resource kubeResource, ns string) ([]kubeObject, error) {
	raw, st, err := c.admin.Get(ctx, resource.collection(ns))
	if err != nil || st != http.StatusOK {
		return nil, fmt.Errorf("list %s in %s: HTTP %d, %w", resource.plural, ns, st, err)
	}
	var list struct {
		Items []kubeObject `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list.Items, nil
}

func (c cluster) find(resource kubeResource, ns, name string) (kubeObject, bool) {
	c.t.Helper()
	raw, st, err := c.admin.Get(timeout(c.t, 15*time.Second), resource.item(ns, name))
	if err != nil || (st != http.StatusOK && st != http.StatusNotFound) {
		c.t.Fatalf("get %s %s/%s: HTTP %d, %v", resource.kind, ns, name, st, err)
	}
	var object kubeObject
	if st == http.StatusNotFound {
		return object, false
	}
	if err := json.Unmarshal(raw, &object); err != nil {
		c.t.Fatalf("decode %s %s/%s: %v", resource.kind, ns, name, err)
	}
	return object, true
}

func (c cluster) get(resource kubeResource, ns, name string) kubeObject {
	c.t.Helper()
	object, found := c.find(resource, ns, name)
	if !found {
		c.t.Fatalf("%s %s/%s does not exist", resource.kind, ns, name)
	}
	return object
}

func (c cluster) create(collection string, object any) {
	c.t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		c.t.Fatalf("marshal object for %s: %v", collection, err)
	}
	body, st, err := c.admin.PostWithResponse(timeout(c.t, 15*time.Second), collection, raw)
	if err != nil || st != http.StatusCreated {
		c.t.Fatalf("create in %s: HTTP %d, %v: %s", collection, st, err, body)
	}
}

func (c cluster) patch(path, mergePatch string) {
	c.t.Helper()
	if err := c.admin.Patch(timeout(c.t, 15*time.Second), path, []byte(mergePatch)); err != nil {
		c.t.Fatalf("patch %s with %s: %v", path, mergePatch, err)
	}
}

func (c cluster) remove(path string) {
	c.t.Helper()
	if err := c.admin.Delete(timeout(c.t, 15*time.Second), path); err != nil {
		c.t.Fatalf("delete %s: %v", path, err)
	}
}

func (c cluster) versions(namespaces ...string) map[string]string {
	c.t.Helper()
	ctx := timeout(c.t, 30*time.Second)
	out := make(map[string]string)
	for _, ns := range namespaces {
		for _, resource := range platformResources {
			items, err := c.list(ctx, resource, ns)
			if err != nil {
				c.t.Fatal(err)
			}
			for _, item := range items {
				out[resource.kind+" "+ns+"/"+item.Metadata.Name] = item.Metadata.UID + "@" + item.Metadata.ResourceVersion
			}
		}
	}
	return out
}

type kubeletEvent struct {
	workload string
	existing []string
}

type fakeKubelet struct {
	cluster      cluster
	namespaces   []string
	rolloutDelay time.Duration
	firstSeen    map[string]time.Time
	running      map[string]string
	now          func() time.Time
	played       map[string]string

	mu          sync.Mutex
	migrateFate string
	podFates    map[string]podFate
	timeline    []kubeletEvent
	podGrace    time.Duration
}

func (k *fakeKubelet) setMigrateFate(condition string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.migrateFate = condition
}

func (k *fakeKubelet) fate(job string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if job == "migrate" {
		return k.migrateFate
	}
	return "Complete"
}

func (k *fakeKubelet) events() []kubeletEvent {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.timeline)
}

func (k *fakeKubelet) record(ctx context.Context, workload, ns string) error {
	event := kubeletEvent{workload: workload}
	for _, resource := range platformResources {
		items, err := k.cluster.list(ctx, resource, ns)
		if err != nil {
			return err
		}
		for _, item := range items {
			event.existing = append(event.existing, resource.kind+"/"+item.Metadata.Name)
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.timeline = append(k.timeline, event)
	return nil
}

func (k *fakeKubelet) run(ctx context.Context) error {
	for ctx.Err() == nil {
		for _, ns := range k.namespaces {
			if err := k.sync(ctx, ns); err != nil && ctx.Err() == nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(kubeletSyncInterval):
		}
	}
	return nil
}

func (k *fakeKubelet) sync(ctx context.Context, ns string) error {
	jobs, err := k.cluster.list(ctx, jobResource, ns)
	if err != nil {
		return err
	}
	if err := k.endPodsOfDeletedJobs(ctx, ns); err != nil {
		return err
	}
	for _, job := range jobs {
		if err := k.finishJob(ctx, job); err != nil {
			return err
		}
	}
	for _, resource := range []kubeResource{deploymentResource, statefulResource} {
		workloads, err := k.cluster.list(ctx, resource, ns)
		if err != nil {
			return err
		}
		for _, workload := range workloads {
			if err := k.rollOut(ctx, resource, workload); err != nil {
				return err
			}
		}
	}
	return nil
}

func (k *fakeKubelet) finishJob(ctx context.Context, job kubeObject) error {
	if fate, chosen := k.podFate(job); chosen {
		return k.playJob(ctx, job, fate)
	}
	fate := k.fate(job.Metadata.Name)
	if fate == "" || len(job.Status.Conditions) > 0 {
		return nil
	}
	if err := k.record(ctx, "Job/"+job.Metadata.Name, job.Metadata.Namespace); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	condition := func(kind string) map[string]any {
		return map[string]any{"type": kind, "status": "True", "reason": "Symptom", "message": "the pod ended", "lastTransitionTime": now, "lastProbeTime": now}
	}
	status := map[string]any{"startTime": now, "failed": 1, "conditions": []any{condition("FailureTarget"), condition("Failed")}}
	if fate == "Complete" {
		status = map[string]any{"startTime": now, "completionTime": now, "succeeded": 1, "conditions": []any{condition("SuccessCriteriaMet"), condition("Complete")}}
	}
	return k.patchStatus(ctx, jobResource, job, status)
}

func (k *fakeKubelet) rollOut(ctx context.Context, resource kubeResource, workload kubeObject) error {
	if fate, chosen := k.podFate(workload); chosen && resource == deploymentResource {
		return k.playDeployment(ctx, workload, fate)
	}
	replicas := workload.Spec.Replicas
	if workload.Status.ObservedGeneration == workload.Metadata.Generation && workload.Status.AvailableReplicas == replicas {
		return nil
	}
	template, err := k.podTemplate(ctx, resource, workload)
	if err != nil {
		return err
	}
	if k.running[workload.Metadata.UID] == template && workload.Status.AvailableReplicas == replicas {
		return k.patchStatus(ctx, resource, workload, map[string]any{"observedGeneration": workload.Metadata.Generation})
	}
	revision := fmt.Sprintf("%s@%d", workload.Metadata.UID, workload.Metadata.Generation)
	if _, seen := k.firstSeen[revision]; !seen {
		k.firstSeen[revision] = time.Now()
	}
	if time.Since(k.firstSeen[revision]) < k.rolloutDelay {
		return nil
	}
	if err := k.record(ctx, resource.kind+"/"+workload.Metadata.Name, workload.Metadata.Namespace); err != nil {
		return err
	}
	k.running[workload.Metadata.UID] = template
	return k.patchStatus(ctx, resource, workload, map[string]any{
		"observedGeneration": workload.Metadata.Generation,
		"replicas":           replicas,
		"updatedReplicas":    replicas,
		"readyReplicas":      replicas,
		"availableReplicas":  replicas,
	})
}

func (k *fakeKubelet) podTemplate(ctx context.Context, resource kubeResource, workload kubeObject) (string, error) {
	body, st, err := k.cluster.admin.Get(ctx, resource.item(workload.Metadata.Namespace, workload.Metadata.Name))
	if err != nil || st != http.StatusOK {
		return "", fmt.Errorf("get %s %s: HTTP %d, %w", resource.kind, workload.Metadata.Name, st, err)
	}
	var live map[string]any
	if err := json.Unmarshal(body, &live); err != nil {
		return "", err
	}
	template, err := json.Marshal(at(live, "spec", "template"))
	return string(template), err
}

func (k *fakeKubelet) patchStatus(ctx context.Context, resource kubeResource, object kubeObject, status map[string]any) error {
	raw, err := json.Marshal(map[string]any{"status": status})
	if err != nil {
		return err
	}
	err = k.cluster.admin.Patch(ctx, resource.item(object.Metadata.Namespace, object.Metadata.Name)+"/status", raw)
	if isGone(err) {
		return nil
	}
	return err
}

func isGone(err error) bool {
	return err != nil && strings.HasSuffix(err.Error(), "returned 404")
}

type movableClock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *movableClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().UTC().Add(c.offset)
}

func (c *movableClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

type applierHarness struct {
	configuredVersion string

	cluster
	updaterNS string
	issuerNS  string
	storageNS string
	computeNS string

	verifierClient *k8sclient.Client
	applierClient  *k8sclient.Client
	apiServer      string
	caFile         string
	tokenFile      string

	repo     *testReleaseRepo
	feed     *liveFeedServer
	httpRepo releasetrust.Repository
	facts    installconfig.Config
	clock    *movableClock
	kubelet  *fakeKubelet
	gate     releaseverifier.PolicyGate

	cfg     releaseapplier.Config
	applier *releaseapplier.Applier
}

func newApplierHarness(t *testing.T, configure ...func(*releaseapplier.Config)) *applierHarness {
	t.Helper()
	return newApplierHarnessOnRoot(t, releasetrust.LogProofRequired, configure...)
}

func newApplierHarnessOnRoot(t *testing.T, mode releasetrust.LogProofMode, configure ...func(*releaseapplier.Config)) *applierHarness {
	t.Helper()
	h := &applierHarness{
		cluster:   cluster{t: t, admin: k8stest.Client(t)},
		updaterNS: k8stest.Namespace(t),
		issuerNS:  k8stest.Namespace(t),
		storageNS: k8stest.Namespace(t),
		computeNS: k8stest.Namespace(t),
		clock:     &movableClock{},
		gate:      alwaysPromoteGate{},
	}
	h.verifierClient, _, _, _ = setupMultiNamespaceVerifierRBAC(t, h.updaterNS, h.platformNamespaces()...)
	h.grantApplierRBAC()
	createEnvtestImageAllowList(t, h.updaterNS, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{})
	h.facts = sampleInstallConfig(h.issuerNS, h.storageNS, h.computeNS)
	upsertInstallConfigMap(t, h.updaterNS, h.facts, true)

	h.serveNewRoot(mode)
	h.kubelet = &fakeKubelet{cluster: h.cluster, namespaces: h.platformNamespaces(), firstSeen: map[string]time.Time{}, running: map[string]string{}, migrateFate: "Complete", now: h.clock.Now, played: map[string]string{}, podFates: map[string]podFate{}}

	h.cfg = releaseapplier.Config{
		PinnedRoot:       h.repo.pinnedRoot,
		Channel:          release.ChannelStable,
		Policy:           releaseverifier.UpdatePolicyAuto,
		ReleaseVersion:   "1.0.0",
		Namespace:        h.updaterNS,
		Render:           releaseverifier.RenderOptions{NamespaceMap: h.namespaceMap()},
		Holder:           applierHolder,
		StepPollInterval: 5 * time.Millisecond,
		WatchPeriod:      time.Millisecond,
		Now:              h.clock.Now,
	}
	h.restart(configure...)
	return h
}

func (h *applierHarness) serveNewRoot(mode releasetrust.LogProofMode) {
	h.t.Helper()
	h.repo = newTestReleaseRepo(h.t, time.Now())
	h.repo.logMode = mode
	h.repo.writeRoot(1, h.repo.now.Add(365*24*time.Hour), h.repo.rootKeys[:2])
	h.repo.pinnedRoot = slices.Clone(h.repo.files["metadata/1.root.json"])
	h.feed, h.httpRepo = newLiveFeedServer(h.t, h.repo)
}

func (h *applierHarness) switchPinnedRoot() {
	h.t.Helper()
	h.serveNewRoot(releasetrust.LogProofRequired)
	h.restart(func(cfg *releaseapplier.Config) { cfg.PinnedRoot = h.repo.pinnedRoot })
}

func (h *applierHarness) pinnedFingerprint() string {
	return string(release.DigestBytes(h.repo.pinnedRoot))
}

func (h *applierHarness) grantApplierRBAC() {
	h.t.Helper()
	h.apiServer, h.caFile, h.tokenFile = k8stest.ServiceAccountAccess(h.t, h.updaterNS, applierServiceAccount)
	applyRoleAndBindingForSubject(h.t, h.updaterNS, "release-applier-updater", h.updaterNS, applierServiceAccount, releaseapplier.UpdaterNamespaceRBACRules())
	for _, ns := range h.platformNamespaces() {
		applyRoleAndBindingForSubject(h.t, ns, "release-applier-platform", h.updaterNS, applierServiceAccount, releaseapplier.PlatformNamespaceRBACRules())
	}
	client, err := k8sclient.NewFromFiles(h.apiServer, h.tokenFile, h.caFile)
	if err != nil {
		h.t.Fatalf("applier client: %v", err)
	}
	h.applierClient = client
	waitReleaseCRDReady(h.t, client, h.updaterNS)
	waitApprovalCRDReady(h.t, client, h.updaterNS)
	eventually(h.t, "a list of ClusterSpecs", func(ctx context.Context) bool {
		_, st, err := client.Get(ctx, h.clusterSpecPath())
		return err == nil && st == http.StatusOK
	})
}

func (h *applierHarness) platformNamespaces() []string {
	return []string{h.issuerNS, h.storageNS, h.computeNS}
}

func (h *applierHarness) namespaceMap() map[string]string {
	return map[string]string{"issuer": h.issuerNS, "storage": h.storageNS, "compute": h.computeNS}
}

func (h *applierHarness) charts() releaseverifier.ChartSource {
	return releaseverifier.NewRepoChartSource(h.httpRepo, "charts")
}

func (h *applierHarness) newApplier(cfg releaseapplier.Config) *releaseapplier.Applier {
	h.t.Helper()
	applier, err := releaseapplier.NewApplier(cfg, releaseapplier.Dependencies{
		Repo:        h.httpRepo,
		Charts:      h.charts(),
		State:       releaseapplier.NewK8sStateStore(h.applierClient, h.updaterNS),
		Facts:       installconfig.NewK8sReader(h.applierClient, h.updaterNS, ""),
		KubeVersion: releaseverifier.NewK8sKubeVersionReader(h.applierClient),
		Releases:    releaseverifier.NewK8sReleaseStore(h.applierClient, h.updaterNS),
		Approvals:   releaseverifier.NewK8sReleaseApprovalStore(h.applierClient, h.updaterNS),
		AllowList:   releaseverifier.NewK8sAllowListStore(h.applierClient, h.updaterNS, releaseverifier.AllowListObjectName),
		Cluster:     releaseapplier.NewK8sCluster(h.applierClient),
		Events:      releaseverifier.NewK8sEventRecorderFor(h.applierClient, h.updaterNS, applierHolder, releaseapplier.PlatformStateKind, releaseapplier.EventSource, h.clock.Now),
	})
	if err != nil {
		h.t.Fatalf("NewApplier: %v", err)
	}
	return applier
}

func installing(version string) func(*releaseapplier.Config) {
	return func(cfg *releaseapplier.Config) { cfg.ReleaseVersion = version }
}

func (h *applierHarness) restart(configure ...func(*releaseapplier.Config)) {
	h.t.Helper()
	for _, change := range configure {
		change(&h.cfg)
	}
	h.applier = h.newApplier(h.cfg)
}

type testRelease struct {
	manifest  release.Manifest
	templates map[string]string
}

func (r *testRelease) addMigration(migration release.Migration) {
	migration.ID = fmt.Sprintf("%04d-app", len(r.manifest.Migrations)+1)
	migration.Component = "app"
	migration.Job = "migrate"
	r.manifest.Migrations = append(r.manifest.Migrations, migration)
}

func irreversibleMigration(r *testRelease) {
	r.addMigration(release.Migration{Class: release.MigrationIrreversible})
}

const settingsYAML = `apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: {{ .Release.Namespace }}
data:
  domain: {{ .Values.install.domain | quote }}
`

const claimYAML = `apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data
  namespace: {{ .Release.Namespace }}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 1Gi}}
`

const networkPolicyYAML = `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web
  namespace: {{ .Release.Namespace }}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/component: web}}
  policyTypes: [Ingress]
`

func appImage(digest string) string {
	return "ghcr.io/allodium-co/app@" + digest
}

func deploymentYAML(name, image string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: ` + name + `
  namespace: {{ .Release.Namespace }}
  labels: {helm.sh/chart: "{{ .Chart.Name }}-{{ .Chart.Version }}"}
spec:
  replicas: 2
  selector: {matchLabels: {app.kubernetes.io/component: ` + name + `}}
  template:
    metadata: {labels: {app.kubernetes.io/component: ` + name + `}}
    spec:
      containers: [{name: main, image: "` + image + `", env: [{name: RELEASE, value: "{{ .Chart.Version }}"}]}]
`
}

func jobYAML(name string) string {
	return `apiVersion: batch/v1
kind: Job
metadata:
  name: ` + name + `
  namespace: {{ .Release.Namespace }}
spec:
  template:
    metadata: {labels: {app.kubernetes.io/component: ` + name + `}}
    spec:
      restartPolicy: Never
      containers: [{name: main, image: "` + appImage(appDigest) + `"}]
`
}

func packTestChart(t *testing.T, version string, templates map[string]string) ([]byte, release.Chart) {
	t.Helper()
	const name = "app"
	files := map[string]string{"Chart.yaml": "apiVersion: v2\nname: " + name + "\nversion: " + version + "\n"}
	for template, content := range templates {
		files["templates/"+template+".yaml"] = content
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, path := range slices.Sorted(maps.Keys(files)) {
		content := []byte(files[path])
		if err := tw.WriteHeader(&tar.Header{Name: name + "/" + path, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatalf("write tar header %s: %v", path, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("write tar body %s: %v", path, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes(), release.Chart{Name: name, Version: version, Digest: release.DigestBytes(buf.Bytes())}
}

func (h *applierHarness) publish(version string, sequence int64, changes ...func(*testRelease)) release.Digest {
	h.t.Helper()
	r := &testRelease{
		manifest: sampleManifest(version, sequence, 1),
		templates: map[string]string{
			"settings": settingsYAML,
			"claim":    claimYAML,
			"network":  networkPolicyYAML,
			"web":      deploymentYAML("web", appImage(appDigest)),
			"prepare":  jobYAML("prepare"),
			"migrate":  jobYAML("migrate"),
		},
	}
	r.manifest.Disruption = release.DisruptionNone
	r.manifest.Components[0].Name = "app"
	r.manifest.Components[0].Images = []release.Image{{Name: "app", Digest: release.Digest(appDigest), Origin: release.OriginFirstParty}}
	r.manifest.Steps = []release.Step{
		{Name: "prepare-app", Kind: release.StepJob, Component: "app", Job: "prepare"},
		{Name: "apply-app", Kind: release.StepApply, Component: "app"},
		{Name: "wait-app", Kind: release.StepWait, Component: "app"},
		{Name: "migrate-app", Kind: release.StepJob, Component: "app", Job: "migrate"},
	}
	for _, change := range changes {
		change(r)
	}
	raw, chart := packTestChart(h.t, version, r.templates)
	r.manifest.Components[0].Chart = &chart
	h.feed.mu.Lock()
	defer h.feed.mu.Unlock()
	h.repo.files["charts/app-"+version+".tgz"] = raw
	target := h.repo.publishRelease(r.manifest, h.repo.targetKeys[:2], true)
	return target.Digest()
}

func (h *applierHarness) changeFeed(change func(repo *testReleaseRepo)) {
	h.t.Helper()
	h.feed.mu.Lock()
	defer h.feed.mu.Unlock()
	change(h.repo)
}

func (h *applierHarness) hold(digest release.Digest) {
	h.t.Helper()
	h.changeFeed(func(repo *testReleaseRepo) { repo.hold(digest) })
}

func (h *applierHarness) liftHold(digest release.Digest) {
	h.t.Helper()
	h.changeFeed(func(repo *testReleaseRepo) { repo.liftHold(digest) })
}

func (h *applierHarness) pin(root []byte) {
	h.t.Helper()
	h.repo.pinnedRoot = root
	h.restart(func(cfg *releaseapplier.Config) { cfg.PinnedRoot = root })
}

func (h *applierHarness) resetFloorForPinnedRoot() {
	h.t.Helper()
	h.restart(func(cfg *releaseapplier.Config) { cfg.ResetFloorForRoot = h.pinnedFingerprint() })
}

func (h *applierHarness) resetSetting() string {
	return releaseapplier.ResetFloorVariable + "=" + h.pinnedFingerprint()
}

func (h *applierHarness) offerOnlyOlder(version string, sequence int64, digest release.Digest, hidden string) {
	h.t.Helper()
	h.remove(h.releasePath(hidden))
	h.forgePromotion(version, sequence, digest)
	h.forgeAllowList(appDigest)
}

func (h *applierHarness) serve(repo *testReleaseRepo) {
	h.feed.mu.Lock()
	defer h.feed.mu.Unlock()
	h.feed.repo = repo
}

func (h *applierHarness) verifierPoll() {
	h.t.Helper()
	h.poll(h.newVerifier())
}

func (h *applierHarness) poll(v *releaseverifier.Verifier) {
	h.t.Helper()
	if _, err := v.PollOnce(timeout(h.t, 30*time.Second)); err != nil {
		h.t.Fatalf("verifier PollOnce: %v", err)
	}
}

func (h *applierHarness) newVerifier() *releaseverifier.Verifier {
	h.t.Helper()
	running := cmp.Or(h.configuredVersion, versionBeforeUpdater)
	if state, found := h.findState(); found && state.Status.Applied != nil {
		running = state.Status.Applied.Version
	}
	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot:         h.repo.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     running,
			UpdatePolicy:       h.cfg.Policy,
			ReleaseVersion:     h.cfg.ReleaseVersion,
			PlatformNamespaces: h.platformNamespaces(),
			Render:             releaseverifier.RenderOptions{NamespaceMap: h.namespaceMap()},
			InstallConfig:      installconfig.NewK8sReader(h.verifierClient, h.updaterNS, ""),
			KubeVersion:        releaseverifier.NewK8sKubeVersionReader(h.verifierClient),
			PolicyGate:         h.gate,
			Approvals:          releaseverifier.NewK8sReleaseApprovalStore(h.verifierClient, h.updaterNS),
			AllowList:          releaseverifier.NewK8sAllowListStore(h.verifierClient, h.updaterNS, releaseverifier.AllowListObjectName),
			Pods:               releaseverifier.NewK8sPodReader(h.verifierClient),
			Workloads:          releaseverifier.NewK8sWorkloadReader(h.verifierClient),
			Installed:          releaseverifier.NewK8sInstalledReleaseReader(h.verifierClient, h.updaterNS),
			Now:                h.clock.Now,
		},
		h.httpRepo,
		h.charts(),
		releaseverifier.NewK8sReleaseStore(h.verifierClient, h.updaterNS),
		releaseverifier.NewK8sClusterReader(h.verifierClient),
		releaseverifier.NewK8sEventRecorder(h.verifierClient, h.updaterNS, "verifier-0", h.clock.Now),
		releaseverifier.NewMetrics(),
	)
	if err != nil {
		h.t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func (h *applierHarness) offer(version string, sequence int64, changes ...func(*testRelease)) release.Digest {
	h.t.Helper()
	digest := h.publish(version, sequence, changes...)
	h.verifierPoll()
	if rel := getReleaseFromEnvtest(h.t, h.updaterNS, releaseverifier.ReleaseObjectName(version)); rel.Status.Gate == nil || !rel.Status.Gate.Promoted {
		h.t.Fatalf("the verifier did not promote %s: %+v", version, rel.Status)
	}
	return digest
}

func (h *applierHarness) updaterPath(resource, name string) string {
	return "/apis/" + releaseverifier.APIVersion + "/namespaces/" + h.updaterNS + "/" + resource + "/" + name
}

func (h *applierHarness) releasePath(version string) string {
	return h.updaterPath(releaseverifier.ReleaseResource, releaseverifier.ReleaseObjectName(version))
}

func (h *applierHarness) statePath() string {
	return h.updaterPath(releaseapplier.PlatformStateResource, releaseapplier.PlatformStateObjectName)
}

func (h *applierHarness) factsPath() string {
	return configMapResource.item(h.updaterNS, installconfig.ConfigMapName)
}

func (h *applierHarness) forgePromotion(version string, sequence int64, digest release.Digest) {
	h.t.Helper()
	store := releaseverifier.NewK8sReleaseStore(h.admin, h.updaterNS)
	if _, err := store.Upsert(timeout(h.t, 15*time.Second), releaseverifier.Release{
		APIVersion: releaseverifier.APIVersion,
		Kind:       releaseverifier.ReleaseKind,
		Metadata:   releaseverifier.ObjectMeta{Name: releaseverifier.ReleaseObjectName(version), Namespace: h.updaterNS},
		Spec:       releaseverifier.ReleaseSpec{Version: version, Sequence: sequence, Channel: string(release.ChannelStable), Digest: string(digest)},
		Status: releaseverifier.ReleaseStatus{
			Phase:         releaseverifier.PhaseAvailable,
			Verified:      true,
			Version:       version,
			Sequence:      sequence,
			Channel:       string(release.ChannelStable),
			Digest:        string(digest),
			LastCheckedAt: h.clock.Now().Format(time.RFC3339),
			Gate:          &releaseverifier.PolicyGateStatus{Promoted: true},

			PinnedRootFingerprint: h.pinnedFingerprint(),
		},
	}); err != nil {
		h.t.Fatalf("forge promotion of %s: %v", version, err)
	}
}

func (h *applierHarness) forgeAllowList(digests ...string) {
	h.t.Helper()
	components := make(map[string][]string)
	for _, ns := range h.platformNamespaces() {
		for _, component := range []string{"web", "prepare", "migrate"} {
			components[releaseverifier.AllowListKey(ns, component)] = digests
		}
	}
	raw, err := json.Marshal(map[string]any{"spec": map[string]any{"components": components}})
	if err != nil {
		h.t.Fatalf("marshal allow-list: %v", err)
	}
	h.patch(h.updaterPath(releaseverifier.ImageAllowListResource, releaseverifier.AllowListObjectName), string(raw))
}

func (h *applierHarness) approve(version string, digest release.Digest, cosignature string) {
	h.t.Helper()
	store := releaseverifier.NewK8sReleaseApprovalStore(h.admin, h.updaterNS)
	if _, err := store.Create(timeout(h.t, 15*time.Second), releaseverifier.ReleaseApproval{
		Metadata: releaseverifier.ObjectMeta{Name: releaseverifier.ReleaseApprovalObjectName(version) + "-" + strings.TrimPrefix(string(digest), "sha256:")[:8] + "-" + strings.TrimPrefix(h.pinnedFingerprint(), "sha256:")[:8]},
		Spec:     releaseverifier.ReleaseApprovalSpec{Version: version, Digest: string(digest), Cosignature: cosignature, PinnedRootFingerprint: h.pinnedFingerprint()},
	}); err != nil {
		h.t.Fatalf("create ReleaseApproval for %s: %v", version, err)
	}
}

func (h *applierHarness) changeDomain(domain string) {
	h.t.Helper()
	h.facts.Domain = domain
	upsertInstallConfigMap(h.t, h.updaterNS, h.facts, false)
}

func (h *applierHarness) findState() (releaseapplier.PlatformState, bool) {
	h.t.Helper()
	state, found, err := releaseapplier.NewK8sStateStore(h.admin, h.updaterNS).Get(timeout(h.t, 15*time.Second))
	if err != nil {
		h.t.Fatalf("read PlatformState: %v", err)
	}
	return state, found
}

func (h *applierHarness) status() releaseapplier.PlatformStatus {
	h.t.Helper()
	state, found := h.findState()
	if !found {
		h.t.Fatal("no PlatformState exists")
	}
	return state.Status
}

func (h *applierHarness) withKubelet(act func(ctx context.Context)) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), applierTickBudget)
	defer cancel()
	kubeletCtx, stop := context.WithCancel(ctx)
	failed := make(chan error, 1)
	go func() { failed <- h.kubelet.run(kubeletCtx) }()
	act(ctx)
	stop()
	if err := <-failed; err != nil {
		h.t.Fatalf("fake kubelet: %v", err)
	}
}

func (h *applierHarness) tick() releaseapplier.PlatformStatus {
	h.t.Helper()
	h.withKubelet(func(ctx context.Context) {
		if _, err := h.applier.Tick(ctx); err != nil {
			h.t.Errorf("applier Tick: %v", err)
		}
	})
	return h.status()
}

func (h *applierHarness) wantApplied(version string) releaseapplier.PlatformStatus {
	h.t.Helper()
	status := h.tick()
	if status.Phase != releaseapplier.PhaseIdle || status.Applied == nil || status.Applied.Version != version {
		h.t.Fatalf("status = %s/%s %q applied %+v, want Idle with %s applied", status.Phase, status.Reason, status.Message, status.Applied, version)
	}
	return status
}

func (h *applierHarness) wantRefused(reason string) releaseapplier.PlatformStatus {
	h.t.Helper()
	return h.wantEnded(releaseapplier.PhaseBlocked, reason)
}

func (h *applierHarness) wantEnded(phase releaseapplier.Phase, reason string) releaseapplier.PlatformStatus {
	h.t.Helper()
	status := h.tick()
	if status.Phase != phase || status.Reason != reason {
		h.t.Fatalf("status = %s/%s %q, want %s/%s", status.Phase, status.Reason, status.Message, phase, reason)
	}
	return status
}

func (h *applierHarness) observeWorkloads() {
	h.t.Helper()
	for _, ns := range h.platformNamespaces() {
		for _, resource := range []kubeResource{deploymentResource, statefulResource} {
			eventually(h.t, "every "+resource.kind+" in "+ns+" observed", func(ctx context.Context) bool {
				workloads, err := h.list(ctx, resource, ns)
				if err != nil {
					h.t.Fatal(err)
				}
				pending := slices.DeleteFunc(workloads, func(workload kubeObject) bool {
					return workload.Status.ObservedGeneration == workload.Metadata.Generation
				})
				for _, workload := range pending {
					if err := h.kubelet.rollOut(ctx, resource, workload); err != nil {
						h.t.Fatal(err)
					}
				}
				return len(pending) == 0
			})
		}
	}
}

func (h *applierHarness) platform() map[string]string {
	h.t.Helper()
	h.observeWorkloads()
	return h.versions(h.platformNamespaces()...)
}

func (h *applierHarness) wantPlatform(before map[string]string) {
	h.t.Helper()
	if after := h.platform(); !maps.Equal(before, after) {
		h.t.Fatalf("platform objects changed:\nbefore %v\nafter  %v", before, after)
	}
}

func (h *applierHarness) wantEmptyPlatform() {
	h.t.Helper()
	h.wantPlatform(map[string]string{})
}
