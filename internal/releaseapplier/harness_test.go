package releaseapplier

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	updaterNamespace = "tenant-updater"
	computeNamespace = "tenant-compute"

	statePath       = "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/tenant-updater/platformstates/platform"
	releasesPath    = "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/tenant-updater/releases"
	approvalsPath   = "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/tenant-updater/releaseapprovals"
	allowListPath   = "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/tenant-updater/imageallowlists/" + releaseverifier.AllowListObjectName
	eventsPath      = "/api/v1/namespaces/tenant-updater/events"
	factsPath       = "/api/v1/namespaces/tenant-updater/configmaps/install-config"
	versionPath     = "/version"
	settingsPath    = "/api/v1/namespaces/tenant-compute/configmaps/settings"
	claimPath       = "/api/v1/namespaces/tenant-compute/persistentvolumeclaims/data"
	webPath         = "/apis/apps/v1/namespaces/tenant-compute/deployments/web"
	jobsPath        = "/apis/batch/v1/namespaces/tenant-compute/jobs"
	migratePath     = jobsPath + "/migrate"
	networkRulePath = "/apis/networking.k8s.io/v1/namespaces/tenant-compute/networkpolicies/web"
)

var appImage = "sha256:" + strings.Repeat("1", 64)

const settingsTemplate = `apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: {{ .Release.Namespace }}
data:
  domain: {{ .Values.install.domain | default "none" | quote }}
`

const claimTemplate = `apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data
  namespace: {{ .Release.Namespace }}
spec:
  resources: {requests: {storage: 1Gi}}
`

const networkRuleTemplate = `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web
  namespace: {{ .Release.Namespace }}
spec:
  podSelector: {matchLabels: {app: web}}
`

func webTemplate(image string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: {{ .Release.Namespace }}
  labels: {helm.sh/chart: "{{ .Chart.Name }}-{{ .Chart.Version }}"}
spec:
  replicas: 2
  selector: {matchLabels: {app.kubernetes.io/component: web}}
  template:
    metadata: {labels: {app.kubernetes.io/component: web}}
    spec:
      containers: [{name: web, image: "` + image + `"}]
`
}

func jobTemplate(name, image string) string {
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
      containers: [{name: run, image: "` + image + `"}]
`
}

func pinned(digest string) string {
	return "ghcr.io/allodium-co/app@" + digest
}

func standardTemplates() map[string]string {
	return map[string]string{
		"settings": settingsTemplate,
		"claim":    claimTemplate,
		"network":  networkRuleTemplate,
		"web":      webTemplate(pinned(appImage)),
		"migrate":  jobTemplate("migrate", pinned(appImage)),
	}
}

func standardSteps() []release.Step {
	return []release.Step{
		{Name: "apply-app", Kind: release.StepApply, Component: "app"},
		{Name: "migrate-app", Kind: release.StepJob, Component: "app", Job: "migrate"},
		{Name: "wait-app", Kind: release.StepWait, Component: "app"},
	}
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(time.Nanosecond)
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type harness struct {
	t       *testing.T
	api     *fakeAPI
	feed    *signedFeed
	charts  archiveSource
	clock   *testClock
	cfg     Config
	applier *Applier
}

func newHarness(t *testing.T, configure ...func(*Config)) *harness {
	t.Helper()
	return newHarnessWithRoot(t, releasetrust.LogProofRequired, configure...)
}

func newHarnessWithRoot(t *testing.T, mode releasetrust.LogProofMode, configure ...func(*Config)) *harness {
	t.Helper()
	clock := &testClock{now: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
	h := &harness{
		t:      t,
		api:    newFakeAPI(t),
		feed:   newSignedFeed(t, clock.Now(), mode),
		charts: archiveSource{},
		clock:  clock,
	}
	h.cfg = Config{
		PinnedRoot:       h.feed.pinnedRoot,
		Channel:          release.ChannelStable,
		Policy:           releaseverifier.UpdatePolicyAuto,
		ReleaseVersion:   "1.0.0",
		Namespace:        updaterNamespace,
		Holder:           "applier-a",
		StepPollInterval: time.Millisecond,
		WatchPeriod:      time.Nanosecond,
		Now:              clock.Now,
		Render: releaseverifier.RenderOptions{
			ImageRegistry: "ghcr.io/allodium-co",
			NamespaceMap: map[string]string{
				releaseverifier.NamespaceRoleIssuer:  "tenant-issuer",
				releaseverifier.NamespaceRoleStorage: "tenant-storage",
				releaseverifier.NamespaceRoleCompute: computeNamespace,
			},
		},
	}
	for _, change := range configure {
		change(&h.cfg)
	}
	h.restart()
	h.writeFacts("one.example.com", installconfig.HandoffReadyValue)
	h.api.put(t, versionPath, map[string]any{"gitVersion": "v1.33.2-eks-1"})
	h.allowImages(appImage)
	return h
}

func (h *harness) dependencies() Dependencies {
	client := h.api.client()
	return Dependencies{
		Repo:        h.feed,
		Charts:      h.charts,
		State:       NewK8sStateStore(client, updaterNamespace),
		Facts:       installconfig.NewK8sReader(client, updaterNamespace, ""),
		KubeVersion: releaseverifier.NewK8sKubeVersionReader(client),
		Releases:    releaseverifier.NewK8sReleaseStore(client, updaterNamespace),
		Approvals:   releaseverifier.NewK8sReleaseApprovalStore(client, updaterNamespace),
		AllowList:   releaseverifier.NewK8sAllowListStore(client, updaterNamespace, releaseverifier.AllowListObjectName),
		Cluster:     NewK8sCluster(client),
		Events:      releaseverifier.NewK8sEventRecorderFor(client, updaterNamespace, "applier-a", PlatformStateKind, EventSource, h.clock.Now),
	}
}

func (h *harness) restart() {
	h.t.Helper()
	applier, err := NewApplier(h.cfg, h.dependencies())
	if err != nil {
		h.t.Fatalf("NewApplier: %v", err)
	}
	h.applier = applier
}

func (h *harness) reconfigure(policy releaseverifier.UpdatePolicy, releaseVersion string) {
	h.t.Helper()
	h.cfg.Policy = policy
	h.cfg.ReleaseVersion = releaseVersion
	h.restart()
}

func (h *harness) turnOffAutomaticRollback() {
	h.t.Helper()
	h.cfg.DisableAutomaticRollback = true
	h.restart()
}

func installing(version string) func(*Config) {
	return func(cfg *Config) { cfg.ReleaseVersion = version }
}

func (h *harness) writeFacts(domain, ready string) {
	h.t.Helper()
	h.api.put(h.t, factsPath, map[string]any{"metadata": map[string]any{"name": "install-config"}, "data": map[string]string{
		installconfig.SchemaVersionKey: "1",
		installconfig.HandoffReadyKey:  ready,
		installconfig.InstallJSONKey:   `{"schemaVersion":1,"enabled":true,"domain":"` + domain + `"}`,
		installconfig.CRDRevisionKey:   "19",
		installconfig.ModuleVersionKey: "1.4.0",
	}})
}

func withRequirement(change func(r *release.Requirements)) releaseOption {
	return withManifest(func(m *release.Manifest) { change(&m.Requires) })
}

func forgetting(factKey string, require func(r *release.Requirements)) func(h *harness) {
	return func(h *harness) {
		h.api.edit(factsPath, func(object map[string]any) {
			if data, ok := object["data"].(map[string]any); ok {
				delete(data, factKey)
			}
		})
		h.publish("1.0.0", 1, withRequirement(require))
	}
}

func (h *harness) allowImages(digests ...string) {
	h.t.Helper()
	spec := h.allowList()
	spec["components"] = map[string][]string{
		computeNamespace + "__web":     digests,
		computeNamespace + "__migrate": digests,
	}
	h.writeAllowList(spec)
}

func (h *harness) allowList() map[string]any {
	object, _ := h.api.object(allowListPath)
	spec := maps.Clone(child(object, "spec"))
	if spec == nil {
		return map[string]any{}
	}
	return spec
}

func (h *harness) writeAllowList(spec map[string]any) {
	h.t.Helper()
	h.api.put(h.t, allowListPath, map[string]any{"metadata": map[string]any{"name": releaseverifier.AllowListObjectName}, "spec": spec})
}

func (h *harness) recordPromotion(sequence int64, digest string) {
	h.t.Helper()
	spec := h.allowList()
	recorded := maps.Clone(child(spec, "verifiedReleases"))
	if recorded == nil {
		recorded = map[string]any{}
	}
	recorded[digest] = releaseverifier.VerifiedRelease{
		PinnedRootFingerprint: string(release.DigestBytes(h.cfg.PinnedRoot)),
		Sequence:              sequence,
		Images:                map[string][]string{computeNamespace + "__web": {appImage}},
	}
	spec["verifiedReleases"] = recorded
	h.writeAllowList(spec)
}

func (h *harness) forgetPromotions() {
	h.t.Helper()
	spec := h.allowList()
	delete(spec, "verifiedReleases")
	h.writeAllowList(spec)
}

type releaseOption func(h *harness, m *release.Manifest)

func withTemplates(change func(templates map[string]string)) releaseOption {
	return func(h *harness, m *release.Manifest) {
		templates := standardTemplates()
		change(templates)
		m.Components[0].Chart = h.charts.add(h.t, m.Version, templates)
	}
}

func withManifest(change func(m *release.Manifest)) releaseOption {
	return func(_ *harness, m *release.Manifest) { change(m) }
}

func irreversible(m *release.Manifest) {
	m.Migrations = []release.Migration{{ID: "0001-drop", Component: "app", Job: "migrate", Class: release.MigrationIrreversible}}
}

func (h *harness) publish(version string, sequence int64, options ...releaseOption) string {
	h.t.Helper()
	manifest := release.Manifest{
		Schema:     release.CurrentSchemaVersion,
		Version:    version,
		Sequence:   sequence,
		Channel:    release.ChannelStable,
		Disruption: release.DisruptionNone,
		Source:     release.Source{Repo: "allodium-co/dataplane", Tag: "v" + version, Commit: strings.Repeat("a", 40)},
		Requires:   release.Requirements{Updater: 1},
		Components: []release.Component{{
			Name:      "app",
			Module:    release.ModuleBase,
			Namespace: releaseverifier.NamespaceRoleCompute,
			Images:    []release.Image{{Name: "app", Digest: release.Digest(appImage), Origin: release.OriginFirstParty}},
		}},
		Steps: standardSteps(),
	}
	withTemplates(func(map[string]string) {})(h, &manifest)
	for _, option := range options {
		option(h, &manifest)
	}
	digest := string(h.feed.publish(manifest))
	h.promote(version, sequence, digest)
	return digest
}

func releasePath(version string) string {
	return releasesPath + "/" + releaseverifier.ReleaseObjectName(version)
}

func (h *harness) promote(version string, sequence int64, digest string) {
	h.t.Helper()
	h.recordPromotion(sequence, digest)
	h.api.put(h.t, releasePath(version), releaseverifier.Release{
		Metadata: releaseverifier.ObjectMeta{Name: releaseverifier.ReleaseObjectName(version)},
		Status: releaseverifier.ReleaseStatus{
			Phase:         releaseverifier.PhaseAvailable,
			Verified:      true,
			Version:       version,
			Sequence:      sequence,
			Channel:       string(release.ChannelStable),
			Digest:        digest,
			LastCheckedAt: h.clock.Now().Format(time.RFC3339),
			Gate:          &releaseverifier.PolicyGateStatus{Promoted: true},

			PinnedRootFingerprint: string(release.DigestBytes(h.cfg.PinnedRoot)),
		},
	})
}

func (h *harness) approve(digest string) {
	h.t.Helper()
	const version = "1.0.0"
	name := releaseverifier.ReleaseApprovalObjectName(version)
	h.api.put(h.t, approvalsPath+"/"+name, releaseverifier.ReleaseApproval{
		Metadata: releaseverifier.ObjectMeta{Name: name},
		Spec:     releaseverifier.ReleaseApprovalSpec{Version: version, Digest: digest, PinnedRootFingerprint: string(release.DigestBytes(h.cfg.PinnedRoot))},
	})
}

func (h *harness) tick() PlatformStatus {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := h.applier.Tick(ctx); err != nil {
		h.t.Fatalf("Tick: %v", err)
	}
	return h.status()
}

func (h *harness) tickError() error {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := h.applier.Tick(ctx)
	if err == nil {
		h.t.Fatal("Tick succeeded, want an error")
	}
	return err
}

func (h *harness) status() PlatformStatus {
	h.t.Helper()
	object, found := h.api.object(statePath)
	if !found {
		h.t.Fatal("no PlatformState was written")
	}
	raw, err := json.Marshal(object)
	if err != nil {
		h.t.Fatal(err)
	}
	var state PlatformState
	if err := json.Unmarshal(raw, &state); err != nil {
		h.t.Fatal(err)
	}
	return state.Status
}

func (h *harness) editStatus(change func(status *PlatformStatus)) {
	h.t.Helper()
	status := h.status()
	change(&status)
	raw, err := json.Marshal(status)
	if err != nil {
		h.t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		h.t.Fatal(err)
	}
	h.api.edit(statePath, func(object map[string]any) { object["status"] = decoded })
}

func (h *harness) wantApplied(version string) PlatformStatus {
	h.t.Helper()
	status := h.tick()
	if status.Phase != PhaseIdle || status.Applied == nil || status.Applied.Version != version {
		h.t.Fatalf("status = %s/%s %q applied %+v, want Idle with %s applied", status.Phase, status.Reason, status.Message, status.Applied, version)
	}
	return status
}

func (h *harness) wantBlocked(reason string) PlatformStatus {
	h.t.Helper()
	status := h.tick()
	if status.Phase != PhaseBlocked || status.Reason != reason {
		h.t.Fatalf("status = %s/%s %q, want Blocked/%s", status.Phase, status.Reason, status.Message, reason)
	}
	return status
}

func (h *harness) wantFailed(reason string) PlatformStatus {
	h.t.Helper()
	status := h.tick()
	if status.Phase != PhaseFailed || status.Reason != reason || status.Failure == nil {
		h.t.Fatalf("status = %s/%s %q, want Failed/%s", status.Phase, status.Reason, status.Message, reason)
	}
	return status
}

func (h *harness) wantNoPlatformWrites() {
	h.t.Helper()
	if writes := h.api.platformWrites(); len(writes) != 0 {
		h.t.Fatalf("platform writes = %v, want none", writes)
	}
}

func (h *harness) wantWritten(write string, want bool) {
	h.t.Helper()
	if writes := h.api.platformWrites(); slices.Contains(writes, write) != want {
		h.t.Fatalf("writes %v contain %q = %t, want %t", writes, write, !want, want)
	}
}

func (h *harness) crashOn(verb, path string) {
	h.t.Helper()
	h.api.fail(verb, path, 503)
	if err := h.tickError(); errors.Is(err, ErrStateConflict) {
		h.t.Fatalf("Tick: %v, want the injected failure", err)
	}
	h.api.heal()
	h.api.forgetWrites()
}
