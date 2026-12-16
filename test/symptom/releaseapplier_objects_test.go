package symptom

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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

func configMapYAML(name, namespace string) string {
	return "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + name + "\n  namespace: " + namespace + "\ndata: {k: v}\n"
}

func TestApplierRefusesAWholeReleaseForOneForeignObject(t *testing.T) {
	t.Parallel()
	unlisted := "sha256:" + strings.Repeat("f", 64)
	cases := map[string]func(h *applierHarness, unrelated string) string{
		"another platform namespace": func(h *applierHarness, _ string) string { return configMapYAML("stray", h.storageNS) },
		"the updater namespace":      func(h *applierHarness, _ string) string { return configMapYAML("stray", h.updaterNS) },
		"an unrelated namespace":     func(_ *applierHarness, unrelated string) string { return configMapYAML("stray", unrelated) },
		"an image the manifest does not list": func(*applierHarness, string) string {
			return deploymentYAML("web2", appImage(unlisted))
		},
		"a Secret": func(*applierHarness, string) string {
			return "apiVersion: v1\nkind: Secret\nmetadata:\n  name: stray\n  namespace: {{ .Release.Namespace }}\nstringData: {k: v}\n"
		},
	}
	for name, foreign := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			unrelated := k8stest.Namespace(t)
			everywhere := append(h.platformNamespaces(), h.updaterNS, unrelated)
			before := h.versions(everywhere...)
			digest := h.publish("1.0.0", 1, func(r *testRelease) { r.templates["foreign"] = foreign(h, unrelated) })
			h.forgePromotion("1.0.0", 1, digest)
			h.forgeAllowList(appDigest, unlisted)
			h.patch(h.updaterPath(releaseverifier.ImageAllowListResource, releaseverifier.AllowListObjectName), `{"spec":{"extra":["`+unlisted+`"]}}`)
			h.wantRefused(releaseapplier.ReasonObjectRefused)
			if after := h.versions(everywhere...); !reflect.DeepEqual(before, after) {
				t.Errorf("objects changed from %v to %v", before, after)
			}
		})
	}
}

func TestApplierRemovesWhatTheNextReleaseDrops(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.create(configMapResource.collection(h.computeNS), map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "operator-notes"}, "data": map[string]string{"k": "v"},
	})
	h.create(deploymentResource.collection(h.computeNS), map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "operator-tool"},
		"spec": map[string]any{
			"replicas": 0,
			"selector": map[string]any{"matchLabels": map[string]string{"app": "tool"}},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]string{"app": "tool"}},
				"spec":     map[string]any{"containers": []any{map[string]string{"name": "main", "image": "example.com/tool:1"}}},
			},
		},
	})
	h.offer("1.0.0", 1, func(r *testRelease) {
		r.templates["old-settings"] = configMapYAML("old-settings", "{{ .Release.Namespace }}")
		r.templates["old-web"] = deploymentYAML("old-web", appImage(appDigest))
		r.templates["old-data"] = strings.ReplaceAll(claimYAML, "name: data", "name: old-data")
	})
	h.wantApplied("1.0.0")
	claim := h.get(claimResource, h.computeNS, "old-data")
	h.get(configMapResource, h.computeNS, "old-settings")
	h.get(deploymentResource, h.computeNS, "old-web")
	notes := h.get(configMapResource, h.computeNS, "operator-notes")

	h.offer("1.0.1", 2)
	h.wantApplied("1.0.1")
	if _, found := h.find(configMapResource, h.computeNS, "old-settings"); found {
		t.Error("ConfigMap old-settings is still there")
	}
	if _, found := h.find(deploymentResource, h.computeNS, "old-web"); found {
		t.Error("Deployment old-web is still there")
	}
	if kept := h.get(claimResource, h.computeNS, "old-data"); kept.Metadata.UID != claim.Metadata.UID || kept.Metadata.DeletionTimestamp != "" {
		t.Errorf("PersistentVolumeClaim old-data = %+v, want it kept", kept.Metadata)
	}
	if kept := h.get(configMapResource, h.computeNS, "operator-notes"); kept.Metadata.ResourceVersion != notes.Metadata.ResourceVersion {
		t.Error("the operator's ConfigMap changed")
	}
	if kept := h.get(deploymentResource, h.computeNS, "operator-tool"); len(kept.Metadata.Labels) != 0 {
		t.Errorf("the operator's Deployment changed: %+v", kept.Metadata)
	}
}

func TestApplierReportsHandEditsWithoutRevertingThem(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	if drift := h.checkedDrift(); drift.Drifted {
		t.Fatalf("drift of an untouched install = %+v", drift)
	}
	h.patch(deploymentResource.item(h.computeNS, "web")+"?fieldManager=kubectl-edit",
		`{"spec":{"template":{"spec":{"containers":[{"name":"main","image":"example.com/hotfix:1","env":[{"name":"RELEASE","value":"patched"}]}]}}}}`)
	h.remove(netpolResource.item(h.computeNS, "web"))
	h.withRolledOutPlatform()
	before := h.platform()

	h.clock.advance(6 * time.Minute)
	drift := h.checkedDrift()
	var named []string
	for _, object := range drift.Objects {
		named = append(named, object.Kind+"/"+object.Name)
	}
	slices.Sort(named)
	if want := []string{"Deployment/web", "NetworkPolicy/web"}; !drift.Drifted || !slices.Equal(named, want) {
		t.Errorf("drift = %v (drifted %t), want %v", named, drift.Drifted, want)
	}
	h.wantPlatform(before)
}

func (h *applierHarness) checkedDrift() releaseapplier.Drift {
	h.t.Helper()
	status := h.tick()
	if status.Drift == nil {
		h.t.Fatalf("no drift was reported, status = %+v", status)
	}
	return *status.Drift
}

func (h *applierHarness) withRolledOutPlatform() {
	h.t.Helper()
	ctx := timeout(h.t, 15*time.Second)
	for _, ns := range h.platformNamespaces() {
		if err := h.kubelet.sync(ctx, ns); err != nil {
			h.t.Fatalf("roll out %s: %v", ns, err)
		}
	}
}

func TestApplierKeepsWhatOtherManagersOwn(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	web := deploymentResource.item(h.computeNS, "web")
	h.patch(web+"/scale?fieldManager=kubectl", `{"spec":{"replicas":5}}`)
	h.patch(web+"?fieldManager=team-tool", `{"metadata":{"annotations":{"team.example.com/owner":"data"},"labels":{"team":"data"}}}`)
	h.withRolledOutPlatform()

	h.clock.advance(6 * time.Minute)
	if drift := h.checkedDrift(); drift.Drifted {
		t.Errorf("a scaled and annotated Deployment is reported as drift: %+v", drift.Objects)
	}
	h.offer("1.0.1", 2)
	h.wantApplied("1.0.1")
	live := h.get(deploymentResource, h.computeNS, "web")
	if live.Spec.Replicas != 5 {
		t.Errorf("replicas = %d after the next release, want 5", live.Spec.Replicas)
	}
	if live.Metadata.Annotations["team.example.com/owner"] != "data" || live.Metadata.Labels["team"] != "data" {
		t.Errorf("metadata of another manager was removed: %+v", live.Metadata)
	}
}

func (h *applierHarness) wantLiveDomain(want string) {
	h.t.Helper()
	if got := h.get(configMapResource, h.computeNS, "settings").Data["domain"]; got != want {
		h.t.Errorf("live domain = %q, want %q", got, want)
	}
}

func TestChangedFactsReachTheInstalledRelease(t *testing.T) {
	t.Parallel()
	t.Run("without promotion or approval", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.Policy = releaseverifier.UpdatePolicyApprove })
		digest := h.offer("1.0.0", 1)
		h.approve("1.0.0", digest, "")
		first := h.wantApplied("1.0.0")
		migrate := h.get(jobResource, h.computeNS, "migrate").Metadata.UID
		prepare := h.get(jobResource, h.computeNS, "prepare").Metadata.UID
		h.remove(h.releasePath("1.0.0"))
		h.withdrawApprovals()

		h.changeDomain("moved.acme.internal")
		if status := h.wantApplied("1.0.0"); status.Applied.ConfigHash == first.Applied.ConfigHash {
			t.Error("the applied config hash did not change")
		}
		h.wantLiveDomain("moved.acme.internal")
		if h.get(jobResource, h.computeNS, "migrate").Metadata.UID == migrate || h.get(jobResource, h.computeNS, "prepare").Metadata.UID == prepare {
			t.Error("the Jobs did not run again with the new facts")
		}
	})
	t.Run("not once the release is revoked", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		digest := h.offer("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.feed.mu.Lock()
		h.repo.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: h.repo.now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{{Version: "1.0.0", Sequence: 1, Digest: digest, MinReplacementSequence: 2, Reason: "bad build", RevokedAt: h.repo.now.Format(time.RFC3339)}},
		}, h.repo.rootKeys[:2])
		h.feed.mu.Unlock()
		before := h.platform()
		h.changeDomain("moved.acme.internal")
		h.wantRefused(string(releasetrust.ReasonRevoked))
		h.wantPlatform(before)
	})
	t.Run("with a workload only the new facts switch on", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		h.offer("1.0.0", 1, func(r *testRelease) {
			r.templates["rotate"] = `{{- if eq .Values.install.domain "rotating.acme.internal" }}` + "\n" + deploymentYAML("rotate", appImage(appDigest)) + "{{- end }}\n"
		})
		h.wantApplied("1.0.0")
		h.gate = releaseverifier.U1PolicyGate{}
		h.publish("1.0.1", 2)
		createEnvtestPod(t, h.computeNS, "pending", "tool", "tool", "example.com/tool:latest")
		h.verifierPoll()
		h.changeDomain("rotating.acme.internal")
		h.wantRefused(releaseapplier.ReasonImageNotAllowed)
		h.verifierPoll()
		h.wantApplied("1.0.0")
		h.get(deploymentResource, h.computeNS, "rotate")
	})
	t.Run("while the next release is blocked", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		h.offer("1.0.0", 1)
		first := h.wantApplied("1.0.0")
		next := h.offer("1.0.1", 2, irreversibleMigration)
		h.wantRefused(releaseapplier.ReasonApprovalMissing)
		h.changeDomain("moved.acme.internal")
		status := h.wantRefused(releaseapplier.ReasonApprovalMissing)
		if status.Target.Digest != string(next) || status.Applied.Version != "1.0.0" || status.Applied.ConfigHash == first.Applied.ConfigHash {
			t.Errorf("target = %+v applied = %+v", status.Target, status.Applied)
		}
		h.wantLiveDomain("moved.acme.internal")
		h.approve("1.0.1", next, "")
		h.wantApplied("1.0.1")
	})
}

func fullPlatformStatus() releaseapplier.PlatformStatus {
	const at = "2026-12-15T12:00:00Z"
	digest := "sha256:" + strings.Repeat("a", 64)
	applied := func(version string, sequence int64) *releaseapplier.AppliedRelease {
		return &releaseapplier.AppliedRelease{Version: version, Sequence: sequence, Digest: digest, Channel: "stable", RootFingerprint: digest, ConfigHash: digest, AppliedAt: at}
	}
	return releaseapplier.PlatformStatus{
		Phase:         releaseapplier.PhaseFailed,
		Reason:        "job_failed",
		Message:       "message",
		Target:        &releaseapplier.Target{Version: "1.0.2", Digest: digest},
		LastCheckedAt: at,
		Lock:          &releaseapplier.Lock{Holder: "a", RenewedAt: at},
		Floors:        []releaseapplier.Floor{{RootFingerprint: digest, ActiveRootFingerprint: digest, Sequence: 2, Digest: digest}},
		FeedRecords: []releaseapplier.FeedRecord{{
			RootFingerprint: digest, ActiveRootFingerprint: digest, RootVersion: 1, TargetsVersion: 2, RevocationsVersion: 1,
			TimestampVersions: []releaseapplier.RoleVersion{{Version: 4, Keys: []string{digest}}},
			SnapshotVersions:  []releaseapplier.RoleVersion{{Version: 3, Keys: []string{digest}}},
		}},
		Applied:         applied("1.0.1", 2),
		PreviousApplied: applied("1.0.0", 1),
		Operation: &releaseapplier.Operation{
			ID: "op", Trigger: releaseapplier.TriggerRollback, Version: "1.0.2", Sequence: 3, Digest: digest, Channel: "stable",
			RootFingerprint: digest, ConfigHash: digest, StartedAt: at, StepIndex: 2, StepName: "migrate-app", StepStartedAt: at,
			BlockedReason: releaseapplier.ReasonUnschedulable, LastBlockedUID: "uid-1", RunningCompute: []string{"wh-1"}, AgentReconciledAt: at,
			PointOfNoReturn: "0001-app",
		},
		Failure:   &releaseapplier.Failure{Version: "1.0.2", Digest: digest, ConfigHash: digest, Step: "migrate-app", Reason: "job_failed", Message: "message", FailedAt: at, RetryToken: "1"},
		Rollback:  &releaseapplier.Rollback{Version: "1.0.3", Sequence: 4, Digest: digest, RootFingerprint: digest, Reason: "job_failed", Message: "message", StartedAt: at},
		Inventory: []releaseapplier.InventoryEntry{{Component: "app", APIVersion: "v1", Kind: "ConfigMap", Namespace: "ns", Name: "settings"}},
		Drift: &releaseapplier.Drift{CheckedAt: at, Version: "1.0.1", Drifted: true, DriftedCount: 1, Objects: []releaseverifier.ObjectDiff{{
			Component: "app", APIVersion: "v1", Kind: "ConfigMap", Namespace: "ns", Name: "settings",
			Action: releaseverifier.DiffActionUpdate, Adoption: releaseverifier.AdoptionDrifted, HelmRelease: "old", Changes: []releaseverifier.FieldDiff{{Path: "data.k", Live: "a", Desired: "b"}},
		}}},
	}
}

func emptyFields(path string, value reflect.Value) []string {
	switch value.Kind() {
	case reflect.Pointer:
		if value.IsNil() {
			return []string{path}
		}
		return emptyFields(path, value.Elem())
	case reflect.Slice:
		if value.Len() == 0 {
			return []string{path}
		}
		return emptyFields(path+"[]", value.Index(0))
	case reflect.Struct:
		var empty []string
		for i := range value.NumField() {
			empty = append(empty, emptyFields(path+"."+value.Type().Field(i).Name, value.Field(i))...)
		}
		return empty
	default:
		if value.IsZero() {
			return []string{path}
		}
		return nil
	}
}

func TestPlatformStateSchemaKeepsTheWholeStatus(t *testing.T) {
	t.Parallel()
	chart, err := os.ReadFile(filepath.Join("..", "..", "charts", "allodium-agent", "crds", "platformstate.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	module, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "modules", "crds", "crds", "platformstate.yaml"))
	if err != nil || string(module) != string(chart) {
		t.Errorf("the module does not ship the chart's PlatformState CRD: %v", err)
	}

	admin := k8stest.Client(t)
	ns := k8stest.Namespace(t)
	store := releaseapplier.NewK8sStateStore(admin, ns)
	state, err := store.Create(timeout(t, 15*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	state.Status = fullPlatformStatus()
	if empty := emptyFields("status", reflect.ValueOf(state.Status)); len(empty) != 0 {
		t.Fatalf("the sample status leaves %v empty, so pruning them would go unnoticed", empty)
	}
	if _, err := store.ReplaceStatus(timeout(t, 15*time.Second), state); err != nil {
		t.Fatal(err)
	}
	stored, _, err := store.Get(timeout(t, 15*time.Second))
	if err != nil || !reflect.DeepEqual(stored.Status, state.Status) {
		t.Errorf("stored status = %+v (%v), want %+v", stored.Status, err, state.Status)
	}

	unseen := stored
	unseen.Status.FeedRecords = []releaseapplier.FeedRecord{{
		RootFingerprint: state.Status.Applied.Digest, ActiveRootFingerprint: state.Status.Applied.Digest, RootVersion: 1,
		TimestampVersions: []releaseapplier.RoleVersion{}, SnapshotVersions: []releaseapplier.RoleVersion{},
	}}
	if stored, err = store.ReplaceStatus(timeout(t, 15*time.Second), unseen); err != nil || !reflect.DeepEqual(stored.Status.FeedRecords, unseen.Status.FeedRecords) {
		t.Errorf("a record of a root whose feed was never read = %+v (%v), want %+v", stored.Status.FeedRecords, err, unseen.Status.FeedRecords)
	}

	stored.Status.Applied.Digest = "sha256:short"
	if _, err := store.ReplaceStatus(timeout(t, 15*time.Second), stored); err == nil || !strings.Contains(err.Error(), "status.applied.digest") {
		t.Errorf("malformed digest: %v, want a rejection naming status.applied.digest", err)
	}
	second := []byte(`{"apiVersion":"` + releaseverifier.APIVersion + `","kind":"PlatformState","metadata":{"name":"other"}}`)
	body, st, err := admin.PostWithResponse(timeout(t, 15*time.Second), "/apis/"+releaseverifier.APIVersion+"/namespaces/"+ns+"/platformstates", second)
	if err != nil || st != http.StatusUnprocessableEntity || !strings.Contains(string(body), "named platform") {
		t.Errorf("a PlatformState named other: HTTP %d, %v: %s", st, err, body)
	}
}

type accessQuestion struct {
	Namespace   string `json:"namespace"`
	Verb        string `json:"verb"`
	Group       string `json:"group,omitempty"`
	Resource    string `json:"resource"`
	Subresource string `json:"subresource,omitempty"`
	Name        string `json:"name,omitempty"`
}

func mayAccess(t *testing.T, client *k8sclient.Client, question accessQuestion) bool {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"apiVersion": "authorization.k8s.io/v1",
		"kind":       "SelfSubjectAccessReview",
		"spec":       map[string]any{"resourceAttributes": question},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, st, err := client.PostWithResponse(timeout(t, 15*time.Second), "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", raw)
	if err != nil || st != http.StatusCreated {
		t.Fatalf("access review %+v: HTTP %d, %v", question, st, err)
	}
	var review struct {
		Status struct {
			Allowed bool `json:"allowed"`
		} `json:"status"`
	}
	if err := json.Unmarshal(body, &review); err != nil {
		t.Fatal(err)
	}
	return review.Status.Allowed
}

func TestUpdaterIdentitiesHoldOnlyTheirOwnRights(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	group := releaseverifier.APIGroup
	write := []string{"create", "update", "patch", "delete"}
	ask := func(client *k8sclient.Client, ns, group, resource, subresource string, want bool, verbs ...string) {
		t.Helper()
		for _, verb := range verbs {
			question := accessQuestion{Namespace: ns, Verb: verb, Group: group, Resource: resource, Subresource: subresource}
			if got := mayAccess(t, client, question); got != want {
				t.Errorf("%+v allowed = %t, want %t", question, got, want)
			}
		}
	}
	for _, ns := range append(h.platformNamespaces(), h.updaterNS) {
		ask(h.applierClient, ns, "", "secrets", "", false, append(write, "get", "list", "watch")...)
		ask(h.applierClient, ns, "", "serviceaccounts", "", false, write...)
		ask(h.applierClient, ns, "", "serviceaccounts", "token", false, "create")
		ask(h.applierClient, ns, "rbac.authorization.k8s.io", "roles", "", false, append(write, "bind", "escalate")...)
		ask(h.applierClient, ns, "rbac.authorization.k8s.io", "rolebindings", "", false, write...)
		ask(h.applierClient, ns, "networking.k8s.io", "ingresses", "", false, write...)
		ask(h.applierClient, ns, "", "pods", "", false, write...)
		ask(h.applierClient, ns, "", "pods", "exec", false, "create", "get")
		ask(h.applierClient, ns, "", "pods", "log", false, "get")
		ask(h.applierClient, ns, "", "persistentvolumeclaims", "", false, "update", "patch", "delete")
	}
	for _, resource := range []string{releaseverifier.ReleaseResource, releaseverifier.ImageAllowListResource, releaseverifier.ReleaseApprovalResource} {
		ask(h.applierClient, h.updaterNS, group, resource, "", true, "get", "list")
		ask(h.applierClient, h.updaterNS, group, resource, "", false, write...)
		ask(h.applierClient, h.updaterNS, group, resource, "status", false, write...)
	}
	for _, ns := range h.platformNamespaces() {
		ask(h.applierClient, ns, "", "pods", "", true, "list")
		ask(h.applierClient, ns, "", "pods", "", false, "get", "watch")
		for resource, group := range map[string]string{"replicasets": "apps", "events": "", "clusterspecs": group} {
			ask(h.applierClient, ns, group, resource, "", true, "list")
			ask(h.applierClient, ns, group, resource, "", false, append(write, "get", "watch")...)
			ask(h.applierClient, ns, group, resource, "status", false, write...)
		}
	}
	ask(h.applierClient, h.updaterNS, "", "pods", "", false, "get", "list", "watch")
	ask(h.applierClient, h.updaterNS, "", "configmaps", "", false, write...)
	ask(h.applierClient, h.updaterNS, "", "events", "", true, "create")
	ask(h.applierClient, h.updaterNS, "", "events", "", false, "get", "list", "watch", "update", "patch", "delete")
	ask(h.applierClient, h.computeNS, "", "events", "", false, write...)
	ask(h.applierClient, h.computeNS, "apps", "deployments", "", true, "get", "create", "patch", "delete")
	ask(h.verifierClient, h.updaterNS, group, releaseapplier.PlatformStateResource, "", false, write...)
	ask(h.verifierClient, h.updaterNS, group, releaseapplier.PlatformStateResource, "status", false, write...)

	factsName := accessQuestion{Namespace: h.updaterNS, Verb: "get", Resource: "configmaps", Name: installconfig.ConfigMapName}
	if !mayAccess(t, h.applierClient, factsName) {
		t.Error("the applier cannot read install-config")
	}
	factsName.Verb = "patch"
	if mayAccess(t, h.applierClient, factsName) {
		t.Error("the applier may change install-config")
	}

	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	refusedWrites := []struct {
		name   string
		client *k8sclient.Client
		path   string
		patch  string
	}{
		{"the applier promotes a release", h.applierClient, h.releasePath("1.0.0") + "/status", `{"status":{"gate":{"promoted":true}}}`},
		{"the applier changes a volume claim", h.applierClient, claimResource.item(h.computeNS, "data"), `{"metadata":{"labels":{"a":"b"}}}`},
		{"the verifier lowers the floor", h.verifierClient, h.statePath() + "/status", `{"status":{"floors":null}}`},
	}
	for _, refused := range refusedWrites {
		if err := refused.client.Patch(timeout(t, 15*time.Second), refused.path, []byte(refused.patch)); err == nil || !strings.Contains(err.Error(), "403") {
			t.Errorf("%s: %v, want HTTP 403", refused.name, err)
		}
	}
	if st, err := h.applierClient.Post(timeout(t, 15*time.Second), secretResource.collection(h.computeNS), []byte(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"stolen"}}`)); err != nil || st != http.StatusForbidden {
		t.Errorf("the applier creates a Secret: HTTP %d, %v, want 403", st, err)
	}
}
