package symptom

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const keptByTheTest = "symptom.example.com/kept"

var sidecarDigest = "sha256:" + strings.Repeat("5", 64)

func (h *applierHarness) wantAdoptedWithoutARestart() {
	h.t.Helper()
	h.withRolledOutPlatform()
	installed := h.installedObjects()
	h.wantTakenOver(h.wantApplied("1.0.0"))
	h.wantNothingRestarted(installed)
}

func (h *applierHarness) reinstallWithHelm(digest release.Digest, resource kubeResource, name string) {
	h.t.Helper()
	manifest := h.manifestOf(digest)
	for _, component := range manifest.Components {
		for _, object := range h.helmObjects(manifest, component, installedRevision) {
			if object["kind"] == resource.kind && at(object, "metadata", "name") == name {
				h.createAsHelm(component.Chart.Name, h.namespaceMap()[component.Namespace], object)
				return
			}
		}
	}
	h.t.Fatalf("the release renders no %s %s", resource.kind, name)
}

func TestAnObjectAClusterPolicyWouldChangeIsNotAdopted(t *testing.T) {
	t.Parallel()
	const marker = "policy.example.com/stamp"
	for name, tc := range map[string]struct {
		mutation clusterMutation
		object   string
		field    string
	}{
		"the pod template of a Deployment": {
			clusterMutation{"apps", deploymentResource, []string{"UPDATE"},
				`Object{spec: Object.spec{template: Object.spec.template{metadata: Object.spec.template.metadata{annotations: {"` + marker + `": "hush"}}}}}`},
			"web", "spec.template.metadata.annotations",
		},
		"the labels of a ConfigMap": {
			clusterMutation{"", configMapResource, []string{"UPDATE"}, `Object{metadata: Object.metadata{labels: {"` + marker + `": "hush"}}}`},
			"settings", "metadata.labels." + marker,
		},
		"the labels of a finished Job": {
			clusterMutation{"batch", jobResource, []string{"UPDATE"}, `Object{metadata: Object.metadata{labels: {"` + marker + `": "hush"}}}`},
			"migrate", "metadata.labels." + marker,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			const firstRevisionNamesJobsAsRendered = 1
			h.installWithHelm(h.offer("1.0.0", 1, installable), firstRevisionNamesJobsAsRendered)
			removePolicy := h.installMutation(tc.mutation)
			h.waitUntilUpdatesCarry(tc.mutation.resource, tc.object, marker, true)

			h.wantNotAdoptable(tc.mutation.resource.kind+" "+h.computeNS+"/"+tc.object, "a cluster policy changes "+tc.field+" on update")
			if message := h.status().Message; strings.Contains(message, "hush") {
				t.Errorf("the message shows a value: %q", message)
			}

			removePolicy()
			h.waitUntilUpdatesCarry(tc.mutation.resource, tc.object, marker, false)
			h.wantAdoptedWithoutARestart()
		})
	}
}

func TestAJobWhosePodsAClusterPolicyWouldChangeIsNotAdoptedAndItsValuesStayPrivate(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	const firstRevisionNamesJobsAsRendered = 1
	h.installWithHelm(h.offer("1.0.0", 1, installable, func(r *testRelease) {
		r.templates["migrate"] = strings.Replace(helmJobYAML("migrate"), "containers: [{name: main,", `containers: [{name: main, env: [{name: PASSWORD, value: "hush"}],`, 1)
	}), firstRevisionNamesJobsAsRendered)
	job := h.raw(jobResource, h.computeNS, "migrate")
	if raw, err := json.Marshal(job); err != nil || !strings.Contains(string(raw), "hush") {
		t.Fatalf("control: the Job carries no value to keep private: %s, %v", raw, err)
	}
	removePolicy := h.installMutation(clusterMutation{"batch", jobResource, []string{"UPDATE"},
		`Object{spec: Object.spec{template: Object.spec.template{metadata: Object.spec.template.metadata{annotations: {"policy.example.com/stamp": "on"}}}}}`})
	h.waitUntilUpdatesSucceed(jobResource, "migrate", false)

	h.wantNotAdoptable("Job "+h.computeNS+"/migrate", "a cluster policy changes an immutable field on update")
	if message := h.status().Message; strings.Contains(message, "hush") {
		t.Errorf("the message shows a value: %q", message)
	}

	removePolicy()
	h.waitUntilUpdatesSucceed(jobResource, "migrate", true)
	h.wantAdoptedWithoutARestart()
}

func (h *applierHarness) restoreOwnershipRecord(resource kubeResource, name string) {
	h.t.Helper()
	path := resource.item(h.computeNS, name)
	h.patch(path, `{"metadata":{"managedFields":[{}]}}`)
	identity, err := json.Marshal(map[string]any{
		"apiVersion": h.raw(resource, h.computeNS, name)["apiVersion"], "kind": resource.kind, "metadata": map[string]any{"name": name},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	if body, st, err := h.admin.ServerSideApply(timeout(h.t, 15*time.Second), path, identity, k8sclient.ApplyOptions{FieldManager: "operator"}); err != nil || st != http.StatusOK {
		h.t.Fatalf("apply %s: HTTP %d, %v: %s", path, st, err, body)
	}
}

func TestAnObjectWithoutItsOwnershipRecordIsNotAdopted(t *testing.T) {
	t.Parallel()
	partial := `{"manager":"kubectl-edit","operation":"Update","apiVersion":"v1","fieldsType":"FieldsV1","fieldsV1":{"f:data":{"f:domain":{}}}}`
	for name, tc := range map[string]struct {
		resource kubeResource
		object   string
		record   string
		lacking  string
	}{
		"a ConfigMap with a cleared record":  {configMapResource, "settings", `{}`, "its ownership record lacks 2 field(s), such as data.domain"},
		"a ConfigMap with a partial record":  {configMapResource, "settings", partial, "its ownership record lacks 1 field(s), such as data.legacy"},
		"a Deployment with a cleared record": {deploymentResource, "web", `{}`, "such as metadata.labels.helm.sh/chart"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			h.installWithHelm(h.offer("1.0.0", 1, installable, func(r *testRelease) { r.templates["settings"] += "  legacy: \"on\"\n" }), installedRevision)
			h.patch(tc.resource.item(h.computeNS, tc.object), `{"metadata":{"managedFields":[`+tc.record+`]}}`)
			h.wantNotAdoptable(tc.resource.kind+" "+h.computeNS+"/"+tc.object, tc.lacking)

			h.restoreOwnershipRecord(tc.resource, tc.object)
			h.wantAdoptedWithoutARestart()

			h.offer("1.1.0", 2, installable)
			h.wantApplied("1.1.0")
			if data := h.get(configMapResource, h.computeNS, "settings").Data; data["legacy"] != "" || data["domain"] == "" {
				t.Errorf("settings after the next release = %v, want them without legacy", data)
			}
		})
	}
}

func TestAnObjectBeingDeletedIsNotAdopted(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		resource kubeResource
		object   string
		expires  bool
	}{
		"a claim":              {claimResource, "data", false},
		"a Deployment":         {deploymentResource, "web", false},
		"the newest setup Job": {jobResource, "migrate-r5", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			digest := h.offer("1.0.0", 1, installable)
			h.installWithHelm(digest, installedRevision)
			path := tc.resource.item(h.computeNS, tc.object)
			h.patch(path, `{"metadata":{"finalizers":["`+keptByTheTest+`"]}}`)
			h.remove(path)
			h.withRolledOutPlatform()
			if h.get(tc.resource, h.computeNS, tc.object).Metadata.DeletionTimestamp == "" {
				t.Fatal("control: the object is not being deleted")
			}
			h.wantNotAdoptable(tc.resource.kind + " " + h.computeNS + "/" + tc.object + " (is being deleted)")

			h.patch(path, `{"metadata":{"finalizers":null}}`)
			if !tc.expires {
				h.reinstallWithHelm(digest, tc.resource, tc.object)
			}
			h.wantAdoptedWithoutARestart()
		})
	}
}

func (h *applierHarness) editAllowList(spec map[string]any) {
	h.t.Helper()
	raw, err := json.Marshal(map[string]any{"spec": spec})
	if err != nil {
		h.t.Fatal(err)
	}
	h.patch(h.updaterPath(releaseverifier.ImageAllowListResource, releaseverifier.AllowListObjectName), string(raw))
}

func (h *applierHarness) wantSidecarRefusedUntilAllowed() {
	h.t.Helper()
	problem := "Deployment " + h.computeNS + "/web (container proxy runs " + sidecarDigest + ", which no signed release lists for it; updater_extra_allowed_digests can allow it)"
	h.wantNotAdoptable(problem)
	h.editAllowList(map[string]any{"verified": map[string]any{releaseverifier.AllowListKey(h.computeNS, "other"): []string{appDigest, sidecarDigest}}})
	h.wantNotAdoptable(problem)
	h.editAllowList(map[string]any{"extra": []string{sidecarDigest}})
	h.wantAdoptedWithoutARestart()
}

func (h *applierHarness) wantUnpinnedSidecarRefused(image string) {
	h.t.Helper()
	h.wantNotAdoptable("Deployment " + h.computeNS + "/web (container proxy runs " + image + ", which is not pinned by a digest; pin it and allow the digest in updater_extra_allowed_digests)")
}

func (h *applierHarness) injectContainer(field, image string) (stop func()) {
	h.t.Helper()
	stop = h.installMutation(clusterMutation{"apps", deploymentResource, []string{"CREATE", "UPDATE"},
		`Object{spec: Object.spec{template: Object.spec.template{spec: Object.spec.template.spec{` + field + `: [
			Object.spec.template.spec.` + field + `{name: "proxy", image: "` + image + `"}]}}}}`})
	h.waitUntilNewDeploymentsCarry(image, true)
	return stop
}

func TestASidecarInjectedWhileHelmInstalledIsNotAdopted(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"containers", "initContainers"} {
		t.Run("among the "+field+" until its digest is allowed", func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			digest := h.offer("1.0.0", 1, installable)
			h.injectContainer(field, appImage(sidecarDigest))
			h.installWithHelm(digest, installedRevision)
			h.wantSidecarRefusedUntilAllowed()
		})
	}
	t.Run("as long as only a tag names it", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		digest := h.offer("1.0.0", 1, installable)
		const tagged = "example.com/proxy:1.2"
		stopInjecting := h.injectContainer("containers", tagged)
		h.installWithHelm(digest, installedRevision)
		h.wantUnpinnedSidecarRefused(tagged)

		stopInjecting()
		h.waitUntilNewDeploymentsCarry(tagged, false)
		h.patch(h.web(), `{"spec":{"template":{"spec":{"containers":[{"name":"main","image":"`+appImage(appDigest)+`","env":[{"name":"RELEASE","value":"1.0.0"}]}]}}}}`)
		h.wantAdoptedWithoutARestart()
	})
}

type ownedPod struct {
	name       string
	labels     map[string]string
	replicaSet string
	images     map[string]string
}

func podOfWeb(images map[string]string) ownedPod {
	return ownedPod{"web-abc-0", map[string]string{"app.kubernetes.io/component": "web", "pod-template-hash": "abc"}, "web-abc", images}
}

func (h *applierHarness) runPod(pod ownedPod) (path string) {
	h.t.Helper()
	meta := map[string]any{"name": pod.name, "labels": pod.labels}
	if pod.replicaSet != "" {
		meta["ownerReferences"] = []any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": pod.replicaSet, "uid": "uid-of-" + pod.replicaSet, "controller": true}}
	}
	var containers []any
	for name, image := range pod.images {
		containers = append(containers, map[string]string{"name": name, "image": image})
	}
	h.create(podResource.collection(h.computeNS), map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": map[string]any{"containers": containers}})
	path = podResource.item(h.computeNS, pod.name)
	h.patch(path+"/status", `{"status":{"phase":"Running"}}`)
	return path
}

func TestASidecarOnlyThePodsCarryIsNotAdopted(t *testing.T) {
	t.Parallel()
	t.Run("until its digest is allowed", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
		h.runPod(podOfWeb(map[string]string{"main": appImage(appDigest), "proxy": appImage(sidecarDigest)}))
		h.wantSidecarRefusedUntilAllowed()
	})
	t.Run("as long as only a tag names it", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
		const tagged = "docker.io/istio/proxyv2:1.2"
		pod := h.runPod(podOfWeb(map[string]string{"main": appImage(appDigest), "proxy": tagged}))
		h.wantUnpinnedSidecarRefused(tagged)
		h.remove(pod)
		h.wantAdoptedWithoutARestart()
	})
}

func TestPodsTheAgentStartedDoNotBlockTheAdoption(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
	unlisted := map[string]string{"main": appImage(sidecarDigest)}
	for _, pod := range []ownedPod{
		{"notebook", map[string]string{"app.kubernetes.io/component": "marimo"}, "", unlisted},
		{"trino-x-def-0", map[string]string{"app.kubernetes.io/component": "trino-coordinator", "pod-template-hash": "def"}, "trino-x-def", unlisted},
		{"labelled-as-web", map[string]string{"app.kubernetes.io/component": "web", "pod-template-hash": "def"}, "trino-y-def", unlisted},
	} {
		h.runPod(pod)
	}
	h.wantAdoptedWithoutARestart()
}

func TestThePlatformsOwnPodsDoNotBlockTheAdoptionWhenNoReleaseIsRecordedAsVerified(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
	h.runPod(podOfWeb(map[string]string{"main": appImage(appDigest)}))
	h.editAllowList(map[string]any{"verifiedReleases": nil})
	if spec := getEnvtestImageAllowListSpec(t, h.updaterNS, releaseverifier.AllowListObjectName); len(spec.VerifiedReleases) != 0 || len(spec.Verified) == 0 {
		t.Fatalf("control: allow-list = %+v, want the release's images listed but no release recorded", spec)
	}
	h.wantAdoptedWithoutARestart()
}

func TestAnApplierThatMayNotListPodsAdoptsNothing(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
	h.setPodListing(false)
	h.wantNotAdoptable(`the applier may not list pods in ` + h.computeNS + `: it needs the right "list" on "pods" there to check the images that run`)
	h.setPodListing(true)
	h.wantAdoptedWithoutARestart()
}
