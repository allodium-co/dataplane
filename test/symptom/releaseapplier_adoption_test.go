package symptom

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/initsecrets"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/engine"
	"helm.sh/helm/v3/pkg/releaseutil"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
)

const (
	helmFieldManager  = "terraform-provider-helm_v3.0.2_x5"
	helmNameKey       = "meta.helm.sh/release-name"
	helmNamespaceKey  = "meta.helm.sh/release-namespace"
	restartedAtKey    = "kubectl.kubernetes.io/restartedAt"
	restartedAt       = "2026-12-01T08:00:00Z"
	installedRevision = 5
)

var (
	serviceResource = kubeResource{"Service", "/api/v1", "services"}

	adoptedWithoutPatching = claimResource.kind
)

func (c cluster) raw(resource kubeResource, ns, name string) map[string]any {
	c.t.Helper()
	body, st, err := c.admin.Get(timeout(c.t, 15*time.Second), resource.item(ns, name))
	if err != nil || st != http.StatusOK {
		c.t.Fatalf("get %s %s/%s: HTTP %d, %v", resource.kind, ns, name, st, err)
	}
	var object map[string]any
	if err := json.Unmarshal(body, &object); err != nil {
		c.t.Fatal(err)
	}
	return object
}

func at(object map[string]any, path ...string) any {
	var value any = object
	for _, key := range path {
		fields, _ := value.(map[string]any)
		value = fields[key]
	}
	return value
}

func (h *applierHarness) manifestOf(digest release.Digest) release.Manifest {
	h.t.Helper()
	h.feed.mu.Lock()
	defer h.feed.mu.Unlock()
	for path, raw := range h.repo.files {
		if !strings.Contains(path, strings.TrimPrefix(string(digest), "sha256:")) || !strings.HasSuffix(path, ".json") {
			continue
		}
		var manifest release.Manifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			h.t.Fatal(err)
		}
		return manifest
	}
	h.t.Fatalf("the feed has no manifest %s", digest)
	return release.Manifest{}
}

func (h *applierHarness) helmObjects(manifest release.Manifest, component release.Component, revision int) []map[string]any {
	h.t.Helper()
	h.feed.mu.Lock()
	archive := h.repo.files["charts/"+component.Chart.Name+"-"+component.Chart.Version+".tgz"]
	h.feed.mu.Unlock()
	chart, err := loader.LoadArchive(bytes.NewReader(archive))
	if err != nil {
		h.t.Fatal(err)
	}
	values, err := h.facts.ToRenderValues()
	if err != nil {
		h.t.Fatal(err)
	}
	images := releaseverifier.BuildManifestImages(manifest, "")
	values["images"] = images
	global, _ := values["global"].(map[string]any)
	global = maps.Clone(global)
	if global == nil {
		global = map[string]any{}
	}
	global["images"] = images
	values["global"] = global
	if err := chartutil.ProcessDependenciesWithMerge(chart, values); err != nil {
		h.t.Fatal(err)
	}
	renderValues, err := chartutil.ToRenderValues(chart, values, chartutil.ReleaseOptions{
		Name: component.Chart.Name, Namespace: h.namespaceMap()[component.Namespace], Revision: revision, IsUpgrade: revision > 1, IsInstall: revision == 1,
	}, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	files, err := engine.Render(chart, renderValues)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.objectsAsHelmReadsThem(files)
}

func (h *applierHarness) objectsAsHelmReadsThem(files map[string]string) []map[string]any {
	h.t.Helper()
	maps.DeleteFunc(files, func(name, _ string) bool { return strings.HasSuffix(name, "NOTES.txt") })
	_, manifests, err := releaseutil.SortManifests(files, nil, releaseutil.InstallOrder)
	if err != nil {
		h.t.Fatal(err)
	}
	var stream strings.Builder
	for _, manifest := range manifests {
		stream.WriteString("---\n# Source: " + manifest.Name + "\n" + manifest.Content + "\n")
	}
	decoder := utilyaml.NewYAMLToJSONDecoder(strings.NewReader(stream.String()))
	var objects []map[string]any
	for {
		var object map[string]any
		err := decoder.Decode(&object)
		if errors.Is(err, io.EOF) {
			return objects
		}
		if err != nil {
			h.t.Fatal(err)
		}
		if object != nil {
			objects = append(objects, object)
		}
	}
}

func (h *applierHarness) createAsHelm(releaseName, ns string, object map[string]any) {
	h.t.Helper()
	meta := object["metadata"].(map[string]any)
	for field, added := range map[string]map[string]string{
		"labels":      {"app.kubernetes.io/managed-by": "Helm"},
		"annotations": {helmNameKey: releaseName, helmNamespaceKey: ns},
	} {
		entries, _ := meta[field].(map[string]any)
		if entries == nil {
			entries = map[string]any{}
		}
		for key, value := range added {
			entries[key] = value
		}
		meta[field] = entries
	}
	i := slices.IndexFunc(platformResources, func(r kubeResource) bool { return r.kind == object["kind"] })
	if i < 0 {
		h.t.Fatalf("the chart renders a %v", object["kind"])
	}
	h.create(platformResources[i].collection(ns)+"?fieldManager="+helmFieldManager, object)
}

func (h *applierHarness) installWithHelm(digest release.Digest, revision int) {
	h.t.Helper()
	manifest := h.manifestOf(digest)
	for _, component := range manifest.Components {
		ns := h.namespaceMap()[component.Namespace]
		for _, object := range h.helmObjects(manifest, component, revision) {
			h.createAsHelm(component.Chart.Name, ns, object)
		}
	}
	for _, ns := range h.platformNamespaces() {
		h.create(secretResource.collection(ns), map[string]any{
			"apiVersion": "v1", "kind": "Secret", "type": "helm.sh/release.v1",
			"metadata": map[string]any{"name": "sh.helm.release.v1.platform.v5"}, "stringData": map[string]string{"release": "state"},
		})
	}
	h.withRolledOutPlatform()
}

func (h *applierHarness) expireJob(name string) {
	h.t.Helper()
	path := jobResource.item(h.computeNS, name)
	if body, st, err := h.admin.DeleteWithOptions(timeout(h.t, 15*time.Second), path, k8sclient.DeleteOptions{PropagationPolicy: "Background"}); err != nil || st != http.StatusOK {
		h.t.Fatalf("delete %s: HTTP %d, %v: %s", path, st, err, body)
	}
}

type installedObject struct {
	resource kubeResource
	ns       string
	name     string
	before   map[string]any
}

func (o installedObject) String() string {
	return o.resource.kind + " " + o.ns + "/" + o.name
}

func (h *applierHarness) installedObjects() []installedObject {
	h.t.Helper()
	var out []installedObject
	for _, ns := range h.platformNamespaces() {
		for _, resource := range platformResources {
			listed, err := h.list(timeout(h.t, 15*time.Second), resource, ns)
			if err != nil {
				h.t.Fatal(err)
			}
			for _, item := range listed {
				out = append(out, installedObject{resource, ns, item.Metadata.Name, h.raw(resource, ns, item.Metadata.Name)})
			}
		}
	}
	return out
}

func (h *applierHarness) wantNothingRestarted(installed []installedObject) {
	h.t.Helper()
	if now := h.installedObjects(); len(now) != len(installed) {
		h.t.Errorf("%d objects exist after the adoption, want the %d Helm installed", len(now), len(installed))
	}
	for _, object := range installed {
		after := h.raw(object.resource, object.ns, object.name)
		for _, path := range [][]string{{"metadata", "uid"}, {"spec"}, {"data"}, {"binaryData"}} {
			if was, is := at(object.before, path...), at(after, path...); !reflect.DeepEqual(was, is) {
				h.t.Errorf("%s: %s changed from %v to %v", object, strings.Join(path, "."), was, is)
			}
		}
	}
}

func claimedByTheUpdater(object map[string]any) bool {
	entries, _ := at(object, "metadata", "managedFields").([]any)
	applied := slices.ContainsFunc(entries, func(raw any) bool {
		entry := raw.(map[string]any)
		return entry["manager"] == releaseapplier.FieldManager && entry["operation"] == "Apply"
	})
	return applied && at(object, "metadata", "labels", releaseverifier.OwnerLabelKey) == releaseverifier.OwnerLabelValue
}

func otherOwnersOfContent(object map[string]any) []string {
	var owners []string
	entries, _ := at(object, "metadata", "managedFields").([]any)
	for _, raw := range entries {
		entry := raw.(map[string]any)
		ownsContent := at(entry, "fieldsV1", "f:spec") != nil || at(entry, "fieldsV1", "f:data") != nil
		if ownsContent && (entry["manager"] != releaseapplier.FieldManager || entry["operation"] != "Apply") {
			owners = append(owners, entry["manager"].(string))
		}
	}
	return owners
}

func (h *applierHarness) wantTakenOver(status releaseapplier.PlatformStatus) {
	h.t.Helper()
	for _, entry := range status.Inventory {
		i := slices.IndexFunc(platformResources, func(r kubeResource) bool { return r.kind == entry.Kind })
		resource := platformResources[i]
		if _, found := h.find(resource, entry.Namespace, entry.Name); !found && entry.Kind == jobResource.kind {
			continue
		}
		object := h.raw(resource, entry.Namespace, entry.Name)
		if at(object, "metadata", "annotations", helmNameKey) == nil {
			h.t.Errorf("%s %s lost Helm's annotations", entry.Kind, entry.Name)
		}
		if entry.Kind == adoptedWithoutPatching {
			continue
		}
		if !claimedByTheUpdater(object) {
			h.t.Errorf("%s %s is not owned by the updater: %v", entry.Kind, entry.Name, at(object, "metadata"))
		}
		if others := otherOwnersOfContent(object); len(others) != 0 {
			h.t.Errorf("%s %s still has content owned by %v", entry.Kind, entry.Name, others)
		}
	}
}

func TestAdoptingAHelmInstallRestartsNothing(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, installing("1.3.0"))
	digest := h.publishShippedUmbrellas("1.3.0", 20)
	h.installWithHelm(digest, installedRevision)
	h.installFences()
	h.wantFencesActive()
	h.verifierPoll()
	h.approve("1.3.0", digest, "")

	installed := h.installedObjects()
	before := h.platform()
	events := len(h.kubelet.events())
	if !slices.ContainsFunc(installed, func(o installedObject) bool {
		return o.resource == jobResource && strings.HasSuffix(o.name, "-r5")
	}) {
		t.Fatal("control: no setup Job carries the Helm revision in its name")
	}

	status := h.wantApplied("1.3.0")
	h.wantNothingRestarted(installed)
	h.wantTakenOver(status)
	if ran := h.kubelet.events()[events:]; len(ran) != 0 {
		t.Errorf("workloads ran during the adoption: %+v", ran)
	}
	for _, ns := range h.platformNamespaces() {
		for _, resource := range []kubeResource{deploymentResource, statefulResource} {
			workloads, err := h.list(timeout(t, 15*time.Second), resource, ns)
			if err != nil {
				t.Fatal(err)
			}
			for _, workload := range workloads {
				if mark := workload.Metadata.Annotations[releaseapplier.NoReturnAnnotation]; mark != "1.3.0@"+string(digest) {
					t.Errorf("%s %s/%s carries mark %q after the adoption", resource.kind, ns, workload.Metadata.Name, mark)
				}
			}
		}
	}
	after := h.platform()
	for name, version := range before {
		if strings.HasPrefix(name, secretResource.kind) && after[name] != version {
			t.Errorf("%s changed", name)
		}
	}
	if status.Applied.Digest != string(digest) || status.Operation != nil || len(status.Inventory) == 0 {
		t.Errorf("applied = %+v operation = %+v inventory of %d", status.Applied, status.Operation, len(status.Inventory))
	}
	if len(status.Floors) != 1 || status.Floors[0].Sequence != 20 {
		t.Errorf("floors = %+v, want the release's sequence 20", status.Floors)
	}

	if status = h.wantApplied("1.3.0"); status.Drift == nil || status.Drift.Drifted {
		t.Errorf("drift after the adoption = %+v, want none", status.Drift)
	}
	h.wantPlatform(after)
}

const serviceYAML = `apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: {{ .Release.Namespace }}
spec:
  selector: {app.kubernetes.io/component: web}
  ports: [{name: http, port: 80}, {name: metrics, port: 9090}]
`

func helmJobYAML(name string) string {
	versioned := name + `{{ if gt (int .Release.Revision) 1 }}-r{{ .Release.Revision }}{{ end }}`
	manifest := strings.Replace(jobYAML(name), "name: "+name+"\n", "name: "+versioned+"\n", 1)
	return strings.Replace(manifest, "spec:\n", "spec:\n  ttlSecondsAfterFinished: 86400\n", 1)
}

func installable(r *testRelease) {
	r.templates["service"] = serviceYAML
	r.templates["prepare"] = helmJobYAML("prepare")
	r.templates["migrate"] = helmJobYAML("migrate")
}

func (h *applierHarness) web() string {
	return deploymentResource.item(h.computeNS, "web")
}

func (h *applierHarness) wantNotAdoptable(object string, details ...string) {
	h.t.Helper()
	before := h.platform()
	status := h.wantRefused(releaseapplier.ReasonNotAdoptable)
	for _, part := range append([]string{object}, details...) {
		if !strings.Contains(status.Message, part) {
			h.t.Errorf("message = %q, want it to contain %q", status.Message, part)
		}
	}
	if status.Applied != nil || status.Operation != nil {
		h.t.Errorf("applied = %+v operation = %+v, want none", status.Applied, status.Operation)
	}
	h.wantPlatform(before)
}

func TestAHelmInstallThatDiffersFromTheReleaseIsNotAdopted(t *testing.T) {
	t.Parallel()
	container := `{"name":"main","image":"` + appImage(appDigest) + `","env":[{"name":"RELEASE","value":"1.0.0"}]}`
	podSpec := func(spec string) string { return `{"spec":{"template":{"spec":` + spec + `}}}` }
	restored := podSpec(`{"containers":[` + container + `]}`)
	cases := map[string]struct {
		revision int
		change   func(h *applierHarness)
		undo     func(h *applierHarness)
		object   string
		details  []string
	}{
		"an environment variable changed": {
			change: func(h *applierHarness) {
				h.patch(h.web(), podSpec(`{"containers":[{"name":"main","image":"`+appImage(appDigest)+`","env":[{"name":"RELEASE","value":"hush"}]}]}`))
			},
			undo:   func(h *applierHarness) { h.patch(h.web(), restored) },
			object: "Deployment %s/web", details: []string{"spec.template.spec.containers[name=main].env[name=RELEASE].value"},
		},
		"an image changed": {
			change: func(h *applierHarness) {
				h.patch(h.web(), podSpec(`{"containers":[`+strings.Replace(container, appImage(appDigest), "example.com/hotfix:1", 1)+`]}`))
			},
			undo:   func(h *applierHarness) { h.patch(h.web(), restored) },
			object: "Deployment %s/web", details: []string{"spec.template.spec.containers[name=main].image"},
		},
		"a sidecar added": {
			change: func(h *applierHarness) {
				h.patch(h.web(), podSpec(`{"containers":[`+container+`,{"name":"proxy","image":"example.com/proxy:1"}]}`))
			},
			undo:   func(h *applierHarness) { h.patch(h.web(), restored) },
			object: "Deployment %s/web", details: []string{"spec.template.spec.containers[name=proxy]"},
		},
		"a node selector added": {
			change: func(h *applierHarness) { h.patch(h.web(), podSpec(`{"nodeSelector":{"disk":"ssd"}}`)) },
			undo:   func(h *applierHarness) { h.patch(h.web(), podSpec(`{"nodeSelector":null}`)) },
			object: "Deployment %s/web", details: []string{"spec.template.spec.nodeSelector"},
		},
		"a ConfigMap key added": {
			change: func(h *applierHarness) {
				h.patch(configMapResource.item(h.computeNS, "settings"), `{"data":{"extra":"hush"}}`)
			},
			undo: func(h *applierHarness) {
				h.patch(configMapResource.item(h.computeNS, "settings"), `{"data":{"extra":null}}`)
			},
			object: "ConfigMap %s/settings", details: []string{"data.extra"},
		},
		"a Service deleted": {
			change: func(h *applierHarness) { h.remove(serviceResource.item(h.computeNS, "web")) },
			object: "Service %s/web", details: []string{"missing"},
		},
		"Service ports reordered": {
			change: func(h *applierHarness) {
				h.patch(serviceResource.item(h.computeNS, "web"), `{"spec":{"ports":[{"name":"metrics","port":9090},{"name":"http","port":80}]}}`)
			},
			undo: func(h *applierHarness) {
				h.patch(serviceResource.item(h.computeNS, "web"), `{"spec":{"ports":[{"name":"http","port":80},{"name":"metrics","port":9090}]}}`)
			},
			object: "Service %s/web", details: []string{"the order of a list"},
		},
		"an object the release does not render": {
			change: func(h *applierHarness) {
				h.createAsHelm("app", h.computeNS, map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "orphan"}})
			},
			undo:   func(h *applierHarness) { h.remove(configMapResource.item(h.computeNS, "orphan")) },
			object: "ConfigMap %s/orphan", details: []string{"is installed by Helm but not rendered by the release"},
		},
		"the newest setup Job failed": {
			change: func(h *applierHarness) {
				job := h.raw(jobResource, h.computeNS, "migrate-r5")
				h.createAsHelm("app", h.computeNS, map[string]any{
					"apiVersion": "batch/v1", "kind": "Job", "metadata": map[string]any{"name": "migrate-r6"},
					"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
						"restartPolicy": "Never", "containers": at(job, "spec", "template", "spec", "containers"),
					}}},
				})
				now := time.Now().UTC().Format(time.RFC3339)
				h.patch(jobResource.item(h.computeNS, "migrate-r6")+"/status", `{"status":{"startTime":"`+now+`","failed":1,"conditions":[
					{"type":"FailureTarget","status":"True","lastTransitionTime":"`+now+`"},{"type":"Failed","status":"True","lastTransitionTime":"`+now+`"}]}}`)
			},
			undo:   func(h *applierHarness) { h.expireJob("migrate-r6") },
			object: "Job %s/migrate-r6", details: []string{"failed"},
		},
		"a setup Job still running": {
			revision: 1,
			change:   func(*applierHarness) {},
			undo:     func(h *applierHarness) { h.kubelet.setMigrateFate("Complete") },
			object:   "Job %s/migrate", details: []string{"is still running"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			digest := h.offer("1.0.0", 1, installable)
			revision := installedRevision
			if tc.revision != 0 {
				revision = tc.revision
				h.kubelet.setMigrateFate("")
			}
			h.installWithHelm(digest, revision)
			tc.change(h)
			h.withRolledOutPlatform()
			h.wantNotAdoptable(strings.ReplaceAll(tc.object, "%s", h.computeNS), tc.details...)
			if message := h.status().Message; strings.Contains(message, "hush") {
				t.Errorf("the message shows a value: %q", message)
			}
			if tc.undo == nil {
				return
			}
			tc.undo(h)
			h.withRolledOutPlatform()
			installed := h.installedObjects()
			h.wantTakenOver(h.wantApplied("1.0.0"))
			h.wantNothingRestarted(installed)
		})
	}
}

func TestAdoptionKeepsWhatOperatorsChangedOnPurpose(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
	h.patch(h.web()+"/scale?fieldManager=kubectl", `{"spec":{"replicas":5}}`)
	h.patch(h.web()+"?fieldManager=team-tool", `{"metadata":{"annotations":{"team.example.com/owner":"data"},"labels":{"team":"data"}}}`)
	h.patch(h.web()+"?fieldManager=kubectl-rollout", `{"spec":{"template":{"metadata":{"annotations":{"`+restartedAtKey+`":"`+restartedAt+`"}}}}}`)
	h.patch(h.web()+"?fieldManager=certificate-job", `{"spec":{"template":{"metadata":{"annotations":{"`+initsecrets.TLSSHA256Annotation+`":"renewed"}}}}}`)
	for _, job := range []string{"prepare-r5", "migrate-r5"} {
		h.expireJob(job)
	}
	h.withRolledOutPlatform()
	wantKept := func(when string) {
		t.Helper()
		web := h.raw(deploymentResource, h.computeNS, "web")
		for path, want := range map[string]any{
			"spec/replicas": float64(5),
			"metadata/annotations/team.example.com|owner":                          "data",
			"metadata/labels/team":                                                 "data",
			"spec/template/metadata/annotations/kubectl.kubernetes.io|restartedAt": restartedAt,
			"spec/template/metadata/annotations/allodium.co|tls-sha256":            "renewed",
		} {
			keys := strings.Split(path, "/")
			for i := range keys {
				keys[i] = strings.ReplaceAll(keys[i], "|", "/")
			}
			if got := at(web, keys...); got != want {
				t.Errorf("%s = %v %s, want %v", path, got, when, want)
			}
		}
	}

	installed := h.installedObjects()
	h.wantApplied("1.0.0")
	h.wantNothingRestarted(installed)
	wantKept("after the adoption")

	h.offer("1.1.0", 2, installable)
	h.wantApplied("1.1.0")
	wantKept("after the next release")
}

func (h *applierHarness) setNetworkPolicyPatching(allowed bool) {
	h.t.Helper()
	rules := releaseapplier.PlatformNamespaceRBACRules()
	for i, rule := range rules {
		if !allowed && slices.Contains(rule.Resources, netpolResource.plural) {
			rules[i].Verbs = slices.DeleteFunc(slices.Clone(rule.Verbs), func(verb string) bool { return verb == "patch" })
		}
	}
	h.setPlatformRules(rules, accessQuestion{Namespace: h.computeNS, Verb: "patch", Group: "networking.k8s.io", Resource: netpolResource.plural}, allowed)
}

func TestAnInterruptedAdoptionIsFinishedWithoutRunningAStep(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
	installed := h.installedObjects()
	events := len(h.kubelet.events())

	resume := h.interruptAtNetworkPolicies()
	half := h.wantRefused(releaseapplier.ReasonWriteRefused)
	if half.Applied != nil || half.Operation == nil {
		t.Errorf("applied = %+v operation = %+v, want an open operation", half.Applied, half.Operation)
	}
	claimed := 0
	for _, entry := range half.Inventory {
		i := slices.IndexFunc(platformResources, func(r kubeResource) bool { return r.kind == entry.Kind })
		if object, found := h.find(platformResources[i], entry.Namespace, entry.Name); found {
			if object.Metadata.Annotations[helmNameKey] != "app" {
				t.Errorf("%s %s lost Helm's annotations", entry.Kind, entry.Name)
			}
			if object.Metadata.Labels[releaseverifier.OwnerLabelKey] != "" {
				claimed++
			}
		}
	}
	if claimed == 0 || h.get(netpolResource, h.computeNS, "web").Metadata.Labels[releaseverifier.OwnerLabelKey] != "" {
		t.Fatalf("control: %d objects were taken over, want some but not the NetworkPolicy", claimed)
	}
	h.wantNothingRestarted(installed)

	h.observeWorkloads()
	resume()
	h.wantTakenOver(h.wantApplied("1.0.0"))
	h.wantNothingRestarted(installed)
	adopted := h.platform()

	operation, err := json.Marshal(half.Operation)
	if err != nil {
		t.Fatal(err)
	}
	for lost, patch := range map[string]string{
		"the result":                   `{"status":{"applied":null,"floors":null,"operation":` + string(operation) + `}}`,
		"the result and the operation": `{"status":{"applied":null,"floors":null,"operation":null}}`,
	} {
		h.patch(h.statePath()+"/status", patch)
		h.restart()
		h.wantApplied("1.0.0")
		if after := h.platform(); !maps.Equal(adopted, after) {
			t.Errorf("finishing after %s was lost changed the platform:\nbefore %v\nafter  %v", lost, adopted, after)
		}
	}
	if ran := h.kubelet.events()[events:]; len(ran) != 0 {
		t.Errorf("workloads ran during the adoption: %+v", ran)
	}
}

func TestAdoptionNeedsNoApprovalForMigrationsHelmAlreadyRan(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.installWithHelm(h.offer("1.0.0", 1, installable, irreversibleMigration), installedRevision)
	installed := h.installedObjects()
	events := len(h.kubelet.events())
	h.wantApplied("1.0.0")
	h.wantNothingRestarted(installed)
	if ran := h.kubelet.events()[events:]; len(ran) != 0 {
		t.Errorf("workloads ran during the adoption: %+v", ran)
	}
}

func TestAdoptionTakesOnlyTheReleaseVersion(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	digest := h.offer("1.0.0", 1, installable)
	newer := h.publish("1.1.0", 2, installable)
	h.forgePromotion("1.1.0", 2, newer)
	h.installWithHelm(digest, installedRevision)
	installed := h.installedObjects()
	if status := h.tick(); status.Applied == nil || status.Applied.Version != "1.0.0" {
		t.Fatalf("applied = %+v, want 1.0.0 adopted although 1.1.0 is promoted", status.Applied)
	}
	h.wantNothingRestarted(installed)
	h.wantApplied("1.1.0")
}

func TestAHelmInstallIsNotAdoptedWithoutTheReleaseChecks(t *testing.T) {
	t.Parallel()
	t.Run("unapproved", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.Policy = releaseverifier.UpdatePolicyApprove })
		digest := h.offer("1.0.0", 1, installable, irreversibleMigration)
		h.installWithHelm(digest, installedRevision)
		before := h.platform()
		h.wantRefused(releaseapplier.ReasonApprovalMissing)
		h.wantPlatform(before)
		h.approve("1.0.0", digest, "")
		h.wantApplied("1.0.0")
	})
	t.Run("held", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		digest := h.offer("1.0.0", 1, installable)
		h.installWithHelm(digest, installedRevision)
		before := h.platform()
		hold, err := releasetrust.SignHold(releasetrust.Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   digest,
			Reason:   "halt rollout",
			IssuedAt: h.repo.now.Add(-time.Minute).Format(time.RFC3339),
			Expires:  h.repo.now.Add(24 * time.Hour).Format(time.RFC3339),
		}, h.repo.targetKeys[0].signer)
		if err != nil {
			t.Fatal(err)
		}
		h.feed.mu.Lock()
		h.repo.placeListedHold(digest, hold)
		h.feed.mu.Unlock()
		h.wantRefused(string(releasetrust.ReasonHeld))
		h.wantPlatform(before)
	})
}

func TestAnObjectOfAnotherHelmReleaseIsNotAdopted(t *testing.T) {
	t.Parallel()
	for name, annotations := range map[string]string{
		"another release":   `{"` + helmNameKey + `":"monitoring"}`,
		"another namespace": `{"` + helmNamespaceKey + `":"elsewhere"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
			h.patch(configMapResource.item(h.computeNS, "settings"), `{"metadata":{"annotations":`+annotations+`}}`)
			before := h.platform()
			if status := h.wantRefused(releaseapplier.ReasonNotAdopted); !strings.Contains(status.Message, "ConfigMap "+h.computeNS+"/settings") {
				t.Errorf("message = %q", status.Message)
			}
			h.wantPlatform(before)
		})
	}
}

func steadyDeploymentYAML() string {
	return strings.Replace(deploymentYAML("steady", appImage(appDigest)), `value: "{{ .Chart.Version }}"`, `value: "fixed"`, 1)
}

func TestTheReleaseAfterAnAdoptionRemovesWhatItDrops(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.installWithHelm(h.offer("1.0.0", 1, installable, func(r *testRelease) {
		r.templates["steady"] = steadyDeploymentYAML()
		r.templates["settings"] += "  legacy: \"on\"\n"
		r.templates["web"] = strings.Replace(deploymentYAML("web", appImage(appDigest)), "env: [", `env: [{name: LEGACY, value: "on"}, `, 1)
	}), installedRevision)
	h.wantApplied("1.0.0")
	steady := h.raw(deploymentResource, h.computeNS, "steady")["spec"]
	if _, found := h.get(configMapResource, h.computeNS, "settings").Data["legacy"]; !found {
		t.Fatal("control: Helm did not install the key legacy")
	}

	h.offer("1.1.0", 2, installable, func(r *testRelease) { r.templates["steady"] = steadyDeploymentYAML() })
	h.wantApplied("1.1.0")
	web, err := json.Marshal(h.raw(deploymentResource, h.computeNS, "web")["spec"])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(web, []byte("RELEASE")) || bytes.Contains(web, []byte("LEGACY")) {
		t.Errorf("spec after the next release = %s, want it without LEGACY", web)
	}
	if data := h.get(configMapResource, h.computeNS, "settings").Data; data["legacy"] != "" || data["domain"] == "" {
		t.Errorf("settings after the next release = %v, want them without legacy", data)
	}
	if now := h.raw(deploymentResource, h.computeNS, "steady")["spec"]; !reflect.DeepEqual(now, steady) {
		t.Errorf("spec of the unchanged Deployment went from %v to %v", steady, now)
	}
}

func TestAnEditUndoneDuringAnInterruptedAdoptionDoesNotOutliveTheNextRelease(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.installWithHelm(h.offer("1.0.0", 1, installable, func(r *testRelease) {
		r.templates["settings"] += "  legacy: \"on\"\n"
	}), installedRevision)
	resume := h.interruptAtNetworkPolicies()
	h.wantRefused(releaseapplier.ReasonWriteRefused)
	settings := configMapResource.item(h.computeNS, "settings")
	if !claimedByTheUpdater(h.raw(configMapResource, h.computeNS, "settings")) {
		t.Fatal("control: the ConfigMap was not taken over before the interruption")
	}

	h.patch(settings+"?fieldManager=kubectl-edit", `{"data":{"legacy":"edited"}}`)
	h.wantRefused(releaseapplier.ReasonNotAdoptable)
	h.patch(settings+"?fieldManager=kubectl-edit", `{"data":{"legacy":"on"}}`)
	resume()
	h.wantTakenOver(h.wantApplied("1.0.0"))

	h.offer("1.1.0", 2, installable)
	h.wantApplied("1.1.0")
	if data := h.get(configMapResource, h.computeNS, "settings").Data; data["legacy"] != "" || data["domain"] == "" {
		t.Errorf("settings after the next release = %v, want them without legacy", data)
	}
}
