package releaseapplier

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const podPath = "/api/v1/namespaces/tenant-compute/pods/web-0"

func (h *harness) wantNotTakenOver(problem string) {
	h.t.Helper()
	status := h.wantBlocked(ReasonNotAdoptable)
	if !strings.Contains(status.Message, problem) || strings.Contains(status.Message, "hush") {
		h.t.Errorf("message = %q, want it to contain %q and no value", status.Message, problem)
	}
	h.wantNoPlatformWrites()
}

func TestAClusterPolicyThatChangesAnObjectOnUpdateBlocksTheAdoption(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		path    string
		change  func(object map[string]any)
		problem string
	}{
		"added container": {webPath, func(o map[string]any) {
			podSpec := child(o, "spec", "template", "spec")
			podSpec["containers"] = append(slices.Clone(podSpec["containers"].([]any)), map[string]any{"name": "proxy", "image": "hush"})
		}, "Deployment tenant-compute/web (a cluster policy changes spec.template.spec.containers[name=proxy] on update)"},
		"changed data":     {settingsPath, func(o map[string]any) { child(o, "data")["domain"] = "hush" }, "(a cluster policy changes data.domain on update)"},
		"added finalizer":  {settingsPath, func(o map[string]any) { child(o, "metadata")["finalizers"] = []any{"hush"} }, "(a cluster policy changes metadata.finalizers on update)"},
		"Helm annotation":  {settingsPath, func(o map[string]any) { child(o, "metadata", "annotations")[helmReleaseAnnotation] = "hush" }, "(a cluster policy changes metadata.annotations on update)"},
		"unnamed change":   {settingsPath, func(o map[string]any) { o["kind"] = "hush" }, "(a cluster policy changes kind on update)"},
		"many fields":      {settingsPath, func(o map[string]any) { o["data"] = map[string]any{"a": "1", "b": "2", "c": "3"} }, "(a cluster policy changes data.a, data.b, data.c and 1 more on update)"},
		"no owner label":   {settingsPath, func(o map[string]any) { delete(child(o, "metadata"), "labels") }, "(a cluster policy removes the label allodium.io/owner on update)"},
		"label on a Job":   {migratePath, func(o map[string]any) { child(o, "metadata", "labels")["team"] = "hush" }, "Job tenant-compute/migrate (a cluster policy changes metadata.labels.team on update)"},
		"many Job details": {migratePath, func(o map[string]any) { child(o, "spec")["suspend"] = true }, "Job tenant-compute/migrate (a cluster policy changes spec.suspend on update)"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.installWithHelm()
			h.api.changeOnUpdate(tc.path, tc.change)
			h.wantNotTakenOver(tc.problem)
			h.api.changeOnUpdate("", nil)
			h.wantApplied("1.0.0")
		})
	}
}

func TestAPolicyInstalledDuringTheAdoptionStopsIt(t *testing.T) {
	t.Parallel()
	for path, change := range map[string]func(object map[string]any){
		webPath:     func(o map[string]any) { child(o, "spec")["paused"] = true },
		migratePath: func(o map[string]any) { child(o, "spec")["suspend"] = true },
	} {
		h := newHarness(t)
		h.installWithHelm()
		h.api.onRequest(func(verb, _ string) {
			if verb == http.MethodPatch {
				h.api.changeOnUpdate(path, change)
			}
		})
		if status := h.wantBlocked(ReasonNotAdoptable); !strings.Contains(status.Message, "a cluster policy changes spec.") {
			t.Errorf("message = %q", status.Message)
		}
		h.wantWritten("PATCH "+path, false)
	}
}

func TestARefusedDryRunLeavesThePlatformAlone(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installWithHelm()
	h.api.fail(dryRunVerb, networkRulePath, http.StatusForbidden)
	if status := h.wantBlocked(ReasonWriteRefused); !strings.Contains(status.Message, "dry-run patch NetworkPolicy tenant-compute/web refused") {
		t.Errorf("message = %q", status.Message)
	}
	h.wantNoPlatformWrites()
}

func TestAnInvalidDryRunIsNamedWithoutTheServersMessage(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installWithHelm()
	h.api.fail(dryRunVerb, migratePath, http.StatusUnprocessableEntity)
	h.wantNotTakenOver("Job tenant-compute/migrate (" + takeOverIsInvalid + ")")
	if message := h.status().Message; strings.Contains(message, "injected failure") {
		t.Errorf("message = %q, want it without the API server's text", message)
	}
}

func TestAnEditDuringTheTakeOverIsNotBlamedOnAClusterPolicy(t *testing.T) {
	t.Parallel()
	editDuring := func(h *harness, phase string) {
		started, edited := phase == dryRunVerb, false
		h.api.onRequest(func(verb, path string) {
			started = started || verb == phase
			if started && !edited && verb == dryRunVerb && path == webPath {
				edited = true
				h.api.edit(webPath, func(o map[string]any) { child(o, "metadata", "annotations")["team"] = "data" })
			}
		})
	}
	t.Run("once writing has started it is retried", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		editDuring(h, http.MethodPatch)
		h.wantApplied("1.0.0")
	})
	t.Run("before any write it waits for the next check", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		editDuring(h, dryRunVerb)
		if status := h.wantBlocked(ReasonWriteRefused); !strings.Contains(status.Message, "Deployment tenant-compute/web refused: the object changed while it was checked") {
			t.Errorf("message = %q", status.Message)
		}
		h.wantNoPlatformWrites()
		h.wantApplied("1.0.0")
	})
}

func TestAJobThatExpiresDuringThePreflightIsNoProblem(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installWithHelm()
	h.api.onRequest(func(verb, path string) {
		if verb == dryRunVerb && path == migratePath {
			h.api.drop(migratePath)
		}
	})
	h.wantApplied("1.0.0")
	h.wantWritten("PATCH "+webPath, true)
}

func TestAnObjectBeingDeletedBlocksTheAdoption(t *testing.T) {
	t.Parallel()
	deleted := func(o map[string]any) { child(o, "metadata")["deletionTimestamp"] = "2026-12-15T12:00:00Z" }
	for path, object := range map[string]string{
		claimPath:    "PersistentVolumeClaim tenant-compute/data",
		webPath:      "Deployment tenant-compute/web",
		migratePath:  "Job tenant-compute/migrate",
		settingsPath: "ConfigMap tenant-compute/settings",
	} {
		h := newHarness(t)
		h.installWithHelm()
		h.editSettings("one.example.com")
		h.api.edit(path, func(o map[string]any) {
			deleted(o)
			o["spec"], o["data"] = map[string]any{"changed": "too"}, nil
		})
		h.wantNotTakenOver("1 object(s) stand in the way: " + object + " (is being deleted)")
	}
}

func podOfWeb() map[string]any {
	return map[string]any{
		"metadata": map[string]any{
			"name":            "web-0",
			"labels":          map[string]any{"app.kubernetes.io/component": "web", podTemplateHashLabel: "abc"},
			"ownerReferences": []any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-abc", "uid": "u", "controller": true}},
		},
		"spec": map[string]any{"containers": []any{
			map[string]any{"name": "web", "image": "mirror.example.com/app@" + appImage},
			map[string]any{"name": "proxy", "image": pinned(sidecarDigest)},
		}},
		"status": map[string]any{"phase": "Running"},
	}
}

var sidecarDigest = "sha256:" + strings.Repeat("5", 64)

func TestPodsWithImagesNoReleaseListsBlockTheAdoption(t *testing.T) {
	t.Parallel()
	moveProxyTo := func(field string) func(pod map[string]any) {
		return func(pod map[string]any) {
			spec := child(pod, "spec")
			containers := spec["containers"].([]any)
			spec["containers"], spec[field] = containers[:1], containers[1:]
		}
	}
	setOwner := func(field string, value any) func(pod map[string]any) {
		return func(pod map[string]any) { items(pod, "metadata", "ownerReferences")[0][field] = value }
	}
	setLabel := func(label, value string) func(pod map[string]any) {
		return func(pod map[string]any) { child(pod, "metadata", "labels")[label] = value }
	}
	asIs := func(map[string]any) {}
	unlisted := "container proxy runs " + sidecarDigest + ", which no signed release lists for it; updater_extra_allowed_digests can allow it"
	forComponent := func(component string) map[string]any {
		listed := map[string]any{computeNamespace + "__web": []any{appImage}, computeNamespace + "__migrate": []any{appImage}}
		listed[computeNamespace+"__"+component] = []any{appImage, sidecarDigest}
		return listed
	}
	for name, tc := range map[string]struct {
		pod     func(pod map[string]any)
		allow   map[string]any
		problem string
	}{
		"a sidecar": {asIs, nil, unlisted},
		"a tag": {func(p map[string]any) { items(p, "spec", "containers")[1]["image"] = "proxy:1" }, nil,
			"container proxy runs proxy:1, which is not pinned by a digest; pin it and allow the digest in updater_extra_allowed_digests"},
		"an init container":        {moveProxyTo("initContainers"), nil, unlisted},
		"a debug container":        {moveProxyTo("ephemeralContainers"), nil, unlisted},
		"a field it does not read": {asIs, map[string]any{"components": forComponent("web")}, unlisted},
		"verified elsewhere":       {asIs, map[string]any{"verified": forComponent("other")}, unlisted},
		"verified":                 {asIs, map[string]any{"verified": forComponent("web")}, ""},
		"extra":                    {asIs, map[string]any{"extra": []any{sidecarDigest}}, ""},
		"finished":                 {func(p map[string]any) { child(p, "status")["phase"] = "Succeeded" }, nil, ""},
		"failed":                   {func(p map[string]any) { child(p, "status")["phase"] = "Failed" }, nil, ""},
		"being deleted":            {func(p map[string]any) { child(p, "metadata")["deletionTimestamp"] = "2026-12-15T12:00:00Z" }, nil, ""},
		"not selected":             {setLabel("app.kubernetes.io/component", "trino"), nil, ""},
		"of another ReplicaSet":    {setOwner("name", "web-x-abc"), nil, ""},
		"without a template hash":  {setLabel(podTemplateHashLabel, ""), nil, ""},
		"of a Job":                 {setOwner("kind", "Job"), nil, ""},
		"of another API":           {setOwner("apiVersion", "example.com/v1"), nil, ""},
		"not controlled by its RS": {setOwner("controller", false), nil, ""},
		"without an owner":         {func(p map[string]any) { delete(child(p, "metadata"), "ownerReferences") }, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.installWithHelm()
			pod := podOfWeb()
			tc.pod(pod)
			h.api.put(t, podPath, pod)
			h.api.edit(allowListPath, func(o map[string]any) { maps.Copy(child(o, "spec"), tc.allow) })
			if tc.problem == "" {
				h.wantApplied("1.0.0")
				return
			}
			h.wantNotTakenOver("1 object(s) stand in the way: Deployment tenant-compute/web (" + tc.problem + ")")
		})
	}
	t.Run("two replicas are one finding", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		h.api.put(t, podPath, podOfWeb())
		h.api.put(t, strings.Replace(podPath, "web-0", "web-1", 1), podOfWeb())
		h.wantNotTakenOver("Deployment tenant-compute/web (" + unlisted + ")")
	})
	t.Run("the allow-list cannot be read", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		h.api.put(t, podPath, podOfWeb())
		h.api.onRequest(func(verb, path string) {
			if verb == http.MethodGet && strings.HasSuffix(path, "/pods") {
				h.api.fail(http.MethodGet, allowListPath, http.StatusServiceUnavailable)
			}
		})
		_ = h.tickError()
		h.wantNoPlatformWrites()
	})
}

func TestRunningContainers(t *testing.T) {
	t.Parallel()
	const template = `"template":{"metadata":{"labels":{"app.kubernetes.io/component":"db"}},"spec":{"containers":[{"name":"c","image":"a"}],"initContainers":[{"name":"i","image":"b"}]}}`
	ownedBy := func(uid string) map[string]any {
		return parseJSON[map[string]any](t, `{"metadata":{"ownerReferences":[{"kind":"Node","uid":"n"},{"kind":"StatefulSet","uid":"`+uid+`","controller":true}]},"spec":{"containers":[{"name":"p","image":"`+uid+`"}]}}`)
	}
	pods := []map[string]any{ownedBy("mine"), ownedBy("other")}
	ofTemplate := []runningContainer{{"ns__db", "c", "a"}, {"ns__db", "i", "b"}}
	for resource, tc := range map[resourceType]struct {
		live string
		want []runningContainer
	}{
		statefulSetType: {`{"metadata":{"uid":"mine"},"spec":{` + template + `}}`, append(slices.Clone(ofTemplate), runningContainer{"ns__default", "p", "mine"})},
		cronJobType:     {`{"metadata":{"uid":"mine"},"spec":{"jobTemplate":{"spec":{` + template + `}}}}`, ofTemplate},
		configMapType:   {`{"data":{"k":"v"}}`, nil},
	} {
		key := objectKey{apiVersion: resource.apiVersion, kind: resource.kind, namespace: "ns", name: "db"}
		if got := runningContainers(key, parseJSON[map[string]any](t, tc.live), pods); !slices.Equal(got, tc.want) {
			t.Errorf("%s: containers = %v, want %v", resource.kind, got, tc.want)
		}
	}
}

func TestAnApplierThatMayNotListPodsAdoptsNothing(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installWithHelm()
	h.api.fail(http.MethodGet, "/api/v1/namespaces/tenant-compute/pods", http.StatusForbidden)
	h.wantNotTakenOver(`the applier may not list pods in tenant-compute: it needs the right "list" on "pods" there to check the images that run`)
	h.api.heal()
	h.wantApplied("1.0.0")
}

func TestOwnershipGaps(t *testing.T) {
	t.Parallel()
	const (
		rendered = `{"metadata":{"labels":{"app":"web"}},"spec":{"replicas":2,"ports":[{"port":53,"name":"tcp"},{"port":53,"protocol":"UDP","name":"udp"}],"args":["x"],"empty":{}}}`
		created  = `{"f:metadata":{"f:generateName":{},"f:labels":{".":{},"f:app":{},"f:allodium.io/owner":{}}},"f:spec":{
			"f:replicas":{},"f:policy":{},"f:empty":{},"f:args":{"v:\"x\"":{}},"f:ports":{".":{},
			"k:{\"port\":53,\"protocol\":\"TCP\"}":{".":{},"f:name":{},"f:port":{},"f:protocol":{}},
			"k:{\"port\":53,\"protocol\":\"UDP\"}":{".":{},"f:name":{},"f:port":{},"f:protocol":{}}}}}`
	)
	entry := func(fields, extra string) string {
		return `{"manager":"helm","operation":"Update","apiVersion":"v1",` + extra + `"fieldsV1":` + fields + `}`
	}
	withoutReplicas := strings.Replace(created, `"f:replicas":{},`, "", 1)
	for name, tc := range map[string]struct {
		live string
		want string
	}{
		"complete":          {entry(created, ""), ""},
		"defaults unowned":  {entry(strings.Replace(created, `"f:policy":{},`, "", 1), ""), ""},
		"cleared":           {"", "its ownership record lacks 9 field(s), such as metadata.labels.app"},
		"one field missing": {entry(withoutReplicas, ""), "its ownership record lacks 1 field(s), such as spec.replicas"},
		"held by a scaler":  {entry(withoutReplicas, "") + "," + entry(`{"f:spec":{"f:replicas":{}}}`, `"subresource":"scale",`), ""},
		"held by status":    {entry(withoutReplicas, "") + "," + entry(`{"f:spec":{"f:replicas":{}}}`, `"subresource":"status",`), "its ownership record lacks 1 field(s), such as spec.replicas"},
		"a missing port name": {entry(strings.Replace(created, `"k:{\"port\":53,\"protocol\":\"TCP\"}":{".":{},"f:name":{},`, `"k:{\"port\":53,\"protocol\":\"TCP\"}":{".":{},`, 1), ""),
			"its ownership record lacks 1 field(s), such as spec.ports[port=53,protocol=\"TCP\"].name"},
	} {
		got, err := ownershipGaps(
			parseJSON[map[string]any](t, rendered),
			parseJSON[map[string]any](t, `{"metadata":{"managedFields":[`+entry(created, "")+`]}}`),
			parseJSON[map[string]any](t, `{"apiVersion":"v1","metadata":{"managedFields":[`+tc.live+`]}}`),
		)
		if err != nil || strings.Join(got, ";") != tc.want {
			t.Errorf("%s: gaps = %q, %v, want %q", name, got, err, tc.want)
		}
	}
}

func TestUnreadableOwnershipStopsTheAdoption(t *testing.T) {
	t.Parallel()
	unreadable := func(o map[string]any) {
		child(o, "metadata")["managedFields"] = []any{map[string]any{"manager": "x", "apiVersion": o["apiVersion"], "fieldsV1": map[string]any{"bogus": map[string]any{}}}}
	}
	for _, path := range []string{webPath, migratePath} {
		h := newHarness(t)
		h.installWithHelm()
		h.api.edit(path, unreadable)
		_ = h.tickError()
		h.wantNoPlatformWrites()
	}
	broken := map[string]any{"metadata": map[string]any{}}
	unreadable(broken)
	if _, err := ownershipGaps(nil, broken, nil); err == nil {
		t.Error("an unreadable dry-run record was accepted")
	}
}

func TestAnUnencodableObjectIsNotCompared(t *testing.T) {
	t.Parallel()
	owned := map[string]any{"metadata": map[string]any{"labels": map[string]any{releaseverifier.OwnerLabelKey: releaseverifier.OwnerLabelValue}}}
	unencodable := map[string]any{"metadata": owned["metadata"], "f": func() {}}
	for name, pair := range map[string][2]map[string]any{"live": {unencodable, owned}, "patched": {owned, unencodable}} {
		if changes, err := changesBeyondTakeOver(pair[0], pair[1]); err == nil {
			t.Errorf("%s: changes = %v, want an error", name, changes)
		}
	}
}
