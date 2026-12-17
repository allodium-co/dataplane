package releaseapplier

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

var installedPaths = []string{settingsPath, claimPath, webPath, migratePath, networkRulePath}

func helmMetadata(releaseName string) map[string]any {
	return map[string]any{helmReleaseAnnotation: releaseName, helmNamespaceAnnotation: computeNamespace}
}

func (h *harness) installWithHelm() {
	h.t.Helper()
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.handToHelm(installedPaths...)
}

func (h *harness) handToHelm(paths ...string) {
	h.t.Helper()
	for _, path := range paths {
		h.api.edit(path, func(object map[string]any) {
			meta := child(object, "metadata")
			delete(meta, "labels")
			meta["annotations"] = helmMetadata("app")
			meta["managedFields"] = []any{map[string]any{
				"manager": "helm", "operation": "Update", "apiVersion": object["apiVersion"],
				"fieldsV1": map[string]any{"f:metadata": map[string]any{"f:annotations": map[string]any{"f:" + helmReleaseAnnotation: map[string]any{}}}, "f:spec": map[string]any{}},
			}}
		})
	}
	h.api.drop(statePath)
	h.restart()
	h.api.forgetWrites()
}

func (h *harness) editSettings(value string) {
	h.api.edit(settingsPath, func(o map[string]any) { child(o, "data")["domain"] = value })
}

func TestAdoptionOnlyPatchesMetadata(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installWithHelm()
	status := h.wantApplied("1.0.0")
	writes := h.api.platformWrites()
	slices.Sort(writes)
	want := []string{"PATCH " + settingsPath, "PATCH " + webPath, "PATCH " + migratePath, "PATCH " + networkRulePath}
	slices.Sort(want)
	if !slices.Equal(writes, want) {
		t.Errorf("writes = %v, want %v", writes, want)
	}
	if len(status.Inventory) != len(installedPaths) || len(status.Floors) != 1 || status.Operation != nil {
		t.Errorf("status = %+v", status)
	}
	h.publish("1.1.0", 2)
	h.wantApplied("1.1.0")
	h.wantWritten("PATCH "+claimPath, false)
}

func TestWhatRunsMustMatchTheRelease(t *testing.T) {
	t.Parallel()
	leftover := func(annotations map[string]any) map[string]any {
		return map[string]any{"metadata": map[string]any{"name": "old", "annotations": annotations}}
	}
	const oldPath = "/api/v1/namespaces/tenant-compute/configmaps/old"
	cases := []struct {
		name    string
		change  func(h *harness)
		message string
	}{
		{"changed value", func(h *harness) { h.editSettings("secret-value") }, "1 object(s) stand in the way: ConfigMap tenant-compute/settings (data.domain)"},
		{"missing object", func(h *harness) { h.api.drop(networkRulePath) }, "NetworkPolicy tenant-compute/web (missing)"},
		{"missing Job that does not expire", func(h *harness) { h.api.drop(migratePath) }, "Job tenant-compute/migrate (missing)"},
		{"failed Job", func(h *harness) {
			h.api.edit(migratePath, func(o map[string]any) { o["status"] = jobStatus("Failed") })
		}, "Job tenant-compute/migrate (failed)"},
		{"unfinished rollout", func(h *harness) {
			h.api.edit(webPath, func(o map[string]any) { child(o, "status")["availableReplicas"] = float64(1) })
		}, "Deployment tenant-compute/web (has 1 of 2 replicas updated and available)"},
		{"failed rollout", func(h *harness) {
			h.api.edit(webPath, func(o map[string]any) {
				child(o, "status")["conditions"] = []any{map[string]any{"type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded"}}
			})
		}, "Deployment tenant-compute/web (its last rollout failed)"},
		{"added field", func(h *harness) {
			h.api.edit(webPath, func(o map[string]any) { child(o, "spec")["paused"] = true })
		}, "Deployment tenant-compute/web (spec.paused)"},
		{"several objects", func(h *harness) { h.editSettings("x"); h.api.drop(claimPath) }, "2 object(s) stand in the way"},
		{"object left behind", func(h *harness) { h.api.put(h.t, oldPath, leftover(helmMetadata("app"))) }, "ConfigMap tenant-compute/old (is installed by Helm but not rendered by the release)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.installWithHelm()
			tc.change(h)
			status := h.wantBlocked(ReasonNotAdoptable)
			if !strings.Contains(status.Message, tc.message) || strings.Contains(status.Message, "secret-value") {
				t.Errorf("message = %q, want it to contain %q and no value", status.Message, tc.message)
			}
			h.wantNoPlatformWrites()
		})
	}
	t.Run("objects of other releases do not count", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		h.api.put(t, oldPath, leftover(helmMetadata("monitoring")))
		h.api.put(t, "/api/v1/namespaces/tenant-storage/configmaps/old", leftover(helmMetadata("app")))
		h.wantApplied("1.0.0")
	})
}

func TestAnObjectRecreatedDuringTheAdoption(t *testing.T) {
	t.Parallel()
	afterPreflight := func(h *harness, change func()) {
		changed := false
		h.api.onRequest(func(verb, _ string) {
			if verb == http.MethodPatch && !changed {
				changed = true
				change()
			}
		})
	}
	t.Run("as a foreign object", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		afterPreflight(h, func() {
			h.api.edit(webPath, func(o map[string]any) { delete(child(o, "metadata"), "annotations") })
		})
		h.wantBlocked(ReasonNotAdopted)
		h.wantWritten("PATCH "+settingsPath, true)
		h.wantWritten("PATCH "+webPath, false)
	})
	t.Run("with another value", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		afterPreflight(h, func() {
			h.api.edit(webPath, func(o map[string]any) { child(o, "spec")["replicas"] = float64(7) })
		})
		if status := h.wantBlocked(ReasonNotAdoptable); status.Operation == nil || !strings.Contains(status.Message, "spec.replicas") {
			t.Errorf("operation = %+v message = %q", status.Operation, status.Message)
		}
		h.api.onRequest(nil)
		h.api.edit(webPath, func(o map[string]any) { child(o, "spec")["replicas"] = float64(2) })
		h.wantApplied("1.0.0")
		h.wantWritten("POST "+jobsPath, false)
	})
	t.Run("an expired Job", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		h.api.onRequest(func(verb, path string) {
			if verb == http.MethodPatch && path == migratePath {
				h.api.drop(migratePath)
			}
		})
		h.wantApplied("1.0.0")
	})
}

func TestTakeOverRetriesWhenTheObjectMoves(t *testing.T) {
	t.Parallel()
	bumpStatus := func(h *harness, times int) {
		h.api.onRequest(func(verb, path string) {
			if verb == http.MethodPatch && path == webPath && times > 0 {
				times--
				h.api.edit(webPath, func(map[string]any) {})
			}
		})
	}
	t.Run("a few times", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		bumpStatus(h, takeOverAttempts-1)
		h.wantApplied("1.0.0")
	})
	t.Run("not for ever", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		bumpStatus(h, takeOverAttempts)
		h.wantBlocked(ReasonWriteRefused)
		h.wantApplied("1.0.0")
	})
}

func TestAdoptionStopsOnAnUnreachableAPI(t *testing.T) {
	t.Parallel()
	inNamespace := func(path string) string { return path[:strings.LastIndex(path, "/")] }
	for name, request := range map[string][2]string{
		"reading an object": {http.MethodGet, settingsPath},
		"listing Jobs":      {http.MethodGet, jobsPath},
		"listing leftovers": {http.MethodGet, inNamespace(claimPath)},
		"listing pods":      {http.MethodGet, inNamespace(podPath)},
		"dry-run":           {dryRunVerb, inNamespace(settingsPath)},
		"dry-run takeover":  {dryRunVerb, webPath},
		"dry-run of a Job":  {dryRunVerb, migratePath},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.installWithHelm()
			h.api.fail(request[0], request[1], http.StatusServiceUnavailable)
			_ = h.tickError()
			h.wantNoPlatformWrites()
			h.api.heal()
			h.wantApplied("1.0.0")
		})
	}
	t.Run("during the takeover", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		h.api.onRequest(func(verb, _ string) {
			if verb == http.MethodPatch {
				h.api.fail(http.MethodGet, webPath, http.StatusServiceUnavailable)
			}
		})
		_ = h.tickError()
		h.api.onRequest(nil)
		h.api.heal()
		h.wantApplied("1.0.0")
	})
	t.Run("rechecking an object", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		h.api.onRequest(func(verb, _ string) {
			if verb == http.MethodPatch {
				h.api.fail(dryRunVerb, inNamespace(webPath), http.StatusServiceUnavailable)
			}
		})
		_ = h.tickError()
	})
}

func TestAdoptionRenewsTheLock(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installWithHelm()
	h.api.onRequest(func(verb, _ string) {
		if verb == http.MethodPatch {
			h.clock.advance(defaultLockRenewInterval)
			h.api.fail(http.MethodPut, statePath+"/status", http.StatusServiceUnavailable)
		}
	})
	_ = h.tickError()
	if writes := h.api.platformWrites(); len(writes) != 1 {
		t.Errorf("writes = %v, want the adoption to stop at the lost lock", writes)
	}
}

func TestIsRunOf(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 30) + strings.Repeat("b", 25) + "-1-3-0"
	cut := long[:54] + "-1-3-0-r5"
	for _, tc := range []struct {
		live, rendered string
		want           bool
	}{
		{"setup-1-3-0", "setup-1-3-0", true},
		{"setup-1-3-0-r12", "setup-1-3-0", true},
		{"setup-1-2-0-r5", "setup-1-3-0", false},
		{"set-1-3-0-r5", "setup-1-3-0", false},
		{cut, long, true},
		{strings.Replace(cut, "1-3-0", "1-2-0", 1), long, false},
		{"x" + cut[1:], long, false},
		{long + "x-r5", long, false},
	} {
		if got := isRunOf(tc.live, tc.rendered); got != tc.want {
			t.Errorf("isRunOf(%s, %s) = %t, want %t", tc.live, tc.rendered, got, tc.want)
		}
	}
	if len(cut) != 63 {
		t.Fatalf("the cut name has %d characters, want Helm's limit", len(cut))
	}
}

func TestOnlyTheNewestRunOfAJobCounts(t *testing.T) {
	t.Parallel()
	owner := helmRelease{name: "app", namespace: computeNamespace}
	run := func(name, created, state string) map[string]any {
		return map[string]any{
			"metadata": map[string]any{"name": name, "creationTimestamp": created, "annotations": helmMetadata("app")},
			"status":   jobStatus(state),
		}
	}
	foreign := run("setup-r9", "2026-12-09T00:00:00Z", "Failed")
	child(foreign, "metadata")["annotations"] = helmMetadata("other")
	const early, late = "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"
	for _, tc := range []struct {
		name string
		jobs []map[string]any
		ttl  bool
		want string
	}{
		{"completed after a failure", []map[string]any{run("setup-r2", early, "Failed"), run("setup-r3", late, "Complete")}, false, ""},
		{"failed after a success", []map[string]any{run("setup-r3", late, "Failed"), run("setup", early, "Complete")}, false, "Job tenant-compute/setup-r3 (failed)"},
		{"same second, higher revision", []map[string]any{run("setup-r10", early, "Failed"), run("setup-r9", early, "Complete")}, false, "Job tenant-compute/setup-r10 (failed)"},
		{"running", []map[string]any{run("setup", early, "Suspended")}, true, "Job tenant-compute/setup (is still running)"},
		{"another release's Job", []map[string]any{foreign}, false, "Job tenant-compute/setup (missing)"},
		{"expired", nil, true, ""},
	} {
		spec := map[string]any{}
		if tc.ttl {
			spec["ttlSecondsAfterFinished"] = float64(60)
		}
		job := releaseverifier.RenderedObject{APIVersion: "batch/v1", Kind: "Job", Namespace: computeNamespace, Name: "setup", Object: map[string]any{"spec": spec}}
		got := ""
		if problem := jobProblem(job, owner, tc.jobs); len(problem.details) > 0 {
			got = problem.String()
		}
		if got != tc.want {
			t.Errorf("%s: problem = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestAProblemNamesAFewFields(t *testing.T) {
	t.Parallel()
	problem := adoptionProblem{object: objectKey{kind: "ConfigMap", namespace: "ns", name: "c"}, details: []string{"a", "b", "c", "d", "e"}}
	if got, want := problem.String(), "ConfigMap ns/c (a, b, c and 2 more)"; got != want {
		t.Errorf("problem = %q, want %q", got, want)
	}
}

func TestDifferingFields(t *testing.T) {
	t.Parallel()
	object := func(resource resourceType, spec string) releaseverifier.RenderedObject {
		return releaseverifier.RenderedObject{APIVersion: resource.apiVersion, Kind: resource.kind, Object: map[string]any{"spec": parseJSON[map[string]any](t, spec)}}
	}
	for _, tc := range []struct {
		name                     string
		resource                 resourceType
		rendered, expected, live string
		want                     []string
	}{
		{"allocated address", serviceType, `{}`, `{"clusterIP":"10.0.0.9","clusterIPs":["10.0.0.9"]}`, `{"clusterIP":"10.0.0.1","clusterIPs":["10.0.0.1"]}`, nil},
		{"headless turned into an address", serviceType, `{}`, `{"clusterIP":"None","clusterIPs":["None"]}`, `{"clusterIP":"10.0.0.1","clusterIPs":["10.0.0.1"]}`, []string{"spec.clusterIP", "spec.clusterIPs"}},
		{"bound claim", claimType, `{"size":"1"}`, `{"size":"1","storageClassName":"new-default"}`, `{"size":"1","storageClassName":"old-default","volumeName":"v"}`, nil},
		{"claim of another class", claimType, `{"storageClassName":"fast"}`, `{"storageClassName":"fast"}`, `{"storageClassName":"slow"}`, []string{"spec.storageClassName"}},
		{"restarted", deploymentType, `{}`, `{"template":{"metadata":{}}}`, `{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":"t"}}}}`, nil},
		{"restarted by kubectl and for a new certificate", deploymentType, `{}`, `{"template":{"metadata":{}}}`, `{"template":{"metadata":{"annotations":{"allodium.co/tls-sha256":"d","kubectl.kubernetes.io/restartedAt":"t"}}}}`, nil},
		{"restarted and annotated", deploymentType, `{}`, `{"template":{"metadata":{"annotations":{"a":"1"}}}}`, `{"template":{"metadata":{"annotations":{"a":"2","kubectl.kubernetes.io/restartedAt":"t"}}}}`, []string{"spec.template.metadata.annotations.a"}},
		{"rendered restart mark", deploymentType, `{}`, `{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":"a"}}}}`, `{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":"b"}}}}`, []string{"spec.template.metadata.annotations.kubectl.kubernetes.io/restartedAt"}},
	} {
		got, err := differingFields(object(tc.resource, tc.rendered), object(tc.resource, tc.expected).Object, object(tc.resource, tc.live).Object)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: fields = %v, %v, want %v", tc.name, got, err, tc.want)
		}
	}
	unencodable := map[string]any{"f": func() {}}
	if _, err := differingFields(releaseverifier.RenderedObject{}, unencodable, nil); err == nil {
		t.Error("an unencodable expectation was compared")
	}
	if _, err := differingFields(releaseverifier.RenderedObject{}, nil, unencodable); err == nil {
		t.Error("an unencodable live object was compared")
	}
}

func TestScaledReplicasDoNotBlockTheAdoption(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installWithHelm()
	h.api.edit(webPath, func(o map[string]any) {
		child(o, "spec")["replicas"] = float64(7)
		o["status"] = rolledOut(number(o, 1, "metadata", "generation"), 7)
		child(o, "metadata")["managedFields"] = scaledBy("autoscaler", "scale")
	})
	h.wantApplied("1.0.0")
}

func TestHelmReleaseNames(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	s := &session{Applier: h.applier}
	manifest := release.Manifest{Components: []release.Component{
		{Name: "named", Namespace: releaseverifier.NamespaceRoleCompute, Chart: &release.Chart{Name: "umbrella"}},
		{Name: "unnamed", Namespace: releaseverifier.NamespaceRoleCompute, Chart: &release.Chart{}},
		{Name: "images-only", Namespace: releaseverifier.NamespaceRoleCompute},
	}}
	got, err := s.helmReleases(manifest)
	if err != nil || len(got) != 2 || got["named"].name != "umbrella" || got["unnamed"].name != "unnamed" || got["named"].namespace != computeNamespace {
		t.Errorf("releases = %v, %v", got, err)
	}
	if (helmRelease{}).owns(map[string]any{}) {
		t.Error("a component without a chart owns an unannotated object")
	}
	manifest.Components[0].Namespace = "kube-system"
	if _, err := s.helmReleases(manifest); err == nil {
		t.Error("an unmapped namespace was accepted")
	}
}
