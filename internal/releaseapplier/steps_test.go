package releaseapplier

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestRolloutProgress(t *testing.T) {
	t.Parallel()
	key := objectKey{apiVersion: "apps/v1", kind: "Deployment", namespace: computeNamespace, name: "web"}
	live := func(spec, status map[string]any) map[string]any {
		return map[string]any{"metadata": map[string]any{"generation": float64(3)}, "spec": spec, "status": status}
	}
	two := map[string]any{"replicas": float64(2)}
	with := func(status map[string]any, field string, value any) map[string]any {
		status[field] = value
		return status
	}
	deadline := []any{map[string]any{"type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded", "message": "stuck"}}
	cases := []struct {
		name    string
		live    map[string]any
		done    bool
		waiting string
		stalled string
	}{
		{"rolled out", live(two, rolledOut(3, 2)), true, "", ""},
		{"default replicas", live(map[string]any{}, rolledOut(3, 1)), true, "", ""},
		{"scaled to zero", live(map[string]any{"replicas": float64(0)}, nil), true, "", ""},
		{"change not observed", live(two, rolledOut(2, 2)), false, "unobserved", ""},
		{"old deadline of an unobserved change", live(two, with(rolledOut(2, 2), "conditions", deadline)), false, "unobserved", ""},
		{"deadline exceeded", live(two, with(rolledOut(3, 1), "conditions", deadline)), false, "1 of 2", "ProgressDeadlineExceeded: stuck"},
		{"old replicas left", live(two, with(rolledOut(3, 2), "replicas", float64(3))), false, "previous revision", ""},
		{"not updated", live(two, rolledOut(3, 1)), false, "1 of 2", ""},
		{"not ready", live(two, with(rolledOut(3, 2), "readyReplicas", float64(0))), false, "0 of 2", ""},
		{"not available", live(two, with(rolledOut(3, 2), "availableReplicas", float64(1))), false, "1 of 2", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			progress := rolloutProgress(key, tc.live)
			if progress.done != tc.done || !strings.Contains(progress.waiting, tc.waiting) || !strings.Contains(progress.stalled, tc.stalled) || (progress.stalled == "") != (tc.stalled == "") {
				t.Errorf("progress = %+v", progress)
			}
		})
	}
}

func TestFailedRolloutFailsTheStep(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.rollout = false
	h.api.onRequest(func(verb, path string) {
		if verb != http.MethodPost || path != jobsPath {
			return
		}
		h.api.edit(webPath, func(o map[string]any) {
			o["status"] = map[string]any{"observedGeneration": float64(1), "conditions": []any{
				map[string]any{"type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded", "message": "image pull"},
			}}
		})
	})
	if status := h.wantFailed(ReasonRolloutFailed); status.Failure.Step != "wait-app" || !strings.Contains(status.Message, "image pull") {
		t.Errorf("failure = %+v", status.Failure)
	}
}

func TestDeletedWorkloadTimesOut(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1, withManifest(func(m *release.Manifest) { m.Steps[2].TimeoutSeconds = 30 }))
	h.api.onRequest(func(verb, path string) {
		if verb == http.MethodPost && path == jobsPath {
			h.api.drop(webPath)
		}
		if object, _ := h.api.object(statePath); text(object, "status", "operation", "stepName") == "wait-app" {
			h.clock.advance(5 * time.Second)
		}
	})
	if status := h.wantFailed(ReasonStepTimeout); !strings.Contains(status.Message, "within 30s") || !strings.Contains(status.Message, "does not exist") {
		t.Errorf("message = %q", status.Message)
	}
}

func predecessorJob(state string) map[string]any {
	job := map[string]any{"metadata": map[string]any{
		"name":        "migrate",
		"labels":      map[string]any{releaseverifier.OwnerLabelKey: releaseverifier.OwnerLabelValue},
		"annotations": map[string]any{OperationAnnotation: "earlier"},
	}}
	job["status"] = jobStatus(state)
	return job
}

func TestJobOfAnEarlierOperationIsReplaced(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"Complete", "Failed"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.api.put(t, migratePath, predecessorJob(state))
			h.wantApplied("1.0.0")
			deletion := h.api.lastBody(http.MethodDelete, migratePath)
			if text(deletion, "propagationPolicy") != "Background" || text(deletion, "preconditions", "uid") == "" {
				t.Errorf("delete options = %v", deletion)
			}
			h.wantWritten("POST "+jobsPath, true)
		})
	}
}

func TestRunningPredecessorIsWaitedFor(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.put(t, migratePath, predecessorJob("Suspended"))
	reads := 0
	h.api.onRequest(func(verb, path string) {
		if path != migratePath {
			return
		}
		if verb == http.MethodDelete && reads < 5 {
			t.Error("the running predecessor was deleted")
		}
		if reads++; reads == 5 {
			h.api.edit(migratePath, func(o map[string]any) { o["status"] = jobStatus("Complete") })
		}
	})
	h.wantApplied("1.0.0")
	h.wantWritten("DELETE "+migratePath, true)
}

func TestPredecessorThatNeverFinishesTimesOut(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.put(t, migratePath, predecessorJob("Suspended"))
	h.api.onRequest(func(_, path string) {
		if path == migratePath {
			h.clock.advance(time.Minute)
		}
	})
	if status := h.wantFailed(ReasonStepTimeout); !strings.Contains(status.Message, "an earlier Job") {
		t.Errorf("message = %q", status.Message)
	}
	h.wantWritten("DELETE "+migratePath, false)
	h.wantWritten("POST "+jobsPath, false)
}

func TestDeletingPredecessorIsNotDeletedAgain(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	job := predecessorJob("Complete")
	child(job, "metadata")["deletionTimestamp"] = "2026-12-15T11:59:00Z"
	h.api.put(t, migratePath, job)
	reads := 0
	h.api.onRequest(func(verb, path string) {
		if verb == http.MethodGet && path == migratePath {
			if reads++; reads == 4 {
				h.api.drop(migratePath)
			}
		}
	})
	h.wantApplied("1.0.0")
	h.wantWritten("DELETE "+migratePath, false)
}

func TestJobRaces(t *testing.T) {
	t.Parallel()
	t.Run("another writer creates the Job first", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publish("1.0.0", 1)
		planted := false
		h.api.onRequest(func(verb, path string) {
			if verb == http.MethodPost && path == jobsPath && !planted {
				planted = true
				h.api.put(t, migratePath, predecessorJob("Complete"))
			}
		})
		h.wantApplied("1.0.0")
		h.wantWritten("DELETE "+migratePath, true)
	})
	t.Run("the predecessor is replaced before its deletion", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publish("1.0.0", 1)
		h.api.put(t, migratePath, predecessorJob("Complete"))
		swapped := false
		h.api.onRequest(func(verb, path string) {
			if verb == http.MethodDelete && path == migratePath && !swapped {
				swapped = true
				h.api.edit(migratePath, func(o map[string]any) { child(o, "metadata")["uid"] = "another" })
			}
		})
		h.wantApplied("1.0.0")
	})
}

func TestAJobTheUpdaterDoesNotOwnBlocksTheStep(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		state     string
		operation func(h *harness) string
	}{
		"finished, of no operation":      {"Complete", func(*harness) string { return "" }},
		"finished, of an earlier one":    {"Complete", func(*harness) string { return "earlier" }},
		"finished, of this operation":    {"Complete", func(h *harness) string { return h.status().Operation.ID }},
		"still running, of no operation": {"Suspended", func(*harness) string { return "" }},
		"failed, of this operation":      {"Failed", func(h *harness) string { return h.status().Operation.ID }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			planted := false
			h.api.onRequest(func(verb, path string) {
				if verb != http.MethodPost || path != jobsPath || planted {
					return
				}
				planted = true
				job := predecessorJob(tc.state)
				child(job, "metadata")["labels"] = map[string]any{}
				child(job, "metadata")["annotations"] = map[string]any{OperationAnnotation: tc.operation(h)}
				h.api.put(t, migratePath, job)
			})
			for range 2 {
				if status := h.wantBlocked(ReasonNotAdopted); !strings.Contains(status.Message, "tenant-compute/migrate") || status.Applied != nil {
					t.Errorf("message = %q applied = %+v", status.Message, status.Applied)
				}
			}
			h.wantWritten("DELETE "+migratePath, false)
			h.api.drop(migratePath)
			h.wantApplied("1.0.0")
		})
	}
}

func TestResumeAdoptsTheJobItCreated(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		ttlGone  bool
		recreate bool
	}{{"still there", false, false}, {"removed by its TTL", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.api.jobState = ""
			h.api.onRequest(func(verb, path string) {
				if _, created := h.api.object(migratePath); created && verb == http.MethodGet && path == migratePath {
					h.api.fail(verb, path, http.StatusInternalServerError)
				}
			})
			_ = h.tickError()
			h.api.onRequest(nil)
			h.api.heal()
			h.api.forgetWrites()
			h.api.jobState = "Complete"
			if tc.ttlGone {
				h.api.drop(migratePath)
			} else {
				h.api.edit(migratePath, func(o map[string]any) { o["status"] = jobStatus("Complete") })
			}
			h.wantApplied("1.0.0")
			h.wantWritten("POST "+jobsPath, tc.recreate)
			h.wantWritten("DELETE "+migratePath, false)
		})
	}
}

func scaledBy(manager, subresource string) []any {
	return []any{map[string]any{
		"manager": manager, "operation": "Update", "subresource": subresource,
		"fieldsV1": map[string]any{"f:spec": map[string]any{"f:replicas": map[string]any{}}},
	}}
}

func TestReplicasYieldToAnAutoscaler(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		fields  []any
		yielded bool
	}{
		{"autoscaler", scaledBy("kube-controller-manager", "scale"), true},
		{"own scale", scaledBy(FieldManager, "scale"), false},
		{"plain edit", scaledBy("kubectl", ""), false},
		{"scale without replicas", []any{map[string]any{"manager": "x", "subresource": "scale"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.wantApplied("1.0.0")
			h.api.edit(webPath, func(o map[string]any) { child(o, "metadata")["managedFields"] = tc.fields })
			h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
			h.wantApplied("1.0.0")
			spec := child(h.api.lastBody(http.MethodPatch, webPath), "spec")
			if _, sent := spec["replicas"]; sent == tc.yielded {
				t.Errorf("replicas sent = %t, want %t", sent, !tc.yielded)
			}
		})
	}
}

func TestClaimIsOnlyEverCreated(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	claims := strings.TrimSuffix(claimPath, "/data")
	h.api.onRequest(func(verb, path string) {
		if verb == http.MethodPost && path == claims {
			h.api.put(t, claimPath, map[string]any{"metadata": map[string]any{"name": "data"}})
		}
	})
	h.wantApplied("1.0.0")
	h.api.onRequest(nil)
	h.api.forgetWrites()
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	h.wantApplied("1.0.0")
	h.wantWritten("POST "+claims, false)
	h.wantWritten("PATCH "+claimPath, false)
}

func TestPrune(t *testing.T) {
	t.Parallel()
	dropAll := withTemplates(func(m map[string]string) {
		delete(m, "settings")
		delete(m, "claim")
		delete(m, "network")
	})
	cases := []struct {
		name    string
		arrange func(h *harness)
		path    string
		deleted bool
	}{
		{"owned object", nil, settingsPath, true},
		{"network policy", nil, networkRulePath, true},
		{"claim", nil, claimPath, false},
		{"still rendered", nil, webPath, false},
		{"label removed", func(h *harness) {
			h.api.edit(settingsPath, func(o map[string]any) { child(o, "metadata")["labels"] = map[string]any{} })
		}, settingsPath, false},
		{"already gone", func(h *harness) { h.api.drop(settingsPath) }, settingsPath, false},
		{"deleted meanwhile", func(h *harness) {
			h.api.onRequest(func(verb, path string) {
				if verb == http.MethodDelete && path == settingsPath {
					h.api.drop(settingsPath)
				}
			})
		}, settingsPath, true},
		{"replaced meanwhile", func(h *harness) {
			h.api.onRequest(func(verb, path string) {
				if verb == http.MethodDelete && path == settingsPath {
					h.api.edit(settingsPath, func(o map[string]any) { child(o, "metadata")["uid"] = "another" })
				}
			})
		}, settingsPath, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.wantApplied("1.0.0")
			if tc.arrange != nil {
				tc.arrange(h)
			}
			h.publish("1.1.0", 2, dropAll)
			status := h.wantApplied("1.1.0")
			h.wantWritten("DELETE "+tc.path, tc.deleted)
			if len(status.Inventory) != 2 {
				t.Errorf("inventory = %+v, want only the rendered objects", status.Inventory)
			}
		})
	}
}

func TestPruneIgnoresForgedInventory(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	owned := map[string]any{"metadata": map[string]any{"labels": map[string]any{releaseverifier.OwnerLabelKey: releaseverifier.OwnerLabelValue}}}
	forged := map[string]InventoryEntry{
		"/api/v1/namespaces/tenant-compute/secrets/s":    {APIVersion: "v1", Kind: "Secret", Namespace: computeNamespace, Name: "s"},
		"/api/v1/namespaces/kube-system/configmaps/c":    {APIVersion: "v1", Kind: "ConfigMap", Namespace: "kube-system", Name: "c"},
		"/api/v1/namespaces/tenant-updater/configmaps/c": {APIVersion: "v1", Kind: "ConfigMap", Namespace: updaterNamespace, Name: "c"},
	}
	for path, entry := range forged {
		h.api.put(t, path, owned)
		h.editStatus(func(status *PlatformStatus) { status.Inventory = append(status.Inventory, entry) })
	}
	h.publish("1.1.0", 2)
	h.wantApplied("1.1.0")
	for path := range forged {
		h.wantWritten("DELETE "+path, false)
	}
}

func TestUnknownStepKindIsRefused(t *testing.T) {
	t.Parallel()
	err := (&session{}).runStep(t.Context(), plannedRelease{}, release.Step{Name: "x", Kind: "reboot"})
	var refusal *blockedError
	if !errors.As(err, &refusal) || refusal.reason != ReasonObjectRefused {
		t.Errorf("runStep = %v, want object_refused", err)
	}
}
