package symptom

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	rolledBackEvent     = "Warning " + releaseapplier.ReleaseRolledBackEventReason
	rollbackFailedEvent = "Warning " + releaseapplier.RollbackFailedEventReason
	rollbackHaltedEvent = "Warning " + releaseapplier.RollbackHaltedEventReason
)

type apiCall struct {
	verb        string
	path        string
	contentType string
	name        string
	body        string
	dryRun      bool
}

func (c apiCall) writesPlatform() bool {
	return c.verb != http.MethodGet && !strings.Contains(c.path, "/platformstates") && !strings.HasSuffix(c.path, "/events")
}

func (c apiCall) appliesWorkload() bool {
	return c.verb == http.MethodPatch && strings.Contains(c.path, "/deployments/") && !c.isJSONPatch()
}

func (c apiCall) isJSONPatch() bool {
	return c.contentType == "application/json-patch+json"
}

func (c apiCall) removesOrigin() bool {
	return c.isJSONPatch() && strings.Contains(c.body, `"remove"`)
}

func (c apiCall) writesState() bool {
	return c.verb == http.MethodPut && strings.Contains(c.path, "/platformstates/")
}

func (c apiCall) createsJob(name string) bool {
	return c.verb == http.MethodPost && strings.HasSuffix(c.path, "/jobs") && c.name == name
}

func (h *applierHarness) refuseCalls(refuse func(call apiCall) bool) {
	h.t.Helper()
	ca, err := os.ReadFile(h.caFile)
	if err != nil {
		h.t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	target, err := url.Parse(h.apiServer)
	if err != nil {
		h.t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(raw))
		var object kubeObject
		_ = json.Unmarshal(raw, &object)
		if refuse(apiCall{verb: req.Method, path: req.URL.Path, contentType: req.Header.Get("Content-Type"), name: object.Metadata.Name, body: string(raw), dryRun: req.URL.Query().Has("dryRun")}) {
			http.Error(w, `{"message":"the API server went away"}`, http.StatusServiceUnavailable)
			return
		}
		proxy.ServeHTTP(w, req)
	}))
	h.t.Cleanup(srv.Close)
	direct := h.applierClient
	h.t.Cleanup(func() { h.applierClient = direct })
	if h.applierClient, err = k8sclient.NewFromFiles(srv.URL, h.tokenFile, h.caFile); err != nil {
		h.t.Fatal(err)
	}
	h.restart()
}

func (h *applierHarness) tickThatCrashes() {
	h.t.Helper()
	h.withKubelet(func(ctx context.Context) {
		if _, err := h.applier.Tick(ctx); err == nil {
			h.t.Fatal("control: the Tick was not interrupted")
		}
	})
}

func withoutAutomaticRollback(cfg *releaseapplier.Config) {
	cfg.DisableAutomaticRollback = true
}

func withSecondWorkload(r *testRelease) {
	r.templates["api"] = deploymentYAML("api", appImage(appDigest))
}

func withOwnObjects(r *testRelease) {
	r.templates["extra-settings"] = configMapYAML("extra-settings", "{{ .Release.Namespace }}")
	r.templates["extra-web"] = deploymentYAML("extra-web", appImage(r.manifest.Components[0].Images[0].Digest.String()))
}

func contracting(r *testRelease) {
	r.addMigration(release.Migration{Class: release.MigrationContract})
}

func migratingFirst(r *testRelease) {
	steps := r.manifest.Steps
	last := len(steps) - 1
	r.manifest.Steps = append([]release.Step{steps[last]}, steps[:last]...)
}

func (h *applierHarness) failUpdate(version string, sequence int64, changes ...func(*testRelease)) {
	h.t.Helper()
	h.offer(version, sequence, changes...)
	h.failMigrate()
}

func (h *applierHarness) failMigrate() {
	h.t.Helper()
	h.kubelet.setMigrateFate("Failed")
	h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonJobFailed)
	h.kubelet.setMigrateFate("Complete")
	h.settleWorkloads()
}

func (h *applierHarness) settleWorkloads() {
	h.t.Helper()
	h.withKubelet(func(context.Context) {
		eventually(h.t, "every workload observed", func(context.Context) bool {
			for _, workload := range h.workloads() {
				live := h.raw(deploymentResource, h.computeNS, workload.Metadata.Name)
				status, _ := live["status"].(map[string]any)
				metadata, _ := live["metadata"].(map[string]any)
				if status["observedGeneration"] != metadata["generation"] {
					return false
				}
			}
			return true
		})
	})
}

func (h *applierHarness) wantRolledBack(from, to string) releaseapplier.PlatformStatus {
	h.t.Helper()
	status := h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonRolledBack)
	h.wantStillOn(to, status)
	if status.Target == nil || status.Target.Version != from || status.Rollback == nil || status.Rollback.Version != from || status.Failure != nil || status.Operation != nil {
		h.t.Errorf("target = %+v rollback = %+v failure = %+v operation = %+v, want the rollback from %s recorded", status.Target, status.Rollback, status.Failure, status.Operation, from)
	}
	for _, part := range []string{from, to} {
		if !strings.Contains(status.Message, part) {
			h.t.Errorf("message = %q, want it to name %s", status.Message, part)
		}
	}
	h.wantWorkloadsOf(to)
	return status
}

func (h *applierHarness) workloads() []kubeObject {
	h.t.Helper()
	listed, err := h.list(timeout(h.t, 15*time.Second), deploymentResource, h.computeNS)
	if err != nil || len(listed) == 0 {
		h.t.Fatalf("workloads = %v, %v", listed, err)
	}
	return listed
}

func (h *applierHarness) wantWorkloadsOf(version string) {
	h.t.Helper()
	h.wantWorkloadsLabelled(version)
	for _, workload := range h.workloads() {
		if origin, marked := workload.Metadata.Annotations[releaseapplier.OriginAnnotation]; marked {
			h.t.Errorf("Deployment %s still carries origin %s", workload.Metadata.Name, origin)
		}
	}
}

func (h *applierHarness) wantHalted(reason string, before map[string]string) {
	h.t.Helper()
	for range 2 {
		status := h.wantEnded(releaseapplier.PhaseFailed, reason)
		if status.Failure == nil || status.Failure.Digest != status.Target.Digest || !strings.Contains(status.Message, "is not rolled back") {
			h.t.Errorf("failure = %+v message = %q, want the failed update kept and why it is not rolled back", status.Failure, status.Message)
		}
	}
	h.wantPlatform(before)
}

func (h *applierHarness) haltedEvents() int {
	h.t.Helper()
	return h.outcomeEvents()[rollbackHaltedEvent]
}

func (h *applierHarness) revoke(version string, sequence int64, digest release.Digest) {
	h.t.Helper()
	h.changeFeed(func(repo *testReleaseRepo) {
		repo.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: repo.now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{{Version: version, Sequence: sequence, Digest: digest, MinReplacementSequence: sequence + 1, Reason: "bad build", RevokedAt: repo.now.Format(time.RFC3339)}},
		}, repo.rootKeys[:2])
	})
}

func TestUpdateThatNeverBecomesReadyIsRolledBackOnce(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyPatchAuto))
	before := h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.kubelet.setPodFate(ofRelease("web", "1.0.1"), neverReady())
	failed := h.offer("1.0.1", 2, waitingHalfAMinute, withAnotherImage, withOwnObjects)
	status := h.tickWhile(func(context.Context) {
		h.waitForStep("wait-app")
		eventually(t, "a release that is never ready", func(context.Context) bool { return h.kubelet.anyPlayed(neverReady()) })
		h.clock.advance(time.Minute)
	})
	if status.Phase != releaseapplier.PhaseFailed || status.Reason != releaseapplier.ReasonStepTimeout {
		t.Fatalf("status = %s/%s %q", status.Phase, status.Reason, status.Message)
	}
	h.get(configMapResource, h.computeNS, "extra-settings")
	h.remove(h.releasePath("1.0.0"))

	status = h.wantRolledBack("1.0.1", "1.0.0")
	if status.Applied.Digest != string(before) || len(status.Floors) != 1 || status.Floors[0].Sequence != 2 || status.Floors[0].Digest != string(failed) {
		t.Errorf("applied = %+v floors = %+v, want the old release under the floor of the failed one", status.Applied, status.Floors)
	}
	if image := h.get(deploymentResource, h.computeNS, "web").Spec.Template.Spec.Containers[0].Image; image != appImage(appDigest) {
		t.Errorf("web runs %s, want the image of 1.0.0", image)
	}
	for _, object := range []struct {
		resource kubeResource
		name     string
	}{{configMapResource, "extra-settings"}, {deploymentResource, "extra-web"}} {
		if _, found := h.find(object.resource, h.computeNS, object.name); found {
			t.Errorf("%s %s of the failed release is still there", object.resource.kind, object.name)
		}
	}

	h.kubelet.setPodFate(ofRelease("web", "1.0.1"), becomesReady())
	platform := h.platform()
	h.wantRolledBack("1.0.1", "1.0.0")
	h.restart()
	h.wantRolledBack("1.0.1", "1.0.0")
	h.patch(h.statePath(), `{"metadata":{"annotations":{"`+releaseapplier.RetryAnnotation+`":"1"}}}`)
	h.wantRolledBack("1.0.1", "1.0.0")
	h.verifierPoll()
	h.wantRolledBack("1.0.1", "1.0.0")
	h.wantPlatform(platform)
	h.wantOutcomeEvents(map[string]int{appliedEvent: 1, failedEvent: 1, rolledBackEvent: 1})
}

func TestUpdateThatFailsBeforeItChangesAnythingIsRolledBack(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	h.observeWorkloads()
	web := h.get(deploymentResource, h.computeNS, "web").Metadata
	h.offer("1.1.0", 2, migratingFirst)
	h.failMigrate()
	if got := h.get(deploymentResource, h.computeNS, "web").Metadata; got.ResourceVersion != web.ResourceVersion {
		t.Fatal("control: the update changed web before it failed")
	}
	h.wantRolledBack("1.1.0", "1.0.0")
	h.changeDomain("two.acme.internal")
	h.wantRolledBack("1.1.0", "1.0.0")
	h.wantLiveDomain("two.acme.internal")
	h.wantOutcomeEvents(map[string]int{appliedEvent: 2, failedEvent: 1, rolledBackEvent: 1})
}

func TestRollbackThatFailsItselfStops(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	h.offer("1.1.0", 2)
	h.kubelet.setMigrateFate("Failed")
	h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonJobFailed)
	status := h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonRollbackFailed)
	for _, part := range []string{"1.1.0", "1.0.0", releaseapplier.ReasonJobFailed} {
		if !strings.Contains(status.Message, part) {
			t.Errorf("message = %q, want it to name %s", status.Message, part)
		}
	}
	h.kubelet.setMigrateFate("Complete")
	before := h.platform()
	for range 2 {
		h.restart()
		h.verifierPoll()
		h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonRollbackFailed)
	}
	h.wantPlatform(before)
	h.wantOutcomeEvents(map[string]int{appliedEvent: 1, failedEvent: 1, rollbackFailedEvent: 1})

	h.patch(h.statePath(), `{"metadata":{"annotations":{"`+releaseapplier.RetryAnnotation+`":"1"}}}`)
	h.wantRolledBack("1.1.0", "1.0.0")
}

func TestNewerReleaseReplacesAFailedRollback(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	h.offer("1.1.0", 2)
	h.kubelet.setMigrateFate("Failed")
	h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonJobFailed)
	h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonRollbackFailed)
	h.kubelet.setMigrateFate("Complete")
	before := h.platform()
	h.offer("1.0.1", 3)
	h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonRollbackFailed)
	h.wantPlatform(before)
	h.offer("1.1.1", 4)
	if status := h.wantApplied("1.1.1"); status.Rollback != nil {
		t.Errorf("rollback = %+v, want it cleared", status.Rollback)
	}
	h.wantWorkloadsOf("1.1.1")
}

func TestRevokedReleaseIsNotRolledBackTo(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*testRelease){"after workloads changed": func(*testRelease) {}, "before any workload changed": migratingFirst} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			digest := h.offer("1.0.0", 1)
			h.wantApplied("1.0.0")
			h.failUpdate("1.1.0", 2, change)
			h.revoke("1.0.0", 1, digest)
			before := h.platform()
			h.wantHalted(string(releasetrust.ReasonRevoked), before)
			h.restart()
			h.wantHalted(string(releasetrust.ReasonRevoked), before)
			h.wantOutcomeEvents(map[string]int{appliedEvent: 1, failedEvent: 1, rollbackHaltedEvent: 1})

			h.offer("1.1.1", 3)
			h.wantApplied("1.1.1")
		})
	}
}

func TestUpdatePastAMigrationThatCannotBeUndoneIsNotRolledBack(t *testing.T) {
	t.Parallel()
	steps := map[string]func(*testRelease){"after workloads changed": func(*testRelease) {}, "before any workload changed": migratingFirst}
	for name, order := range steps {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			digest := h.offer("1.1.0", 2, contracting, order)
			h.approve("1.1.0", digest, "")
			var away atomic.Bool
			away.Store(true)
			h.refuseCalls(func(call apiCall) bool { return away.Load() && call.createsJob("migrate") })
			h.expireJob("migrate")
			h.tickThatCrashes()
			if op := h.status().Operation; op == nil || op.PointOfNoReturn != "0001-app" {
				t.Fatalf("operation = %+v, want the migration recorded before its Job exists", op)
			}
			if _, found := h.find(jobResource, h.computeNS, "migrate"); found {
				t.Fatal("control: the Job was created")
			}
			away.Store(false)
			h.restart()
			h.failMigrate()
			before := h.platform()
			h.wantHalted(releaseapplier.ReasonPointOfNoReturn, before)

			job := h.get(jobResource, h.computeNS, "migrate")
			if job.Metadata.Annotations[releaseapplier.NoReturnAnnotation] != "1.1.0@"+string(digest) {
				t.Errorf("Job annotations = %v, want the release whose migration it is", job.Metadata.Annotations)
			}
			h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Operation.PointOfNoReturn = "" })
			h.wantHalted(releaseapplier.ReasonPointOfNoReturn, before)

			h.expireJob("migrate")
			h.wantHalted(releaseapplier.ReasonPointOfNoReturn, h.platform())
			if events := h.haltedEvents(); events != 1 {
				t.Errorf("%d halted events, want 1", events)
			}
		})
	}
	t.Run("control: the install already had the migration", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		h.offer("1.0.0", 1, contracting)
		h.wantApplied("1.0.0")
		h.failUpdate("1.1.0", 2, contracting)
		h.wantRolledBack("1.1.0", "1.0.0")
	})
}

func TestFailedUpdateStaysWhereItIsWhenAutomaticRollbackIsOff(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	h.restart(withoutAutomaticRollback)
	h.failUpdate("1.1.0", 2)
	before := h.platform()
	for range 2 {
		h.wantStillOn("1.0.0", h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonJobFailed))
	}
	h.wantPlatform(before)
	h.wantOutcomeEvents(map[string]int{appliedEvent: 1, failedEvent: 1})

	h.restart(withPolicy(releaseverifier.UpdatePolicyManual), installing("1.0.0"))
	h.wantApplied("1.0.0")
	h.wantWorkloadsOf("1.0.0")
	h.wantOutcomeEvents(map[string]int{appliedEvent: 1, failedEvent: 1, rolledBackEvent: 1})
}

func TestEditedRecordDoesNotRollBackToAnotherRelease(t *testing.T) {
	t.Parallel()
	setUp := func(t *testing.T) (*applierHarness, releaseapplier.AppliedRelease) {
		t.Helper()
		h := newUpdateHarness(t)
		older := *h.status().Applied
		h.offer("1.0.1", 2)
		h.wantApplied("1.0.1")
		return h, older
	}
	claimOlder := func(h *applierHarness, older releaseapplier.AppliedRelease) {
		h.editStatus(func(status *releaseapplier.PlatformStatus) { claimInstalled(status, older) })
	}
	t.Run("edited after the update failed", func(t *testing.T) {
		t.Parallel()
		h, older := setUp(t)
		h.failUpdate("1.1.0", 3)
		claimOlder(h, older)
		h.wantHalted(releaseapplier.ReasonPointOfNoReturn, h.platform())
	})
	t.Run("edited before the update started", func(t *testing.T) {
		t.Parallel()
		h, older := setUp(t)
		h.offer("1.1.0", 3)
		claimOlder(h, older)
		h.failMigrate()
		h.wantHalted(releaseapplier.ReasonPointOfNoReturn, h.platform())
	})
	t.Run("edited before an update that fails before it changes anything", func(t *testing.T) {
		t.Parallel()
		h, older := setUp(t)
		h.offer("1.1.0", 3, migratingFirst)
		claimOlder(h, older)
		h.failMigrate()
		h.wantHalted(releaseapplier.ReasonPointOfNoReturn, h.platform())
	})
	onlyDigest := func(h *applierHarness, older releaseapplier.AppliedRelease) {
		h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Digest = older.Digest })
	}
	t.Run("only the digest edited before the update, the rest after it failed", func(t *testing.T) {
		t.Parallel()
		h, older := setUp(t)
		h.offer("1.1.0", 3)
		onlyDigest(h, older)
		h.failMigrate()
		claimOlder(h, older)
		h.wantHalted(releaseapplier.ReasonPointOfNoReturn, h.platform())
	})
	t.Run("edited so that the running release counts as an update", func(t *testing.T) {
		t.Parallel()
		h, older := setUp(t)
		h.editStatus(func(status *releaseapplier.PlatformStatus) {
			claimed := older
			claimed.Version = status.Applied.Version
			claimInstalled(status, claimed)
		})
		h.failMigrate()
		if op := h.status().Operation; op == nil || op.Version != "1.0.1" {
			t.Fatalf("control: operation = %+v, want 1.0.1 installed over itself", op)
		}
		claimOlder(h, older)
		h.wantHalted(releaseapplier.ReasonPointOfNoReturn, h.platform())
	})
	t.Run("control: the genuine record", func(t *testing.T) {
		t.Parallel()
		h, _ := setUp(t)
		h.failUpdate("1.1.0", 3)
		h.wantRolledBack("1.1.0", "1.0.1")
	})
}

func TestInstallKeepsWorkingAfterARollback(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	h.failUpdate("1.1.0", 2)
	h.wantRolledBack("1.1.0", "1.0.0")
	h.changeDomain("two.acme.internal")
	if status := h.wantRolledBack("1.1.0", "1.0.0"); status.Floors[0].Sequence != 2 {
		t.Errorf("floors = %+v, want them kept", status.Floors)
	}
	h.wantLiveDomain("two.acme.internal")
	if events := h.outcomeEvents(); events[rolledBackEvent] != 1 {
		t.Errorf("events = %v, want one rollback", events)
	}
	h.offer("1.1.1", 3)
	if status := h.wantApplied("1.1.1"); status.Rollback != nil || status.Floors[0].Sequence != 3 {
		t.Errorf("rollback = %+v floors = %+v, want a clean install of 1.1.1", status.Rollback, status.Floors)
	}
	h.wantWorkloadsOf("1.1.1")
}

func TestRollbackCutShortIsFinishedByTheNextApplier(t *testing.T) {
	t.Parallel()
	for name, order := range map[string]func(*testRelease){"after workloads changed": func(*testRelease) {}, "before any workload changed": migratingFirst} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			h.offer("1.0.0", 1, withSecondWorkload)
			h.wantApplied("1.0.0")
			h.failUpdate("1.1.0", 2, withSecondWorkload, order)
			var applied atomic.Int32
			h.refuseCalls(func(call apiCall) bool { return call.appliesWorkload() && applied.Add(1) == 2 })
			h.tickThatCrashes()
			if op := h.status().Operation; op == nil || op.Trigger != releaseapplier.TriggerRollback || applied.Load() != 2 {
				t.Fatalf("control: operation = %+v after %d workloads, want half a rollback", op, applied.Load())
			}
			h.restart()
			h.wantRolledBack("1.1.0", "1.0.0")
			h.wantOutcomeEvents(map[string]int{appliedEvent: 1, failedEvent: 1, rolledBackEvent: 1})
		})
	}
}

func TestUpdateCutShortBeforeItIsRecordedStillCompletes(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1, withSecondWorkload)
	origin := h.wantApplied("1.0.0").Applied.Digest
	h.wantWorkloadsOf("1.0.0")
	h.offer("1.1.0", 2, withSecondWorkload)
	var removed atomic.Bool
	h.refuseCalls(func(call apiCall) bool {
		if call.removesOrigin() {
			removed.Store(true)
		}
		return removed.Load() && call.writesState()
	})
	h.kubelet.setMigrateFate("")
	specs := map[string]any{}
	h.withKubelet(func(ctx context.Context) {
		ended := make(chan error, 1)
		go func() {
			_, err := h.applier.Tick(ctx)
			ended <- err
		}()
		h.waitForStep("migrate-app")
		for _, workload := range h.workloads() {
			specs[workload.Metadata.Name] = h.raw(deploymentResource, h.computeNS, workload.Metadata.Name)["spec"]
			if got := workload.Metadata.Annotations[releaseapplier.OriginAnnotation]; got != origin {
				t.Errorf("%s carries origin %q during the update, want %s", workload.Metadata.Name, got, origin)
			}
			if _, marked := workload.Spec.Template.Metadata.Annotations[releaseapplier.OriginAnnotation]; marked {
				t.Errorf("the pods of %s carry the origin", workload.Metadata.Name)
			}
		}
		h.kubelet.setMigrateFate("Complete")
		if err := <-ended; err == nil {
			t.Error("control: the Tick was not interrupted")
		}
	})
	if status := h.status(); status.Applied.Version != "1.0.0" || status.Operation == nil {
		t.Fatalf("control: applied = %+v operation = %+v, want 1.1.0 not recorded yet", status.Applied, status.Operation)
	}
	h.wantWorkloadsOf("1.1.0")
	for _, workload := range h.workloads() {
		if now := h.raw(deploymentResource, h.computeNS, workload.Metadata.Name)["spec"]; !reflect.DeepEqual(now, specs[workload.Metadata.Name]) {
			t.Errorf("removing the origin changed the spec of %s to %v", workload.Metadata.Name, now)
		}
	}
	removed.Store(false)
	h.restart()
	if status := h.wantApplied("1.1.0"); status.Rollback != nil {
		t.Errorf("rollback = %+v", status.Rollback)
	}
	h.wantWorkloadsOf("1.1.0")
	h.wantOutcomeEvents(map[string]int{appliedEvent: 2})
}

func TestRollbackWaitsForTheCosignatureOfTheOldRelease(t *testing.T) {
	t.Parallel()
	for name, order := range map[string]func(*testRelease){"after workloads changed": func(*testRelease) {}, "before any workload changed": migratingFirst} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			key := h.requireCosignature()
			old := h.offer("1.0.0", 1)
			h.approveCosigned("1.0.0", 1, old, key)
			h.wantApplied("1.0.0")
			h.approveCosigned("1.1.0", 2, h.offer("1.1.0", 2, order), key)
			h.failMigrate()
			h.withdrawApprovals()
			h.wantHalted(releaseapplier.ReasonCosignatureMissing, h.platform())
			h.approveCosigned("1.0.0", 1, old, key)
			h.wantRolledBack("1.1.0", "1.0.0")
		})
	}
}

func TestReleaseVersionGoesBackWhileTheUpdateIsUnfinished(t *testing.T) {
	t.Parallel()
	setUp := func(t *testing.T) *applierHarness {
		t.Helper()
		h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyManual))
		h.offer("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.restart(installing("1.1.0"))
		return h
	}
	t.Run("a blocked update", func(t *testing.T) {
		t.Parallel()
		h := setUp(t)
		h.kubelet.setPodFate("migrate", cannotBeScheduled())
		h.offer("1.1.0", 2)
		h.wantRefused(releaseapplier.ReasonUnschedulable)
		h.kubelet.forgetPodFate("migrate")
		h.restart(installing("1.0.0"))
		status := h.wantApplied("1.0.0")
		h.wantWorkloadsOf("1.0.0")
		if status.Rollback == nil || status.Rollback.Reason != "" || status.Floors[0].Sequence != 2 {
			t.Errorf("rollback = %+v floors = %+v", status.Rollback, status.Floors)
		}
		h.wantApplied("1.0.0")
		h.wantOutcomeEvents(map[string]int{appliedEvent: 1, blockedEvent: 1, rolledBackEvent: 1})
	})
	t.Run("not once it completed", func(t *testing.T) {
		t.Parallel()
		h := setUp(t)
		h.offer("1.1.0", 2)
		h.wantApplied("1.1.0")
		before := h.platform()
		h.restart(installing("1.0.0"))
		h.verifierPoll()
		status := h.tick()
		h.wantStillOn("1.1.0", status)
		if status.Rollback != nil {
			t.Errorf("rollback = %+v", status.Rollback)
		}
		h.wantPlatform(before)
	})
	t.Run("a failed update it still names", func(t *testing.T) {
		t.Parallel()
		h := setUp(t)
		h.failUpdate("1.1.0", 2)
		h.wantRolledBack("1.1.0", "1.0.0")
		h.wantRolledBack("1.1.0", "1.0.0")
	})
	t.Run("refused by hand", func(t *testing.T) {
		t.Parallel()
		h := setUp(t)
		old := h.status().Applied.Digest
		h.kubelet.setPodFate("migrate", cannotBeScheduled())
		h.offer("1.1.0", 2)
		h.wantRefused(releaseapplier.ReasonUnschedulable)
		h.hold(release.Digest(old))
		h.restart(installing("1.0.0"))
		before := h.platform()
		for range 2 {
			if status := h.wantRefused(string(releasetrust.ReasonHeld)); status.Target.Version != "1.1.0" || status.Failure != nil {
				t.Errorf("target = %+v failure = %+v", status.Target, status.Failure)
			}
		}
		h.wantPlatform(before)
		h.wantOutcomeEvents(map[string]int{appliedEvent: 1, blockedEvent: 1, rollbackHaltedEvent: 1})
	})
}

func TestRunningJobOfTheFailedUpdateIsGoneBeforeTheRollbackWrites(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	h.kubelet.setPodFate("migrate", neverReady())
	h.offer("1.1.0", 2)
	status := h.tickWhile(func(context.Context) {
		h.waitForStep("migrate-app")
		eventually(t, "the migrate pod", func(context.Context) bool { return h.kubelet.anyPlayed(neverReady()) })
		h.clock.advance(11 * time.Minute)
	})
	if status.Reason != releaseapplier.ReasonStepTimeout {
		t.Fatalf("status = %s/%s %q", status.Phase, status.Reason, status.Message)
	}
	job := h.get(jobResource, h.computeNS, "migrate")
	pod := podResource.item(h.computeNS, podOfJob(job))
	h.kubelet.podGrace = 300 * time.Millisecond
	var checked, early atomic.Int32
	h.refuseCalls(func(call apiCall) bool {
		if !call.writesPlatform() || call.verb == http.MethodDelete {
			return false
		}
		h.kubelet.forgetPodFate("migrate")
		checked.Add(1)
		_, podStatus, err := h.admin.Get(context.Background(), pod)
		raw, _, jobErr := h.admin.Get(context.Background(), jobResource.item(h.computeNS, "migrate"))
		if err != nil || jobErr != nil || podStatus != http.StatusNotFound || bytes.Contains(raw, []byte(job.Metadata.UID)) {
			early.Add(1)
		}
		return false
	})
	h.wantRolledBack("1.1.0", "1.0.0")
	if checked.Load() == 0 || early.Load() != 0 {
		t.Errorf("%d of %d writes of the rollback came while the Job of the failed update still ran", early.Load(), checked.Load())
	}
}

func TestSecondUpdateOverAHalfInstalledOneGoesBackToTheOldRelease(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	h.kubelet.setPodFate(ofRelease("web", "1.1.0"), cannotBeScheduled())
	h.offer("1.1.0", 2)
	h.wantRefused(releaseapplier.ReasonUnschedulable)
	h.failUpdate("1.1.1", 3)
	if status := h.wantRolledBack("1.1.1", "1.0.0"); status.Floors[0].Sequence != 3 {
		t.Errorf("floors = %+v", status.Floors)
	}
}

func TestEditedRecordDoesNotHideAMigrationThatCannotBeUndone(t *testing.T) {
	t.Parallel()
	record := func(h *applierHarness, applied releaseapplier.AppliedRelease) {
		h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied = &applied })
	}
	wantNoWayBack := func(h *applierHarness, genuine releaseapplier.AppliedRelease) {
		h.t.Helper()
		record(h, genuine)
		before := h.platform()
		h.wantHalted(releaseapplier.ReasonPointOfNoReturn, before)
		h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Operation.PointOfNoReturn = "" })
		h.wantHalted(releaseapplier.ReasonPointOfNoReturn, before)
	}
	t.Run("names a release that already has the migration", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		genuine := *h.status().Applied
		claimed := genuine
		claimed.Version, claimed.Sequence = "1.0.1", 2
		claimed.Digest = string(h.offer("1.0.1", 2, contracting))
		h.approve("1.1.0", h.offer("1.1.0", 3, contracting, migratingFirst), "")
		record(h, claimed)
		h.failMigrate()
		wantNoWayBack(h, genuine)
	})
	t.Run("has the digest of an older release", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		older := h.status().Applied.Digest
		h.offer("1.0.1", 2)
		genuine := *h.wantApplied("1.0.1").Applied
		h.approve("1.1.0", h.offer("1.1.0", 3, contracting, migratingFirst), "")
		claimed := genuine
		claimed.Digest = older
		record(h, claimed)
		h.failMigrate()
		wantNoWayBack(h, genuine)
	})
	claimUpdate := func(genuine releaseapplier.AppliedRelease, digest release.Digest) releaseapplier.AppliedRelease {
		genuine.Version, genuine.Sequence, genuine.Digest = "1.1.0", 2, string(digest)
		return genuine
	}
	t.Run("names the update itself before it starts", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		genuine := *h.status().Applied
		digest := h.offer("1.1.0", 2, contracting, migratingFirst)
		h.approve("1.1.0", digest, "")
		claimed := claimUpdate(genuine, digest)
		claimed.ConfigHash = string(release.DigestBytes([]byte("other settings")))
		record(h, claimed)
		h.failMigrate()
		wantNoWayBack(h, genuine)
	})
	t.Run("names the update itself once the workloads are changed", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		genuine := *h.status().Applied
		digest := h.offer("1.1.0", 2, contracting)
		h.approve("1.1.0", digest, "")
		var away atomic.Bool
		away.Store(true)
		h.refuseCalls(func(call apiCall) bool {
			return away.Load() && call.verb == http.MethodDelete && strings.HasSuffix(call.path, "/jobs/migrate")
		})
		h.tickThatCrashes()
		if op := h.status().Operation; op == nil || op.PointOfNoReturn != "" {
			t.Fatalf("control: operation = %+v, want it cut short before the migration", op)
		}
		if origin := h.get(deploymentResource, h.computeNS, "web").Metadata.Annotations[releaseapplier.OriginAnnotation]; origin != genuine.Digest {
			t.Fatalf("control: web carries origin %q, want %s", origin, genuine.Digest)
		}
		record(h, claimUpdate(genuine, digest))
		away.Store(false)
		h.failMigrate()
		wantNoWayBack(h, genuine)
	})
}

func TestMigrationOfTheOldReleaseItselfDoesNotStopTheRollback(t *testing.T) {
	t.Parallel()
	wantReturnTo := func(h *applierHarness, version string, digest release.Digest, next int64) {
		h.t.Helper()
		h.kubelet.setPodFate(ofRelease("web", "1.1.0"), neverReady())
		h.offer("1.1.0", next, contracting, waitingHalfAMinute)
		if status := h.tickWhile(func(context.Context) {
			h.waitForStep("wait-app")
			eventually(h.t, "a release that is never ready", func(context.Context) bool { return h.kubelet.anyPlayed(neverReady()) })
			h.clock.advance(time.Minute)
		}); status.Reason != releaseapplier.ReasonStepTimeout {
			h.t.Fatalf("status = %s/%s %q", status.Phase, status.Reason, status.Message)
		}
		if marker := h.get(jobResource, h.computeNS, "migrate").Metadata.Annotations[releaseapplier.NoReturnAnnotation]; marker != version+"@"+string(digest) {
			h.t.Fatalf("control: the Job of %s carries %q", version, marker)
		}
		h.wantRolledBack("1.1.0", version)
	}
	t.Run("run by a first install", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		digest := h.offer("1.0.0", 1, contracting)
		h.wantApplied("1.0.0")
		wantReturnTo(h, "1.0.0", digest, 2)
	})
	t.Run("run by an update whose start was not proven", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		h.offer("1.0.0", 1, contracting)
		h.wantApplied("1.0.0")
		digest := h.offer("1.0.1", 2, contracting)
		h.approve("1.0.1", digest, "")
		h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Digest = unapprovedDigest })
		h.wantApplied("1.0.1")
		wantReturnTo(h, "1.0.1", digest, 3)
	})
}

func (h *applierHarness) wantMarked(version string, digest release.Digest) {
	h.t.Helper()
	for _, workload := range h.workloads() {
		if got := workload.Metadata.Annotations[releaseapplier.NoReturnAnnotation]; got != version+"@"+string(digest) {
			h.t.Errorf("Deployment %s carries marker %q, want %s@%s", workload.Metadata.Name, got, version, digest)
		}
	}
}

func TestMarkerOfAMigrationOutlivesALaterApplyOfTheWorkload(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	genuine := *h.status().Applied
	before := h.get(deploymentResource, h.computeNS, "web").Metadata
	if mark := before.Annotations[releaseapplier.NoReturnAnnotation]; len(before.Annotations) != 1 || mark != "1.0.0@"+genuine.Digest {
		t.Fatalf("control: web carries %v, want only the mark of 1.0.0", before.Annotations)
	}
	digest := h.offer("1.1.0", 2, contracting, migratingFirst)
	h.approve("1.1.0", digest, "")
	var applied atomic.Bool
	h.refuseCalls(func(call apiCall) bool {
		if call.appliesWorkload() {
			applied.Store(true)
			return false
		}
		return applied.Load() && call.writesState()
	})
	h.tickThatCrashes()
	applied.Store(false)
	web := h.get(deploymentResource, h.computeNS, "web").Metadata
	if web.Labels["helm.sh/chart"] != "app-1.1.0" || web.Annotations[releaseapplier.OriginAnnotation] != genuine.Digest {
		t.Fatalf("control: web = %+v, want 1.1.0 applied over the marker", web)
	}
	h.wantMarked("1.1.0", digest)
	if _, marked := h.get(deploymentResource, h.computeNS, "web").Spec.Template.Metadata.Annotations[releaseapplier.NoReturnAnnotation]; marked {
		t.Error("the pods of web carry the marker, so writing it restarts them")
	}

	h.expireJob("migrate")
	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		status.Operation.PointOfNoReturn = ""
		status.Failure = &releaseapplier.Failure{Version: "1.1.0", Digest: string(digest), ConfigHash: status.Operation.ConfigHash, Reason: releaseapplier.ReasonJobFailed, Message: "edited", FailedAt: genuine.AppliedAt}
	})
	h.settleWorkloads()
	h.wantHalted(releaseapplier.ReasonPointOfNoReturn, h.platform())
}

func TestEditedOperationCannotGetRidOfTheMarker(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	h.approve("1.1.0", h.offer("1.1.0", 2, contracting), "")
	h.failMigrate()
	h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonPointOfNoReturn)
	failure := *h.status().Failure
	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		status.Operation.ID, status.Operation.PointOfNoReturn, status.Failure = "other", "", nil
	})
	var deleted, edited atomic.Bool
	h.refuseCalls(func(call apiCall) bool {
		if !strings.HasSuffix(call.path, "/jobs/migrate") {
			return false
		}
		if call.verb == http.MethodDelete {
			deleted.Store(true)
			return false
		}
		if deleted.Load() && edited.CompareAndSwap(false, true) {
			h.editStatus(func(status *releaseapplier.PlatformStatus) {
				status.Operation.PointOfNoReturn, status.Failure = "", &failure
			})
		}
		return false
	})
	h.tickThatCrashes()
	if _, found := h.find(jobResource, h.computeNS, "migrate"); found || !edited.Load() {
		t.Fatalf("control: edited = %t, Job exists = %t, want the marked Job gone", edited.Load(), found)
	}
	h.settleWorkloads()
	h.wantHalted(releaseapplier.ReasonPointOfNoReturn, h.platform())
}

func TestEditedRecordDoesNotResumeTheOldReleaseOverAMigration(t *testing.T) {
	t.Parallel()
	resumed := func(genuine releaseapplier.AppliedRelease) func(*releaseapplier.PlatformStatus) {
		return func(status *releaseapplier.PlatformStatus) {
			status.Failure = nil
			claimInstalled(status, genuine)
			claimBegun(releaseapplier.TriggerFacts)(status, genuine)
		}
	}
	emptied := func(releaseapplier.AppliedRelease) func(*releaseapplier.PlatformStatus) {
		return func(status *releaseapplier.PlatformStatus) {
			*status = releaseapplier.PlatformStatus{Phase: releaseapplier.PhaseIdle}
		}
	}
	cases := map[string]struct {
		edit   func(releaseapplier.AppliedRelease) func(*releaseapplier.PlatformStatus)
		failed bool
		order  func(*testRelease)
	}{
		"resumed after the update failed before any workload changed": {resumed, true, migratingFirst},
		"resumed after the update completed":                          {resumed, false, func(*testRelease) {}},
		"emptied after the update completed":                          {emptied, false, func(*testRelease) {}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			genuine := *h.status().Applied
			h.approve("1.0.0", release.Digest(genuine.Digest), "")
			digest := h.offer("1.1.0", 2, contracting, tc.order)
			h.approve("1.1.0", digest, "")
			if tc.failed {
				h.failMigrate()
			} else {
				h.wantApplied("1.1.0")
			}
			h.remove(h.releasePath("1.1.0"))
			h.editStatus(tc.edit(genuine))
			h.settleWorkloads()
			before := h.platform()
			for range 2 {
				h.wantRefused(releaseapplier.ReasonPointOfNoReturn)
			}
			h.wantPlatform(before)
			h.wantMarked("1.1.0", digest)
		})
	}
}

func TestMarkerOutlivesAChangeOfThePinnedRoot(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	digest := h.offer("1.1.0", 2, contracting)
	h.approve("1.1.0", digest, "")
	h.wantApplied("1.1.0")
	h.switchPinnedRoot()
	h.resetFloorForPinnedRoot()
	rebuilt := h.offer("1.1.0", 1, contracting, withAnotherImage)
	h.approve("1.1.0", rebuilt, "")
	h.settleWorkloads()
	before := h.platform()
	h.wantRefused(releaseapplier.ReasonPointOfNoReturn)
	h.wantPlatform(before)
	next := h.offer("1.1.1", 2, contracting)
	h.approve("1.1.1", next, "")
	h.wantApplied("1.1.1")
	h.wantMarked("1.1.1", next)
}
