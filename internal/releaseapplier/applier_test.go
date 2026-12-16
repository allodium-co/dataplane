package releaseapplier

import (
	"context"
	"errors"
	"net/http"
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

func TestFirstReleaseIsApplied(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	digest := h.publish("1.0.0", 1)
	status := h.wantApplied("1.0.0")

	want := []string{
		"PATCH " + settingsPath,
		"POST " + jobsPath,
		"POST " + strings.TrimSuffix(claimPath, "/data"),
		"PATCH " + networkRulePath,
		"PATCH " + webPath,
	}
	writes := h.api.platformWrites()
	if len(writes) != len(want)+1 || !slices.Equal(writes[len(want)-1:], []string{"POST " + jobsPath, "PATCH " + webPath}) {
		t.Errorf("writes = %v, want the applies, the Job and then the mark", writes)
	}
	for _, write := range want {
		h.wantWritten(write, true)
	}
	if status.Operation != nil || status.Failure != nil || status.PreviousApplied != nil {
		t.Errorf("leftovers: %+v %+v %+v", status.Operation, status.Failure, status.PreviousApplied)
	}
	if len(status.Inventory) != len(want) {
		t.Errorf("inventory = %+v", status.Inventory)
	}
	if status.Applied.Digest != digest || status.Applied.Sequence != 1 || status.Applied.RootFingerprint != h.applier.pinned {
		t.Errorf("applied = %+v", status.Applied)
	}
	if len(status.Floors) != 1 || status.Floors[0].Digest != digest || status.Floors[0].Sequence != 1 {
		t.Errorf("floors = %+v", status.Floors)
	}
	web := h.api.applies(webPath)[0]
	if text(web, "metadata", "labels", releaseverifier.OwnerLabelKey) != releaseverifier.OwnerLabelValue {
		t.Errorf("object metadata = %v, want the owner label", web["metadata"])
	}
	if label := text(web, "spec", "template", "metadata", "labels", releaseverifier.OwnerLabelKey); label != "" {
		t.Errorf("pod template carries the owner label %q", label)
	}
}

func TestNothingToDoLeavesThePlatformAlone(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.api.forgetWrites()
	h.clock.advance(time.Minute)
	status := h.wantApplied("1.0.0")
	h.wantNoPlatformWrites()
	if status.LastCheckedAt != formatTime(h.clock.Now()) {
		t.Errorf("lastCheckedAt = %s, want the last tick", status.LastCheckedAt)
	}
}

func TestUpgradeRecordsThePreviousRelease(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	first := h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.publish("1.1.0", 2)
	status := h.wantApplied("1.1.0")
	if status.PreviousApplied == nil || status.PreviousApplied.Digest != first {
		t.Errorf("previousApplied = %+v, want 1.0.0", status.PreviousApplied)
	}
	if status.Floors[0].Sequence != 2 {
		t.Errorf("floors = %+v, want sequence 2", status.Floors)
	}
}

func TestChangedFactsReapplyTheAppliedRelease(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	before := h.wantApplied("1.0.0")
	h.api.drop(releasePath("1.0.0"))
	h.api.forgetWrites()
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	status := h.wantApplied("1.0.0")

	if status.Applied.ConfigHash == before.Applied.ConfigHash || status.PreviousApplied != nil {
		t.Errorf("applied = %+v previous = %+v, want a new config hash and no previous release", status.Applied, status.PreviousApplied)
	}
	settings := h.api.lastBody(http.MethodPatch, settingsPath)
	if domain := text(settings, "data", "domain"); domain != "two.example.com" {
		t.Errorf("domain = %q, want the new fact", domain)
	}
	h.wantWritten("DELETE "+migratePath, true)
	h.wantWritten("POST "+jobsPath, true)
}

func TestManualPolicyAppliesOnlyTheNamedVersion(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(cfg *Config) {
		cfg.Policy = releaseverifier.UpdatePolicyManual
		cfg.ReleaseVersion = "1.0.0"
	})
	h.publish("2.0.0", 2)
	status := h.tick()
	if status.Phase != PhaseIdle || status.Applied != nil || !strings.Contains(status.Message, "waiting for release 1.0.0") {
		t.Fatalf("status = %+v, want Idle waiting for 1.0.0", status)
	}
	h.wantNoPlatformWrites()
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
}

func appendObject(object string) releaseOption {
	return withTemplates(func(templates map[string]string) { templates["extra"] = object })
}

func configMapNamed(name, namespace string) string {
	return "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + name + "\n  namespace: " + namespace + "\n"
}

func TestUnclearInputsBlockWithoutWriting(t *testing.T) {
	t.Parallel()
	otherDigest := "sha256:" + strings.Repeat("2", 64)
	publish := func(options ...releaseOption) func(h *harness) {
		return func(h *harness) { h.publish("1.0.0", 1, options...) }
	}
	dropStep := func(index int) releaseOption {
		return withManifest(func(m *release.Manifest) { m.Steps = slices.Delete(m.Steps, index, index+1) })
	}
	cases := []struct {
		name    string
		arrange func(h *harness)
		reason  string
		message string
	}{
		{"install-config missing", func(h *harness) { h.api.drop(factsPath) }, ReasonInstallConfigInvalid, "install-config"},
		{"install-config invalid", func(h *harness) { h.writeFacts("bad domain\\n", "1") }, ReasonInstallConfigInvalid, "domain"},
		{"handoff not ready", func(h *harness) { h.publish("1.0.0", 1); h.writeFacts("a.example.com", "0") }, ReasonHandoffNotReady, "handoff_ready=1"},
		{"release checked too long ago", func(h *harness) { h.publish("1.0.0", 1); h.clock.advance(31 * time.Minute) }, ReasonReleaseStale, "1.0.0"},
		{"release checked in the future", func(h *harness) { h.publish("1.0.0", 1); h.clock.advance(-6 * time.Minute) }, ReasonReleaseStale, "1.0.0"},
		{"release never checked", func(h *harness) {
			h.publish("1.0.0", 1)
			h.api.edit(releasePath("1.0.0"), func(o map[string]any) { delete(child(o, "status"), "lastCheckedAt") })
		}, ReasonReleaseStale, "1.0.0"},
		{"version is not semantic", func(h *harness) { h.promote("latest", 1, appImage); h.applier.cfg.ReleaseVersion = "latest" }, ReasonVerificationFailed, "latest"},
		{"version is not in the feed", func(h *harness) {
			h.reconfigure(releaseverifier.UpdatePolicyAuto, "1.5.0")
			h.publish("1.0.0", 1)
			h.promote("1.5.0", 5, appImage)
		}, string(releasetrust.ReasonNoRelease), "1.5.0"},
		{"digest differs from the feed", func(h *harness) { h.publish("1.0.0", 1); h.promote("1.0.0", 1, otherDigest) }, ReasonDigestMismatch, otherDigest},
		{"feed unreachable", func(h *harness) { h.publish("1.0.0", 1); h.feed.unreachable = true }, string(releasetrust.ReasonRepositoryUnavailable), "connection refused"},
		{"release held", func(h *harness) { h.feed.writeHold(release.Digest(h.publish("1.0.0", 1))) }, string(releasetrust.ReasonHeld), ""},
		{"release revoked", func(h *harness) {
			digest := h.publish("1.0.0", 1)
			h.feed.revoke(release.Revocation{Digest: release.Digest(digest), MinReplacementSequence: 2, Reason: "bad", RevokedAt: h.clock.Now().Format(time.RFC3339)})
		}, string(releasetrust.ReasonRevoked), ""},
		{"config schema too old", publish(withManifest(func(m *release.Manifest) { m.Requires.ConfigSchema = 99 })), ReasonRequirementsUnmet, "config_schema needs 99, the install has 1"},
		{"CRD revision too old", publish(withRequirement(func(r *release.Requirements) { r.CRDRevision = 20 })), ReasonRequirementsUnmet, "crd_revision needs 20, the install has 19"},
		{"CRD revision unknown", forgetting("crd_revision", func(r *release.Requirements) { r.CRDRevision = 1 }), ReasonRequirementsUnmet, "no valid crd_revision key"},
		{"module too old", publish(withRequirement(func(r *release.Requirements) { r.Module = "99.0.0" })), ReasonRequirementsUnmet, "module needs 99.0.0, the install has 1.4.0"},
		{"module unknown", forgetting("module_version", func(r *release.Requirements) { r.Module = "1.0.0" }), ReasonRequirementsUnmet, "no module_version key"},
		{"Kubernetes too old", publish(withRequirement(func(r *release.Requirements) { r.Kubernetes = "9.9.0" })), ReasonRequirementsUnmet, "kubernetes needs 9.9.0, the cluster has v1.33.2"},
		{"Kubernetes unknown", func(h *harness) {
			h.api.drop(versionPath)
			h.publish("1.0.0", 1, withRequirement(func(r *release.Requirements) { r.Kubernetes = "1.30" }))
		}, ReasonRequirementsUnmet, "kubernetes needs 1.30, the API server did not report"},
		{"chart not fetchable", publish(withManifest(func(m *release.Manifest) { m.Components[0].Chart.Digest = release.Digest(otherDigest) })), string(releasetrust.ReasonRepositoryUnavailable), ""},
		{"chart bytes differ", func(h *harness) {
			h.publish("1.0.0", 1)
			for digest := range h.charts {
				h.charts[digest] = []byte("tampered")
			}
		}, string(releasetrust.ReasonTampered), ""},
		{"chart does not render", publish(appendObject("{{ fail \"broken\" }}")), ReasonRenderFailed, "broken"},
		{"nothing rendered", publish(withManifest(func(m *release.Manifest) { m.Components[0].Chart = nil })), ReasonObjectRefused, "renders no objects"},
		{"kind not writable", publish(appendObject("apiVersion: v1\nkind: Secret\nmetadata: {name: s, namespace: tenant-compute}\n")), ReasonObjectRefused, "Secret tenant-compute/s"},
		{"updater namespace", publish(appendObject(configMapNamed("x", updaterNamespace))), ReasonObjectRefused, "updater namespace"},
		{"another component's namespace", publish(appendObject(configMapNamed("x", "tenant-storage"))), ReasonObjectRefused, "tenant-compute"},
		{"install-config name", publish(appendObject(configMapNamed("install-config", computeNamespace))), ReasonObjectRefused, "reserved"},
		{"object without a name", publish(appendObject("apiVersion: v1\nkind: ConfigMap\nmetadata: {namespace: tenant-compute}\n")), ReasonObjectRefused, "no name"},
		{"duplicate object", publish(appendObject(configMapNamed("settings", computeNamespace))), ReasonObjectRefused, "more than once"},
		{"image by tag", publish(withTemplates(func(m map[string]string) { m["web"] = webTemplate("ghcr.io/allodium-co/app:1.0") })), ReasonObjectRefused, "not pinned"},
		{"image not in the manifest", publish(withTemplates(func(m map[string]string) { m["web"] = webTemplate(pinned(otherDigest)) })), ReasonObjectRefused, otherDigest},
		{"image named in a string", publish(appendObject(configMapNamed("x", computeNamespace) + "data: {spark: '" + pinned(otherDigest) + "'}\n")), ReasonObjectRefused, otherDigest},
		{"pod template without containers", publish(appendObject("apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: c, namespace: tenant-compute}\nspec: {schedule: '@daily'}\n")), ReasonObjectRefused, "no containers"},
		{"image volume by tag", publish(appendObject("apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db, namespace: tenant-compute}\nspec:\n  template:\n    spec:\n      containers: [{name: a, image: '" + pinned(appImage) + "'}]\n      volumes: [{name: v, image: {reference: 'evil:latest'}}]\n")), ReasonObjectRefused, "evil:latest"},
		{"container without an image", publish(appendObject("apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db, namespace: tenant-compute}\nspec: {template: {spec: {containers: [{name: a, image: '" + pinned(appImage) + "'}, {name: b}]}}}\n")), ReasonObjectRefused, "not pinned"},
		{"Job without a step", publish(dropStep(1)), ReasonObjectRefused, "named by 0 job steps"},
		{"Job with two steps", publish(withManifest(func(m *release.Manifest) {
			m.Steps = append(m.Steps, release.Step{Name: "again", Kind: release.StepJob, Component: "app", Job: "migrate"})
		})), ReasonObjectRefused, "named by 2 job steps"},
		{"migration names an unknown Job", publish(withManifest(func(m *release.Manifest) {
			m.Steps = append(m.Steps, release.Step{Name: "other", Kind: release.StepJob, Component: "app", Job: "other"})
			m.Migrations = []release.Migration{{ID: "0001-other", Component: "app", Job: "other", Class: release.MigrationExpand}}
		})), ReasonObjectRefused, "does not render"},
		{"component without an apply step", publish(dropStep(0)), ReasonObjectRefused, "no apply step"},
		{"image not in the allow-list", func(h *harness) { h.publish("1.0.0", 1); h.allowImages(otherDigest) }, ReasonImageNotAllowed, "tenant-compute__"},
		{"allow-list missing", func(h *harness) { h.publish("1.0.0", 1); h.api.drop(allowListPath) }, ReasonImageNotAllowed, ""},
		{"object of a Helm release", func(h *harness) {
			h.publish("1.0.0", 1)
			h.api.put(h.t, settingsPath, map[string]any{"metadata": map[string]any{"annotations": map[string]any{helmReleaseAnnotation: "tenant"}}})
		}, ReasonNotAdopted, "settings"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			tc.arrange(h)
			status := h.wantBlocked(tc.reason)
			if !strings.Contains(status.Message, tc.message) {
				t.Errorf("message = %q, want it to contain %q", status.Message, tc.message)
			}
			if status.Operation != nil || len(status.Inventory) != 0 {
				t.Errorf("operation = %+v inventory = %v, want none", status.Operation, status.Inventory)
			}
			h.wantNoPlatformWrites()
		})
	}
}

func TestUnpromotedReleasesAreIgnored(t *testing.T) {
	t.Parallel()
	cases := map[string]func(status map[string]any){
		"unverified":    func(s map[string]any) { s["verified"] = false },
		"other phase":   func(s map[string]any) { s["phase"] = "Held" },
		"not promoted":  func(s map[string]any) { s["gate"] = map[string]any{"promoted": false} },
		"no gate":       func(s map[string]any) { delete(s, "gate") },
		"other channel": func(s map[string]any) { s["channel"] = "beta" },
		"bad digest":    func(s map[string]any) { s["digest"] = "sha256:nope" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.api.edit(releasePath("1.0.0"), func(o map[string]any) { change(child(o, "status")) })
			if status := h.tick(); status.Phase != PhaseIdle || status.Applied != nil {
				t.Errorf("status = %+v, want Idle", status)
			}
			h.wantNoPlatformWrites()
		})
	}
}

func TestApprovalUnblocksAnIrreversibleMigration(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	digest := h.publish("1.1.0", 2, withManifest(irreversible))
	h.api.forgetWrites()
	if status := h.wantBlocked(ReasonApprovalMissing); !strings.Contains(status.Message, "ReleaseApproval") {
		t.Errorf("message = %q, want it to name the ReleaseApproval", status.Message)
	}
	h.approve("sha256:" + strings.Repeat("2", 64))
	h.wantBlocked(ReasonApprovalMissing)
	h.wantNoPlatformWrites()
	h.approve(digest)
	h.wantApplied("1.1.0")
}

func TestOnlyWhatTheInstallLacksNeedsApproval(t *testing.T) {
	t.Parallel()
	revokeInstalled := func(h *harness, digest string) {
		h.feed.revoke(release.Revocation{Digest: release.Digest(digest), MinReplacementSequence: 2, Reason: "bad", RevokedAt: h.clock.Now().Format(time.RFC3339)})
	}
	contract := func(m *release.Manifest) {
		m.Migrations = []release.Migration{{ID: "0002-tidy", Component: "app", Job: "migrate", Class: release.MigrationContract}}
	}
	cases := map[string]struct {
		policy       releaseverifier.UpdatePolicy
		next         string
		migrations   func(m *release.Manifest)
		beforeUpdate func(h *harness, installedDigest string)
		wantApproval bool
	}{
		"patch with the installed migration":                  {policy: releaseverifier.UpdatePolicyPatchAuto, next: "1.0.1", migrations: irreversible},
		"patch with the installed migration of a revoked one": {policy: releaseverifier.UpdatePolicyPatchAuto, next: "1.0.1", migrations: irreversible, beforeUpdate: revokeInstalled},
		"patch with a new contract migration":                 {policy: releaseverifier.UpdatePolicyPatchAuto, next: "1.0.1", migrations: contract, wantApproval: true},
		"minor under patch-auto":                              {policy: releaseverifier.UpdatePolicyPatchAuto, next: "1.1.0", migrations: irreversible, wantApproval: true},
		"minor under auto":                                    {policy: releaseverifier.UpdatePolicyAuto, next: "1.1.0", migrations: irreversible},
		"minor with a new contract migration under auto":      {policy: releaseverifier.UpdatePolicyAuto, next: "1.1.0", migrations: contract, wantApproval: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, func(cfg *Config) { cfg.Policy = tc.policy })
			installed := h.publish("1.0.0", 1, withManifest(irreversible))
			h.wantApplied("1.0.0")
			if tc.beforeUpdate != nil {
				tc.beforeUpdate(h, installed)
			}
			h.publish(tc.next, 2, withManifest(tc.migrations))
			if tc.wantApproval {
				h.wantBlocked(ReasonApprovalMissing)
				return
			}
			h.wantApplied(tc.next)
		})
	}
}

func TestApprovePolicyGatesReleasesButNotFacts(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(cfg *Config) { cfg.Policy = releaseverifier.UpdatePolicyApprove })
	digest := h.publish("1.0.0", 1)
	h.wantBlocked(ReasonApprovalMissing)
	h.approve(digest)
	h.wantApplied("1.0.0")
	h.api.drop(approvalsPath + "/" + releaseverifier.ReleaseApprovalObjectName("1.0.0"))
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	h.wantApplied("1.0.0")
}

func TestMigrationBaseMustBeAppliedFirst(t *testing.T) {
	t.Parallel()
	fromVersion := withManifest(func(m *release.Manifest) {
		m.Migrations = []release.Migration{
			{ID: "0001-a", Component: "app", Job: "migrate", Class: release.MigrationExpand},
			{ID: "0002-b", Component: "app", Job: "migrate", Class: release.MigrationExpand, RequiresFromVersion: "1.5.0"},
			{ID: "0003-c", Component: "app", Job: "migrate", Class: release.MigrationExpand, RequiresFromVersion: "1.2.0"},
		}
	})
	t.Run("nothing applied", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t, installing("2.0.0"))
		h.publish("2.0.0", 3, fromVersion)
		h.wantApplied("2.0.0")
	})
	t.Run("older release applied", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publish("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.publish("2.0.0", 3, fromVersion)
		if status := h.wantBlocked(ReasonRequiresVersion); !strings.Contains(status.Message, "needs 1.5.0, the install has 1.0.0: apply a release with version 1.5.0 or higher first") {
			t.Errorf("message = %q", status.Message)
		}
	})
}

func TestUnenforcedSigsumNeedsAnExplicitFlag(t *testing.T) {
	t.Parallel()
	h := newHarnessWithRoot(t, releasetrust.LogProofWarn)
	h.publish("1.0.0", 1)
	h.wantBlocked(ReasonSigsumNotRequired)
	h.wantNoPlatformWrites()
	h.cfg.AllowUnenforcedSigsum = true
	h.restart()
	h.wantApplied("1.0.0")
}

func TestHoldRefusesFactsAndResumes(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	digest := h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	h.crashOn(http.MethodPatch, webPath)
	h.feed.writeHold(release.Digest(digest))
	if status := h.wantBlocked(string(releasetrust.ReasonHeld)); status.Operation == nil {
		t.Error("the interrupted operation was dropped")
	}
	h.writeFacts("three.example.com", installconfig.HandoffReadyValue)
	h.wantBlocked(string(releasetrust.ReasonHeld))
	h.wantNoPlatformWrites()
}

func TestRefusedWriteIsRetried(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.fail(http.MethodPatch, webPath, http.StatusUnprocessableEntity)
	status := h.wantBlocked(ReasonWriteRefused)
	if status.Operation == nil || !strings.Contains(status.Message, "injected failure") {
		t.Fatalf("status = %+v, want the operation kept and the API message", status)
	}
	h.api.heal()
	h.wantApplied("1.0.0")
}

func TestServerErrorsAreReturned(t *testing.T) {
	t.Parallel()
	cases := map[string][2]string{
		"state read":     {http.MethodGet, statePath},
		"facts read":     {http.MethodGet, factsPath},
		"release list":   {http.MethodGet, releasesPath},
		"allow-list":     {http.MethodGet, allowListPath},
		"live object":    {http.MethodGet, webPath},
		"object write":   {http.MethodPatch, webPath},
		"claim create":   {http.MethodPost, strings.TrimSuffix(claimPath, "/data")},
		"job create":     {http.MethodPost, jobsPath},
		"state create":   {http.MethodPost, strings.TrimSuffix(statePath, "/platform")},
		"state status":   {http.MethodPut, statePath + "/status"},
		"approvals list": {http.MethodGet, approvalsPath},
	}
	for name, request := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, func(cfg *Config) { cfg.Policy = releaseverifier.UpdatePolicyApprove })
			digest := h.publish("1.0.0", 1)
			h.approve(digest)
			h.crashOn(request[0], request[1])
			h.wantApplied("1.0.0")
		})
	}
}

func (h *harness) crashDuring(step, verb, path string) {
	h.t.Helper()
	h.api.onRequest(func(gotVerb, gotPath string) {
		if gotVerb != verb || gotPath != path {
			return
		}
		if op := h.status().Operation; op != nil && op.StepName == step {
			h.api.fail(verb, path, http.StatusServiceUnavailable)
		}
	})
	_ = h.tickError()
	h.api.onRequest(nil)
	h.api.heal()
	h.api.forgetWrites()
}

func TestOperationResumesAtTheInterruptedStep(t *testing.T) {
	t.Parallel()
	cases := []struct {
		step, verb, path string
		rewritten        []string
		untouched        []string
	}{
		{"apply-app", http.MethodPatch, webPath, []string{"PATCH " + webPath, "POST " + jobsPath}, nil},
		{"migrate-app", http.MethodPost, jobsPath, []string{"POST " + jobsPath}, nil},
		{"wait-app", http.MethodGet, webPath, []string{"DELETE " + settingsPath}, []string{"POST " + jobsPath}},
		{pruneStepName, http.MethodDelete, settingsPath, []string{"DELETE " + settingsPath}, []string{"POST " + jobsPath}},
	}
	for _, tc := range cases {
		t.Run(tc.step, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.wantApplied("1.0.0")
			h.publish("1.1.0", 2, withTemplates(func(m map[string]string) { delete(m, "settings") }))
			h.crashDuring(tc.step, tc.verb, tc.path)
			interrupted := h.status()
			if interrupted.Phase != PhaseApplying || interrupted.Operation == nil || interrupted.Operation.StepName != tc.step {
				t.Fatalf("interrupted status = %+v", interrupted)
			}
			h.restart()
			h.clock.advance(2 * time.Hour)
			h.wantApplied("1.1.0")
			for _, write := range tc.rewritten {
				h.wantWritten(write, true)
			}
			for _, write := range tc.untouched {
				h.wantWritten(write, false)
			}
			if applied := len(h.api.applies(webPath)) > 0; applied != (tc.step == "apply-app") {
				t.Errorf("web was applied again = %t after an interruption at %s", applied, tc.step)
			}
			if job := h.api.lastBody(http.MethodPost, jobsPath); job != nil &&
				text(job, "metadata", "annotations", OperationAnnotation) != interrupted.Operation.ID {
				t.Error("the resumed Job belongs to another operation")
			}
		})
	}
}

func TestRefusedOperationGivesWayToANewerRelease(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	digest := h.publish("1.0.0", 1)
	h.crashOn(http.MethodPatch, webPath)
	h.feed.revoke(release.Revocation{Digest: release.Digest(digest), MinReplacementSequence: 2, Reason: "bad", RevokedAt: h.clock.Now().Format(time.RFC3339)})
	if status := h.wantBlocked(string(releasetrust.ReasonRevoked)); status.Operation == nil {
		t.Fatal("the operation was dropped without a replacement")
	}
	h.publish("1.0.1", 2)
	h.wantBlocked(string(releasetrust.ReasonRevoked))
	h.reconfigure(releaseverifier.UpdatePolicyAuto, "1.0.1")
	h.wantApplied("1.0.1")
}

func TestUnreachableFeedDoesNotReplaceAnOperation(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.crashOn(http.MethodPatch, webPath)
	h.publish("1.0.1", 2)
	h.feed.unreachable = true
	status := h.wantBlocked(string(releasetrust.ReasonRepositoryUnavailable))
	if status.Operation.Version != "1.0.0" || status.Target.Version != "1.0.0" {
		t.Errorf("operation = %+v target = %+v, want 1.0.0 kept", status.Operation, status.Target)
	}
}

func TestChangedFactsWithoutAReleaseLeaveAnIncompleteOperation(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.crashOn(http.MethodPatch, webPath)
	h.api.drop(releasePath("1.0.0"))
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	h.wantBlocked(ReasonOperationIncomplete)
	h.wantNoPlatformWrites()
}

func TestFailedReleaseWaitsForAChange(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		change func(h *harness)
		want   string
	}{
		{"new retry token", func(h *harness) {
			h.api.edit(statePath, func(o map[string]any) {
				setMetadataEntry(child(o, "metadata"), "annotations", RetryAnnotation, "again")
			})
		}, "1.0.0"},
		{"changed facts", func(h *harness) { h.writeFacts("two.example.com", "1") }, "1.0.0"},
		{"newer release", func(h *harness) {
			h.publish("1.0.1", 2)
			h.reconfigure(releaseverifier.UpdatePolicyAuto, "1.0.1")
		}, "1.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.api.jobState = "Failed"
			first := h.wantFailed(ReasonJobFailed)
			if first.Failure.Step != "migrate-app" || !strings.Contains(first.Failure.Message, "job says Failed") || first.Operation == nil {
				t.Fatalf("failure = %+v operation = %+v", first.Failure, first.Operation)
			}
			h.api.forgetWrites()
			h.api.jobState = "Complete"
			h.wantFailed(ReasonJobFailed)
			h.wantNoPlatformWrites()
			tc.change(h)
			status := h.wantApplied(tc.want)
			if status.Failure != nil {
				t.Errorf("failure = %+v, want it cleared", status.Failure)
			}
			h.wantWritten("DELETE "+migratePath, true)
		})
	}
}

func TestFailureRemembersTheRetryToken(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.jobState = "Failed"
	h.wantFailed(ReasonJobFailed)
	h.api.edit(statePath, func(o map[string]any) {
		setMetadataEntry(child(o, "metadata"), "annotations", RetryAnnotation, "again")
	})
	if status := h.wantFailed(ReasonJobFailed); status.Failure.RetryToken != "again" {
		t.Fatalf("failure = %+v, want the used token", status.Failure)
	}
	h.api.forgetWrites()
	h.wantFailed(ReasonJobFailed)
	h.wantNoPlatformWrites()
}

func TestLock(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		lock  Lock
		taken bool
	}{
		{"held by another", Lock{Holder: "applier-b", RenewedAt: "2026-12-15T11:58:30Z"}, false},
		{"held by another with a slightly fast clock", Lock{Holder: "applier-b", RenewedAt: "2026-12-15T12:00:30Z"}, false},
		{"expired", Lock{Holder: "applier-b", RenewedAt: "2026-12-15T11:58:00Z"}, true},
		{"far in the future", Lock{Holder: "applier-b", RenewedAt: "2027-12-15T12:00:00Z"}, true},
		{"own", Lock{Holder: "applier-a", RenewedAt: "2026-12-15T11:59:59Z"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.api.put(t, statePath, PlatformState{Metadata: ObjectMeta{Name: PlatformStateObjectName}, Status: PlatformStatus{Phase: PhaseIdle, Lock: &tc.lock}})
			status := h.tick()
			if applied := status.Applied != nil; applied != tc.taken {
				t.Errorf("applied = %t, want %t", applied, tc.taken)
			}
			if !tc.taken {
				h.wantNoPlatformWrites()
				if *status.Lock != tc.lock {
					t.Errorf("lock = %+v, want it untouched", status.Lock)
				}
			}
		})
	}
}

func TestLosingTheLockStopsTheOperation(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.onRequest(func(verb, path string) {
		if verb == http.MethodPatch && path == webPath {
			h.editStatus(func(status *PlatformStatus) { status.Lock.Holder = "applier-b" })
		}
	})
	if err := h.tickError(); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("Tick: %v, want ErrStateConflict", err)
	}
	h.wantWritten("POST "+jobsPath, false)
	if status := h.status(); status.Lock.Holder != "applier-b" {
		t.Errorf("lock = %+v, want the other holder kept", status.Lock)
	}
}

func TestLockIsRenewedWhileWaiting(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.rollout = false
	renewals := make(map[string]bool)
	h.api.onRequest(func(verb, path string) {
		if verb != http.MethodGet || path != webPath {
			return
		}
		if status := h.status(); status.Operation != nil && status.Operation.StepName == "wait-app" {
			renewals[status.Lock.RenewedAt] = true
			h.clock.advance(25 * time.Second)
		}
	})
	h.wantFailed(ReasonStepTimeout)
	if len(renewals) < 20 {
		t.Errorf("saw %d lock renewals over a 10 minute wait, want one for each 25 s", len(renewals))
	}
}

func TestRunReleasesTheLockOnShutdown(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(cfg *Config) { cfg.Interval = time.Millisecond })
	h.publish("1.0.0", 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.applier.Run(ctx) }()
	for !h.applier.Ready() {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run: %v", err)
	}
	if status := h.status(); status.Lock != nil || status.Applied == nil {
		t.Errorf("status = %+v, want an applied release and no lock", status)
	}
}

func TestReleaseLockKeepsAnotherHolder(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.applier.ReleaseLock(t.Context())
	h.tick()
	h.editStatus(func(status *PlatformStatus) { status.Lock.Holder = "applier-b" })
	h.applier.ReleaseLock(t.Context())
	if status := h.status(); status.Lock == nil || status.Lock.Holder != "applier-b" {
		t.Errorf("lock = %+v, want applier-b kept", status.Lock)
	}
	h.editStatus(func(status *PlatformStatus) { status.Lock.Holder = "applier-a" })
	h.api.fail(http.MethodPut, statePath+"/status", http.StatusInternalServerError)
	h.applier.ReleaseLock(t.Context())
	if status := h.status(); status.Lock == nil {
		t.Error("the lock was released although the write failed")
	}
}

func TestReleaseLockSurvivesALateWriteOfItsOwn(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.tick()
	var late sync.Once
	h.api.onRequest(func(verb, path string) {
		if verb == http.MethodPut && path == statePath+"/status" {
			late.Do(func() { h.editStatus(func(status *PlatformStatus) { status.Message = "late" }) })
		}
	})
	h.applier.ReleaseLock(t.Context())
	if status := h.status(); status.Lock != nil || status.Message != "late" {
		t.Errorf("status = %+v, want the late write kept and no lock", status)
	}
}

func TestNewApplierRefusesUnsafeConfiguration(t *testing.T) {
	t.Parallel()
	cases := map[string]func(cfg *Config, deps *Dependencies){
		"no namespace":             func(c *Config, _ *Dependencies) { c.Namespace = " " },
		"no holder":                func(c *Config, _ *Dependencies) { c.Holder = "" },
		"negative interval":        func(c *Config, _ *Dependencies) { c.Interval = -time.Second },
		"slow lock renewal":        func(c *Config, _ *Dependencies) { c.LockRenewInterval = 2 * time.Minute },
		"no namespace map":         func(c *Config, _ *Dependencies) { c.Render.NamespaceMap = nil },
		"updater namespace mapped": func(c *Config, _ *Dependencies) { c.Namespace = computeNamespace },
		"no repository":            func(_ *Config, d *Dependencies) { d.Repo = nil },
		"no charts":                func(_ *Config, d *Dependencies) { d.Charts = nil },
		"no pinned root":           func(c *Config, _ *Dependencies) { c.PinnedRoot = nil },
		"unknown channel":          func(c *Config, _ *Dependencies) { c.Channel = "nightly" },
		"unknown policy":           func(c *Config, _ *Dependencies) { c.Policy = "always" },
		"bad release version":      func(c *Config, _ *Dependencies) { c.ReleaseVersion = "newest" },
	}
	h := newHarness(t)
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg, deps := h.cfg, h.dependencies()
			change(&cfg, &deps)
			if _, err := NewApplier(cfg, deps); err == nil {
				t.Error("NewApplier succeeded")
			}
		})
	}
	cfg := h.cfg
	cfg.Now = nil
	if applier, err := NewApplier(cfg, h.dependencies()); err != nil || applier.cfg.Interval != DefaultInterval || applier.cfg.Now == nil {
		t.Errorf("defaults = %+v, %v", applier, err)
	}
}
