package symptom

import (
	"crypto/ecdsa"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	forgedVersion  = "1.1.0"
	forgedSequence = 2
)

var unapprovedDigest = "sha256:" + strings.Repeat("3", 64)

func withPolicy(policy releaseverifier.UpdatePolicy) func(*releaseapplier.Config) {
	return func(cfg *releaseapplier.Config) { cfg.Policy = policy }
}

func withAnotherImage(r *testRelease) {
	r.manifest.Components[0].Images[0].Digest = release.Digest(unapprovedDigest)
	for name, template := range r.templates {
		r.templates[name] = strings.ReplaceAll(template, appDigest, unapprovedDigest)
	}
}

type statusForgery func(status *releaseapplier.PlatformStatus, claimed releaseapplier.AppliedRelease)

func claimInstalled(status *releaseapplier.PlatformStatus, claimed releaseapplier.AppliedRelease) {
	status.Applied = &claimed
	for i := range status.Floors {
		status.Floors[i].Sequence = claimed.Sequence
		status.Floors[i].Digest = claimed.Digest
	}
}

func claimApplied(status *releaseapplier.PlatformStatus, claimed releaseapplier.AppliedRelease) {
	claimed.ConfigHash = string(release.DigestBytes([]byte("other settings")))
	claimInstalled(status, claimed)
}

func claimBegun(trigger releaseapplier.Trigger) statusForgery {
	return func(status *releaseapplier.PlatformStatus, claimed releaseapplier.AppliedRelease) {
		status.Operation = &releaseapplier.Operation{
			ID: "forged", Trigger: trigger, Version: claimed.Version, Sequence: claimed.Sequence, Digest: claimed.Digest,
			Channel: claimed.Channel, RootFingerprint: claimed.RootFingerprint, ConfigHash: claimed.ConfigHash, StartedAt: claimed.AppliedAt,
		}
	}
}

func claimAppliedAndBegun(status *releaseapplier.PlatformStatus, claimed releaseapplier.AppliedRelease) {
	claimBegun(releaseapplier.TriggerRelease)(status, claimed)
	claimApplied(status, claimed)
}

func (h *applierHarness) editStatus(change func(status *releaseapplier.PlatformStatus)) {
	h.t.Helper()
	state, found := h.findState()
	if !found || (state.Status.Applied == nil && state.Status.Operation == nil) {
		h.t.Fatal("the forgery needs a real install to start from")
	}
	change(&state.Status)
	if _, err := releaseapplier.NewK8sStateStore(h.admin, h.updaterNS).ReplaceStatus(timeout(h.t, 15*time.Second), state); err != nil {
		h.t.Fatalf("edit the PlatformState: %v", err)
	}
}

func (h *applierHarness) forgeStatus(digest release.Digest, forge statusForgery) {
	h.t.Helper()
	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		claimed := *status.Applied
		claimed.Version = forgedVersion
		claimed.Sequence = forgedSequence
		claimed.Digest = string(digest)
		forge(status, claimed)
	})
}

func (h *applierHarness) wantForgeryRefused(reason string, before map[string]string) releaseapplier.PlatformStatus {
	h.t.Helper()
	status := h.wantRefused(reason)
	if status.Target == nil || status.Target.Version != forgedVersion {
		h.t.Errorf("target = %+v, want the forged %s", status.Target, forgedVersion)
	}
	h.wantPlatform(before)
	return status
}

func (h *applierHarness) wantForgeryRolledBack() {
	h.t.Helper()
	for range 2 {
		h.wantApplied("1.0.0")
		h.wantWorkloadsOf("1.0.0")
		if image := h.get(deploymentResource, h.computeNS, "web").Spec.Template.Spec.Containers[0].Image; image != appImage(appDigest) {
			h.t.Errorf("web runs %s, want the image of 1.0.0", image)
		}
	}
}

func (h *applierHarness) withdrawApprovals() {
	h.t.Helper()
	store := releaseverifier.NewK8sReleaseApprovalStore(h.admin, h.updaterNS)
	approvals, err := store.List(timeout(h.t, 15*time.Second))
	if err != nil || len(approvals) == 0 {
		h.t.Fatalf("approvals = %v, %v, want at least one to withdraw", approvals, err)
	}
	for _, approval := range approvals {
		h.remove(h.updaterPath(releaseverifier.ReleaseApprovalResource, approval.Metadata.Name))
	}
	if left, err := store.List(timeout(h.t, 15*time.Second)); err != nil || len(left) != 0 {
		h.t.Fatalf("approvals left = %v, %v", left, err)
	}
}

func (h *applierHarness) wantSettingsChangeApplied(version, domain string) {
	h.t.Helper()
	h.changeDomain(domain)
	h.wantApplied(version)
	h.wantLiveDomain(domain)
}

func (h *applierHarness) requireCosignature() *ecdsa.PrivateKey {
	h.t.Helper()
	key, pemKey := generateECDSAP256CosignKey(h.t)
	keys, err := releaseverifier.ParseCosignPublicKeysPEM([]string{pemKey})
	if err != nil {
		h.t.Fatal(err)
	}
	h.restart(func(cfg *releaseapplier.Config) { cfg.CosignPublicKeys = keys })
	return key
}

func (h *applierHarness) approveCosigned(version string, sequence int64, digest release.Digest, key *ecdsa.PrivateKey) {
	h.t.Helper()
	signature, err := releaseverifier.SignCosignPayload(digest, sequence, key)
	if err != nil {
		h.t.Fatal(err)
	}
	h.approve(version, digest, signature)
}

var everyPolicy = []releaseverifier.UpdatePolicy{
	releaseverifier.UpdatePolicyApprove, releaseverifier.UpdatePolicyPatchAuto,
	releaseverifier.UpdatePolicyAuto, releaseverifier.UpdatePolicyManual,
}

func TestAStatusNamingAnUnapprovedReleaseDoesNotInstallIt(t *testing.T) {
	t.Parallel()
	type forgery struct {
		policy releaseverifier.UpdatePolicy
		forge  statusForgery
	}
	cases := map[string]forgery{
		"auto as applied and in flight":           {releaseverifier.UpdatePolicyAuto, claimAppliedAndBegun},
		"manual as applied and in flight":         {releaseverifier.UpdatePolicyManual, claimAppliedAndBegun},
		"control: approve as an update in flight": {releaseverifier.UpdatePolicyApprove, claimBegun(releaseapplier.TriggerRelease)},
	}
	for _, policy := range everyPolicy {
		cases[string(policy)+" as applied"] = forgery{policy, claimApplied}
		cases[string(policy)+" as a settings change in flight"] = forgery{policy, claimBegun(releaseapplier.TriggerFacts)}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t, withPolicy(tc.policy))
			h.approve("1.0.0", h.offer("1.0.0", 1), "")
			h.wantApplied("1.0.0")
			before := h.platform()
			next := h.publish(forgedVersion, forgedSequence, withAnotherImage, irreversibleMigration)
			h.forgeAllowList(appDigest, unapprovedDigest)
			h.forgeStatus(next, tc.forge)
			if name == "manual as a settings change in flight" {
				h.wantForgeryRolledBack()
				return
			}
			for range 2 {
				h.wantForgeryRefused(releaseapplier.ReasonApprovalMissing, before)
			}
		})
	}
}

func TestAStatusNamingAnUnapprovedBaseDoesNotLetItsPatchIn(t *testing.T) {
	t.Parallel()
	for _, policy := range everyPolicy {
		t.Run(string(policy), func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t, withPolicy(policy))
			h.approve("1.0.0", h.offer("1.0.0", 1), "")
			h.wantApplied("1.0.0")
			before := h.platform()
			base := h.publish(forgedVersion, forgedSequence, irreversibleMigration)
			patch := h.publish("1.1.1", 3, irreversibleMigration)
			h.forgePromotion("1.1.1", 3, patch)
			h.forgeAllowList(appDigest)
			h.restart(installing("1.1.1"))
			h.forgeStatus(base, claimInstalled)
			if status := h.wantRefused(releaseapplier.ReasonApprovalMissing); status.Target.Version != "1.1.1" {
				t.Errorf("target = %+v, want the offered 1.1.1", status.Target)
			}
			h.wantPlatform(before)
			h.approve("1.1.1", patch, "")
			h.wantApplied("1.1.1")
		})
	}
}

func TestAnEmptiedStatusDoesNotLeadBackToAnOlderRelease(t *testing.T) {
	t.Parallel()
	for _, policy := range []releaseverifier.UpdatePolicy{releaseverifier.UpdatePolicyPatchAuto, releaseverifier.UpdatePolicyAuto, releaseverifier.UpdatePolicyManual} {
		t.Run(string(policy), func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t, withPolicy(policy), installing("1.1.0"))
			older := h.publish("1.0.0", 1)
			digest := h.offer("1.1.0", 2)
			h.wantApplied("1.1.0")
			before := h.platform()
			h.forgePromotion("1.0.0", 1, older)
			h.forgeAllowList(appDigest)
			h.editStatus(func(status *releaseapplier.PlatformStatus) {
				*status = releaseapplier.PlatformStatus{Phase: releaseapplier.PhaseIdle}
			})
			h.restart(installing("1.0.0"))
			if status := h.wantRefused(releaseapplier.ReasonPointOfNoReturn); status.Applied != nil || !strings.Contains(status.Message, "1.1.0") {
				t.Errorf("applied = %+v message = %q, want nothing applied and what runs named", status.Applied, status.Message)
			}
			h.wantPlatform(before)

			h.restart(installing("1.1.0"))
			if status := h.wantApplied("1.1.0"); status.Applied.Digest != string(digest) || len(status.Floors) != 1 || status.Floors[0].Sequence != 2 {
				t.Errorf("applied = %+v floors = %+v, want the record of 1.1.0 back", status.Applied, status.Floors)
			}
		})
	}
}

func TestAnEmptiedStatusDoesNotLetAnUnapprovedMigrationIn(t *testing.T) {
	t.Parallel()
	for _, policy := range everyPolicy {
		t.Run(string(policy), func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t, withPolicy(policy))
			h.approve("1.0.0", h.offer("1.0.0", 1), "")
			h.wantApplied("1.0.0")
			before := h.platform()
			next := h.publish("1.1.0", 2, irreversibleMigration)
			h.forgePromotion("1.1.0", 2, next)
			h.forgeAllowList(appDigest)
			h.editStatus(func(status *releaseapplier.PlatformStatus) {
				*status = releaseapplier.PlatformStatus{Phase: releaseapplier.PhaseIdle}
			})
			h.restart(installing("1.1.0"))
			if status := h.wantRefused(releaseapplier.ReasonApprovalMissing); status.Applied != nil {
				t.Errorf("applied = %+v, want nothing applied", status.Applied)
			}
			h.wantPlatform(before)
			h.approve("1.1.0", next, "")
			h.wantApplied("1.1.0")
		})
	}
}

func TestAHeldHalfInstalledPatchGivesWayToTheNextPatchOnItsOwn(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyPatchAuto), withoutAutomaticRollback)
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.kubelet.setMigrateFate("Failed")
	held := h.offer("1.0.1", 2)
	h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonJobFailed)
	if label := h.get(deploymentResource, h.computeNS, "web").Metadata.Labels["helm.sh/chart"]; label != "app-1.0.1" {
		t.Fatalf("control: web carries %q, want every workload on the half-installed app-1.0.1", label)
	}
	h.kubelet.setMigrateFate("Complete")
	h.hold(held)
	h.offer("1.0.2", 3)
	h.wantApplied("1.0.2")
}

func TestAStatusNamingAReleaseManualDoesNotPinDoesNotInstallIt(t *testing.T) {
	t.Parallel()
	refused := func(h *applierHarness, before map[string]string) {
		h.wantForgeryRefused(releaseapplier.ReasonApprovalMissing, before)
	}
	rolledBack := func(h *applierHarness, _ map[string]string) { h.wantForgeryRolledBack() }
	forgeries := map[string]struct {
		forge statusForgery
		want  func(h *applierHarness, before map[string]string)
	}{
		"as applied":                     {claimApplied, refused},
		"as a settings change in flight": {claimBegun(releaseapplier.TriggerFacts), rolledBack},
		"as an update in flight":         {claimBegun(releaseapplier.TriggerRelease), rolledBack},
	}
	for name, tc := range forgeries {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyManual))
			h.offer("1.0.0", 1)
			h.wantApplied("1.0.0")
			before := h.platform()
			next := h.publish(forgedVersion, forgedSequence, withAnotherImage)
			h.forgeAllowList(appDigest, unapprovedDigest)
			h.forgeStatus(next, tc.forge)
			tc.want(h, before)
		})
	}
}

func TestAStatusNamingAReleaseWithoutTheCustomersCosignatureDoesNotInstallIt(t *testing.T) {
	t.Parallel()
	forgeries := map[string]statusForgery{
		"as applied":                     claimApplied,
		"as a settings change in flight": claimBegun(releaseapplier.TriggerFacts),
	}
	for name, forge := range forgeries {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyApprove))
			key := h.requireCosignature()
			h.approveCosigned("1.0.0", 1, h.offer("1.0.0", 1), key)
			h.wantApplied("1.0.0")
			before := h.platform()
			next := h.publish(forgedVersion, forgedSequence, withAnotherImage, irreversibleMigration)
			h.forgeAllowList(appDigest, unapprovedDigest)
			h.approve(forgedVersion, next, "")
			h.forgeStatus(next, forge)
			h.wantForgeryRefused(releaseapplier.ReasonCosignatureMissing, before)
		})
	}
}

func TestAStatusNamingAnUnapprovedReleaseWithTheSameImagesDoesNotInstallIt(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyApprove))
	h.approve("1.0.0", h.offer("1.0.0", 1), "")
	h.wantApplied("1.0.0")
	before := h.platform()
	next := h.publish(forgedVersion, forgedSequence)
	h.forgeAllowList(appDigest)
	h.forgeStatus(next, claimApplied)
	status := h.wantForgeryRefused(releaseapplier.ReasonApprovalMissing, before)
	for _, part := range []string{"release 1.1.0", "the running workloads are of 1.0.0", "approve it"} {
		if !strings.Contains(status.Message, part) {
			t.Errorf("message = %q, want it to contain %q", status.Message, part)
		}
	}
}

func TestASettingsChangeNeedsNoNewApproval(t *testing.T) {
	t.Parallel()
	t.Run("of an approved release, even once the approval is gone", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyApprove))
		h.approve("1.0.0", h.offer("1.0.0", 1), "")
		h.wantApplied("1.0.0")
		h.wantSettingsChangeApplied("1.0.0", "two.acme.internal")
		h.withdrawApprovals()
		h.wantSettingsChangeApplied("1.0.0", "three.acme.internal")
	})
	t.Run("of a patch that needed none, with a migration an earlier release ran", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyPatchAuto))
		h.offer("1.0.0", 1, irreversibleMigration)
		h.wantApplied("1.0.0")
		h.offer("1.0.1", 2, irreversibleMigration)
		h.wantApplied("1.0.1")
		h.wantSettingsChangeApplied("1.0.1", "two.acme.internal")
	})
	t.Run("of a patch that needed none, without a migration", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyPatchAuto))
		h.offer("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.offer("1.0.1", 2, withAnotherImage)
		h.wantApplied("1.0.1")
		h.wantSettingsChangeApplied("1.0.1", "two.acme.internal")
	})
	t.Run("of an adopted Helm install", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyPatchAuto))
		h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
		h.wantApplied("1.0.0")
		h.wantSettingsChangeApplied("1.0.0", "two.acme.internal")
	})
	t.Run("of a cosigned release", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyApprove))
		key := h.requireCosignature()
		h.approveCosigned("1.0.0", 1, h.offer("1.0.0", 1), key)
		h.wantApplied("1.0.0")
		h.wantSettingsChangeApplied("1.0.0", "two.acme.internal")
	})
	t.Run("of a release with a hand-edited image", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyPatchAuto))
		h.offer("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.patch(h.web()+"?fieldManager=kubectl-edit", `{"spec":{"template":{"spec":{"containers":[{"name":"main","image":"example.com/hotfix:1"}]}}}}`)
		h.wantSettingsChangeApplied("1.0.0", "two.acme.internal")
	})
	t.Run("after the policy became stricter", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyPatchAuto))
		h.offer("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.restart(withPolicy(releaseverifier.UpdatePolicyApprove))
		h.wantSettingsChangeApplied("1.0.0", "two.acme.internal")
	})
}

func (h *applierHarness) plantFinishedJob(name string) string {
	h.t.Helper()
	h.create(jobResource.collection(h.computeNS), map[string]any{
		"apiVersion": "batch/v1", "kind": "Job", "metadata": map[string]any{"name": name},
		"spec": map[string]any{"template": map[string]any{
			"spec": map[string]any{"restartPolicy": "Never", "containers": []any{map[string]string{"name": "main", "image": "example.com/tool:1"}}},
		}},
	})
	h.withRolledOutPlatform()
	planted := h.get(jobResource, h.computeNS, name)
	if conditions := planted.Status.Conditions; len(conditions) == 0 || conditions[len(conditions)-1].Type != "Complete" {
		h.t.Fatalf("control: the planted Job did not finish: %+v", planted.Status)
	}
	return planted.Metadata.UID
}

func TestAFinishedJobOfSomeoneElseIsNeitherDeletedNorTakenAsDone(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.expireJob("migrate")
	planted := h.plantFinishedJob("migrate")

	h.changeDomain("two.acme.internal")
	for range 2 {
		if status := h.wantRefused(releaseapplier.ReasonNotAdopted); !strings.Contains(status.Message, "Job "+h.computeNS+"/migrate") {
			t.Errorf("message = %q, want it to name the Job", status.Message)
		}
		if live := h.get(jobResource, h.computeNS, "migrate"); live.Metadata.UID != planted || live.Metadata.DeletionTimestamp != "" {
			t.Fatalf("the Job changed from %s to %+v", planted, live.Metadata)
		}
	}

	h.expireJob("migrate")
	h.wantApplied("1.0.0")
	if ran := h.get(jobResource, h.computeNS, "migrate"); ran.Metadata.UID == planted || ran.Metadata.Labels[releaseverifier.OwnerLabelKey] != releaseverifier.OwnerLabelValue {
		t.Errorf("the migrate Job = %+v, want the release's own", ran.Metadata)
	}
}

func TestTheShippedChartsShowWhichReleaseRuns(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyApprove), installing("1.3.0"))
	digest := h.publishShippedUmbrellas("1.3.0", 20)
	h.verifierPoll()
	h.approve("1.3.0", digest, "")
	h.wantApplied("1.3.0")

	var labelled []string
	for _, ns := range h.platformNamespaces() {
		for _, resource := range []kubeResource{deploymentResource, statefulResource} {
			workloads, err := h.list(timeout(t, 15*time.Second), resource, ns)
			if err != nil {
				t.Fatal(err)
			}
			for _, workload := range workloads {
				if label, stamped := workload.Metadata.Labels["helm.sh/chart"]; stamped {
					labelled = append(labelled, workload.Metadata.Name+" "+label)
				}
			}
		}
	}
	carriesNoVersion := func(label string) bool { return !strings.HasSuffix(label, "-1.3.0") }
	if len(labelled) == 0 || slices.ContainsFunc(labelled, carriesNoVersion) {
		t.Fatalf("helm.sh/chart labels = %v, want at least one and all with the release version: without it a settings change needs a new approval", labelled)
	}

	h.withdrawApprovals()
	h.changeDomain("moved.acme.internal")
	h.wantApplied("1.3.0")
}
