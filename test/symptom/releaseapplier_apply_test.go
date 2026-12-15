package symptom

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestApplierInstallsAPromotedReleaseInStepOrder(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.kubelet.rolloutDelay = 250 * time.Millisecond
	digest := h.offer("1.0.0", 1)
	status := h.wantApplied("1.0.0")

	events := h.kubelet.events()
	var order []string
	for _, event := range events {
		order = append(order, event.workload)
	}
	if want := []string{"Job/prepare", "Deployment/web", "Job/migrate"}; !slices.Equal(order, want) {
		t.Fatalf("workloads ran in order %v, want %v", order, want)
	}
	if got := events[0].existing; !slices.Equal(got, []string{"Job/prepare"}) {
		t.Errorf("objects while the prepare Job ran = %v, want only the Job", got)
	}
	if got := events[1].existing; slices.Contains(got, "Job/migrate") {
		t.Errorf("the migrate Job exists before the Deployment is rolled out: %v", got)
	}
	want := []string{"Job/migrate", "Job/prepare", "Deployment/web", "ConfigMap/settings", "PersistentVolumeClaim/data", "NetworkPolicy/web"}
	if got := events[2].existing; !slices.Equal(got, want) {
		t.Errorf("objects while the migrate Job ran = %v, want %v", got, want)
	}

	for _, object := range []kubeObject{
		h.get(jobResource, h.computeNS, "prepare"),
		h.get(jobResource, h.computeNS, "migrate"),
		h.get(deploymentResource, h.computeNS, "web"),
		h.get(configMapResource, h.computeNS, "settings"),
		h.get(claimResource, h.computeNS, "data"),
		h.get(netpolResource, h.computeNS, "web"),
	} {
		if got := object.Metadata.Labels[releaseverifier.OwnerLabelKey]; got != releaseverifier.OwnerLabelValue {
			t.Errorf("%s owner label = %q", object.Metadata.Name, got)
		}
	}
	if status.Applied.Digest != string(digest) || status.Applied.Sequence != 1 || status.Operation != nil || status.Applied.ConfigHash == "" {
		t.Errorf("applied = %+v operation = %+v", status.Applied, status.Operation)
	}
	h.wantApplied("1.0.0")
	if again := h.kubelet.events(); len(again) != len(events) {
		t.Errorf("a second reconcile restarted workloads: %+v", again[len(events):])
	}
}

func TestApplierWritesNothingForAnUnpromotedRelease(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.gate = releaseverifier.U1PolicyGate{}
	h.publish("1.0.0", 1)
	h.verifierPoll()
	if rel := getReleaseFromEnvtest(t, h.updaterNS, "release-1.0.0"); !rel.Status.Verified {
		t.Fatalf("control needs a verified release, got %+v", rel.Status)
	}
	h.forgeAllowList(appDigest)
	if status := h.wantEnded(releaseapplier.PhaseIdle, ""); status.Applied != nil {
		t.Errorf("applied = %+v, want nothing", status.Applied)
	}
	h.wantEmptyPlatform()
}

func TestApplierRefusesAManifestChangedAfterPromotion(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	digest := h.offer("1.0.0", 1)
	hash := strings.TrimPrefix(string(digest), "sha256:")
	h.feed.mu.Lock()
	changed := 0
	for path, raw := range h.repo.files {
		if strings.Contains(path, hash) && strings.HasSuffix(path, ".json") {
			h.repo.files[path] = []byte(strings.Replace(string(raw), strings.Repeat("a", 40), strings.Repeat("b", 40), 1))
			changed++
		}
	}
	h.feed.mu.Unlock()
	if changed != 1 {
		t.Fatalf("changed %d feed files, want the manifest", changed)
	}
	h.wantRefused(string(releasetrust.ReasonTampered))
	h.wantEmptyPlatform()
}

func TestApplierRefusesAReleaseBelowItsFloor(t *testing.T) {
	t.Parallel()
	cases := map[string]func(h *applierHarness){
		"release objects edited": func(h *applierHarness) {
			h.patch(h.releasePath("1.0.1")+"/status", `{"status":{"gate":{"promoted":false}}}`)
		},
		"release objects deleted": func(h *applierHarness) {
			h.remove(h.releasePath("1.0.1"))
		},
	}
	for name, hideNewer := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			old := h.publish("1.0.0", 1)
			h.offer("1.0.1", 2)
			h.wantApplied("1.0.1")
			before := h.platform()
			hideNewer(h)
			h.forgePromotion("1.0.0", 1, old)
			h.forgeAllowList(appDigest)
			if status := h.wantRefused(string(releasetrust.ReasonRollback)); status.Target.Version != "1.0.0" || status.Applied.Version != "1.0.1" {
				t.Errorf("target = %+v applied = %+v", status.Target, status.Applied)
			}
			h.wantPlatform(before)
		})
	}
}

func TestApplierNeedsAMatchingApproval(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		policy  releaseverifier.UpdatePolicy
		version string
		change  func(*testRelease)
	}{
		"a patch in approve mode":           {releaseverifier.UpdatePolicyApprove, "1.0.1", func(*testRelease) {}},
		"a minor under patch-auto":          {releaseverifier.UpdatePolicyPatchAuto, "1.1.0", func(*testRelease) {}},
		"a new irreversible one under auto": {releaseverifier.UpdatePolicyAuto, "1.0.1", irreversibleMigration},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			h.offer("1.0.0", 1)
			h.wantApplied("1.0.0")
			before := h.platform()
			h.restart(func(cfg *releaseapplier.Config) { cfg.Policy = tc.policy })
			digest := h.offer(tc.version, 2, tc.change)
			h.wantRefused(releaseapplier.ReasonApprovalMissing)
			h.approve("another-release", release.DigestBytes([]byte("another release")), "")
			h.wantRefused(releaseapplier.ReasonApprovalMissing)
			h.wantPlatform(before)
			h.approve(tc.version, digest, "")
			h.wantApplied(tc.version)
		})
	}
}

func TestApplierInstallsAFreshPlatformOnlyOnceApprovedInApproveMode(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.Policy = releaseverifier.UpdatePolicyApprove })
	digest := h.offer("1.0.0", 1)
	h.wantRefused(releaseapplier.ReasonApprovalMissing)
	h.wantEmptyPlatform()
	h.approve("1.0.0", digest, "")
	h.wantApplied("1.0.0")
}

func TestApplierInstallsAFreshPlatformWithMigrationsWithoutApproval(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1, irreversibleMigration)
	h.wantApplied("1.0.0")
}

func TestApplierNeedsTheCustomersCosignature(t *testing.T) {
	t.Parallel()
	key, pemKey := generateECDSAP256CosignKey(t)
	keys, err := releaseverifier.ParseCosignPublicKeysPEM([]string{pemKey})
	if err != nil {
		t.Fatal(err)
	}
	h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.CosignPublicKeys = keys })
	digest := h.offer("1.0.0", 1)
	h.wantRefused(releaseapplier.ReasonCosignatureMissing)
	replayed, err := releaseverifier.SignCosignPayload(digest, 2, key)
	if err != nil {
		t.Fatal(err)
	}
	h.approve("1.0.0-replayed", digest, replayed)
	h.wantRefused(releaseapplier.ReasonCosignatureMissing)
	h.wantEmptyPlatform()
	signature, err := releaseverifier.SignCosignPayload(digest, 1, key)
	if err != nil {
		t.Fatal(err)
	}
	h.approve("1.0.0", digest, signature)
	h.wantApplied("1.0.0")
}

func TestApplierRefusesAHeldRelease(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	digest := h.offer("1.0.0", 1)
	raw, err := releasetrust.SignHold(releasetrust.Hold{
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
	h.repo.placeListedHold(digest, raw)
	h.feed.mu.Unlock()
	h.wantRefused(string(releasetrust.ReasonHeld))
	h.wantEmptyPlatform()
}

func TestApplierNamesTheVersionAMigrationStartsFrom(t *testing.T) {
	t.Parallel()
	pin := func(version string) func(*releaseapplier.Config) {
		return func(cfg *releaseapplier.Config) {
			cfg.Policy = releaseverifier.UpdatePolicyManual
			cfg.ReleaseVersion = version
		}
	}
	h := newApplierHarness(t, pin("1.0.0"))
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	before := h.platform()

	h.publish("1.0.1", 2)
	h.restart(pin("1.0.2"))
	digest := h.offer("1.0.2", 3, func(r *testRelease) {
		r.addMigration(release.Migration{Class: release.MigrationExpand, RequiresFromVersion: "1.0.1"})
	})
	if status := h.wantRefused(releaseapplier.ReasonRequiresVersion); !strings.Contains(status.Message, "apply 1.0.1 first") || status.Target.Digest != string(digest) {
		t.Errorf("message = %q target = %+v", status.Message, status.Target)
	}
	h.wantPlatform(before)

	clearVerifierFloorAbove := func(version string) { h.remove(h.releasePath(version)) }
	clearVerifierFloorAbove("1.0.2")
	h.restart(pin("1.0.1"))
	h.verifierPoll()
	h.wantApplied("1.0.1")
	h.restart(pin("1.0.2"))
	h.verifierPoll()
	h.wantApplied("1.0.2")
}

func TestApplierRefusesARootThatDoesNotRequireTheLog(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessOnRoot(t, releasetrust.LogProofWarn)
	h.offer("1.0.0", 1)
	h.wantRefused(releaseapplier.ReasonSigsumNotRequired)
	h.wantEmptyPlatform()
	h.restart(func(cfg *releaseapplier.Config) { cfg.AllowUnenforcedSigsum = true })
	h.wantApplied("1.0.0")
}

func TestApplierWaitsForTheHandoff(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	for _, value := range []string{"null", `"false"`, `"TRUE"`} {
		h.patch(h.factsPath(), `{"data":{"`+installconfig.HandoffReadyKey+`":`+value+`}}`)
		h.wantRefused(releaseapplier.ReasonHandoffNotReady)
	}
	h.wantEmptyPlatform()
	h.patch(h.factsPath(), `{"data":{"`+installconfig.HandoffReadyKey+`":"`+installconfig.HandoffReadyValue+`"}}`)
	h.wantApplied("1.0.0")
}

func TestApplierRefusesAReleaseNotCheckedRecently(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.clock.advance(releaseapplier.DefaultReleaseMaxAge + time.Minute)
	h.wantRefused(releaseapplier.ReasonReleaseStale)
	h.wantEmptyPlatform()
	h.verifierPoll()
	h.wantApplied("1.0.0")
}

func TestApplierDoesNotRetryAFailedJobUntilAsked(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.kubelet.setMigrateFate("Failed")
	if status := h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonJobFailed); status.Failure == nil || status.Failure.Step != "migrate-app" || status.Applied != nil {
		t.Errorf("failure = %+v applied = %+v", status.Failure, status.Applied)
	}
	failed := h.get(jobResource, h.computeNS, "migrate").Metadata.UID
	before := h.platform()

	h.kubelet.setMigrateFate("Complete")
	for range 3 {
		h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonJobFailed)
	}
	h.wantPlatform(before)

	h.patch(h.statePath(), `{"metadata":{"annotations":{"`+releaseapplier.RetryAnnotation+`":"1"}}}`)
	h.wantApplied("1.0.0")
	if h.get(jobResource, h.computeNS, "migrate").Metadata.UID == failed {
		t.Error("the failed Job was not re-created")
	}
}

func TestApplierRefusesAReleaseVerifiedUnderAnotherPinnedRoot(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	underOldRoot := h.offer("1.0.0", 1)
	h.switchPinnedRoot()
	if underNewRoot := h.publish("1.0.0", 1); underNewRoot != underOldRoot {
		t.Fatalf("digest = %s then %s, want the same manifest under both roots", underOldRoot, underNewRoot)
	}
	h.wantRefused(releaseapplier.ReasonOtherPinnedRoot)
	h.patch(h.releasePath("1.0.0")+"/status", `{"status":{"pinnedRootFingerprint":null}}`)
	h.wantRefused(releaseapplier.ReasonOtherPinnedRoot)
	h.wantEmptyPlatform()
	h.verifierPoll()
	h.wantApplied("1.0.0")
}

func TestApplierIgnoresAnApprovalGivenUnderAnotherPinnedRoot(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.Policy = releaseverifier.UpdatePolicyApprove })
	h.approve("1.0.0", h.offer("1.0.0", 1), "")
	h.switchPinnedRoot()
	digest := h.offer("1.0.0", 1)
	h.wantRefused(releaseapplier.ReasonApprovalMissing)
	h.wantEmptyPlatform()
	h.approve("1.0.0", digest, "")
	h.wantApplied("1.0.0")
}
