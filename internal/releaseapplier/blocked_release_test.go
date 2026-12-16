package releaseapplier

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func (h *harness) wantDomain(want string) {
	h.t.Helper()
	settings, _ := h.api.object(settingsPath)
	if got := text(settings, "data", "domain"); got != want {
		h.t.Errorf("live domain = %q, want %q", got, want)
	}
}

func TestChangedFactsReachTheAppliedReleaseBehindABlockedOne(t *testing.T) {
	t.Parallel()
	cases := map[string]func(h *harness){
		ReasonApprovalMissing: func(h *harness) { h.publish("1.1.0", 2, withManifest(irreversible)) },
		ReasonRequiresVersion: func(h *harness) {
			h.publish("1.1.0", 2, withManifest(func(m *release.Manifest) {
				m.Migrations = []release.Migration{{ID: "0001-a", Component: "app", Job: "migrate", Class: release.MigrationExpand, RequiresFromVersion: "1.0.5"}}
			}))
		},
		string(releasetrust.ReasonHeld): func(h *harness) { h.feed.writeHold(release.Digest(h.publish("1.1.0", 2))) },
		ReasonReleaseStale: func(h *harness) {
			h.publish("1.1.0", 2)
			h.api.drop(releasePath("1.0.0"))
			h.clock.advance(time.Hour)
		},
	}
	for reason, offer := range cases {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			before := h.wantApplied("1.0.0").Applied.ConfigHash
			offer(h)
			h.wantBlocked(reason)
			h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
			status := h.wantBlocked(reason)
			if status.Target.Version != "1.1.0" || status.Applied.Version != "1.0.0" || status.Applied.ConfigHash == before || status.Operation != nil {
				t.Errorf("target = %+v applied = %+v operation = %+v, want 1.1.0 blocked and 1.0.0 re-applied", status.Target, status.Applied, status.Operation)
			}
			h.wantDomain("two.example.com")
			h.api.forgetWrites()
			h.wantBlocked(reason)
			h.wantNoPlatformWrites()
		})
	}
}

func TestFactsBehindABlockedReleaseReportTheirOwnProblem(t *testing.T) {
	t.Parallel()
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		digest := h.publish("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.publish("1.1.0", 2, withManifest(irreversible))
		h.feed.writeHold(release.Digest(digest))
		h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
		h.api.forgetWrites()
		if status := h.wantBlocked(string(releasetrust.ReasonHeld)); status.Target.Version != "1.0.0" {
			t.Errorf("target = %+v, want the applied release", status.Target)
		}
		h.wantNoPlatformWrites()
	})
	t.Run("failed", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publish("1.0.0", 1)
		h.wantApplied("1.0.0")
		digest := h.publish("1.1.0", 2, withManifest(irreversible))
		h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
		h.api.jobState = "Failed"
		if status := h.wantFailed(ReasonJobFailed); status.Failure.Version != "1.0.0" {
			t.Errorf("failure = %+v, want the applied release", status.Failure)
		}
		h.api.jobState = "Complete"
		h.api.forgetWrites()
		h.wantFailed(ReasonJobFailed)
		h.wantNoPlatformWrites()
		h.approve(digest)
		h.wantApplied("1.1.0")
	})
	t.Run("interrupted", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publish("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.publish("1.1.0", 2, withManifest(irreversible))
		h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
		h.crashOn(http.MethodPatch, webPath)
		h.writeFacts("three.example.com", installconfig.HandoffReadyValue)
		h.wantBlocked(ReasonApprovalMissing)
		h.wantDomain("three.example.com")
	})
}

func TestFactsWaitForAPartlyAppliedRelease(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	digest := h.publish("1.1.0", 2)
	h.crashOn(http.MethodPatch, webPath)
	h.feed.writeHold(release.Digest(digest))
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	if status := h.wantBlocked(string(releasetrust.ReasonHeld)); status.Operation == nil || status.Operation.Version != "1.1.0" {
		t.Errorf("operation = %+v, want the interrupted 1.1.0", status.Operation)
	}
	h.wantNoPlatformWrites()
}

func newCosignKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func cosign(t *testing.T, digest string, sequence int64, signer crypto.Signer) string {
	t.Helper()
	signature, err := releaseverifier.SignCosignPayload(release.Digest(digest), sequence, signer)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func TestConfiguredCosignKeysRequireACosignatureUnderEveryPolicy(t *testing.T) {
	t.Parallel()
	policies := []releaseverifier.UpdatePolicy{
		releaseverifier.UpdatePolicyManual, releaseverifier.UpdatePolicyApprove,
		releaseverifier.UpdatePolicyPatchAuto, releaseverifier.UpdatePolicyAuto,
	}
	for _, policy := range policies {
		t.Run(string(policy), func(t *testing.T) {
			t.Parallel()
			key := newCosignKey(t)
			h := newHarness(t, func(cfg *Config) {
				cfg.Policy = policy
				cfg.ReleaseVersion = "1.0.0"
				cfg.CosignPublicKeys = []crypto.PublicKey{key.Public()}
			})
			digest := h.publish("1.0.0", 1)
			approval := approvalsPath + "/" + releaseverifier.ReleaseApprovalObjectName("1.0.0")
			refused := map[string]string{
				"none":           "",
				"another key":    cosign(t, digest, 1, newCosignKey(t)),
				"another digest": cosign(t, appImage, 1, key),
				"other sequence": cosign(t, digest, 2, key),
			}
			h.approve(digest)
			for name, signature := range refused {
				h.api.edit(approval, func(o map[string]any) { child(o, "spec")["cosignature"] = signature })
				if status := h.tick(); status.Reason != ReasonCosignatureMissing {
					t.Errorf("%s: status = %s/%s, want cosignature_missing", name, status.Phase, status.Reason)
				}
			}
			h.wantNoPlatformWrites()
			h.api.edit(approval, func(o map[string]any) { child(o, "spec")["cosignature"] = cosign(t, digest, 1, key) })
			h.wantApplied("1.0.0")

			given, _ := h.api.object(approval)
			h.api.drop(approval)
			h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
			h.api.forgetWrites()
			h.wantBlocked(ReasonCosignatureMissing)
			h.wantNoPlatformWrites()
			h.api.put(t, approval, given)
			h.wantApplied("1.0.0")
			h.wantDomain("two.example.com")
		})
	}
}

func TestACosignatureGivenUnderAnotherRootHoldsOnlyForTheInstalledRelease(t *testing.T) {
	t.Parallel()
	key := newCosignKey(t)
	h := newHarness(t, func(cfg *Config) { cfg.CosignPublicKeys = []crypto.PublicKey{key.Public()} })
	digest := h.publish("1.0.0", 1)
	h.approve(digest)
	approval := approvalsPath + "/" + releaseverifier.ReleaseApprovalObjectName("1.0.0")
	givenUnder := func(root string) {
		h.api.edit(approval, func(o map[string]any) {
			child(o, "spec")["cosignature"] = cosign(t, digest, 1, key)
			child(o, "spec")["pinnedRootFingerprint"] = root
		})
	}
	givenUnder(appImage)
	h.wantBlocked(ReasonCosignatureMissing)
	h.wantNoPlatformWrites()
	givenUnder(string(release.DigestBytes(h.cfg.PinnedRoot)))
	h.wantApplied("1.0.0")
	givenUnder(appImage)
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	h.wantApplied("1.0.0")
	h.wantDomain("two.example.com")
}

func TestUnusableCosignKeysFileStopsStartup(t *testing.T) {
	t.Parallel()
	_, env := newCLIHarness(t)
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	files := map[string]struct {
		path string
		code int
	}{
		"usable":  {writeTestFile(t, filepath.Join(dir, "good.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), 0},
		"empty":   {writeTestFile(t, filepath.Join(dir, "empty.pem"), nil), 1},
		"keyless": {writeTestFile(t, filepath.Join(dir, "cert.pem"), testCACertificate(t)), 1},
		"missing": {filepath.Join(dir, "missing.pem"), 1},
	}
	for name, file := range files {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, _, errOut := runCLI(t.Context(), env, "--once", "--cosign-public-keys-file", file.path)
			if code != file.code || (code != 0 && !strings.Contains(errOut, "cosign")) {
				t.Errorf("code = %d, stderr = %q, want %d", code, errOut, file.code)
			}
		})
	}
}
