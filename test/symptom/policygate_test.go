package symptom

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type policyGateHarness struct {
	pinnedRoot []byte

	t         *testing.T
	updaterNS string
	computeNS string
	saClient  *k8sclient.Client
	allowKey  string
	now       time.Time
	verifier  *releaseverifier.Verifier
}

func newPolicyGateHarness(
	t *testing.T,
	repo *testReleaseRepo,
	httpRepo releasetrust.Repository,
	initialNow time.Time,
	baselineDigest string,
	cfg releaseverifier.Config,
) *policyGateHarness {
	t.Helper()
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)
	waitApprovalCRDReady(t, saClient, updaterNS)
	createEnvtestImageAllowList(t, updaterNS, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{})
	if baselineDigest != "" {
		createEnvtestPod(t, computeNS, "warehouse-running-0", "trino-coordinator", "trino", "trinodb/trino@"+baselineDigest)
	}

	h := &policyGateHarness{
		t:         t,
		updaterNS: updaterNS,
		computeNS: computeNS,
		saClient:  saClient,
		allowKey:  releaseverifier.AllowListKey(computeNS, "trino-coordinator"),
		now:       initialNow.UTC().Truncate(time.Second),

		pinnedRoot: repo.pinnedRoot,
	}

	cfg.PinnedRoot = repo.pinnedRoot
	cfg.Channel = release.ChannelStable
	cfg.PlatformNamespaces = []string{computeNS}
	cfg.Render = releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)}
	cfg.AllowList = releaseverifier.NewK8sAllowListStore(saClient, updaterNS, releaseverifier.AllowListObjectName)
	cfg.Pods = releaseverifier.NewK8sPodReader(saClient)
	cfg.Approvals = releaseverifier.NewK8sReleaseApprovalStore(saClient, updaterNS)
	cfg.PolicyGate = nil
	cfg.Now = func() time.Time { return h.now }

	v, err := releaseverifier.NewVerifier(
		cfg,
		httpRepo,
		releaseverifier.NewRepoChartSource(httpRepo, "charts"),
		releaseverifier.NewK8sReleaseStore(saClient, updaterNS),
		releaseverifier.NewK8sClusterReader(saClient),
		releaseverifier.NewK8sEventRecorder(saClient, updaterNS, "verifier-0", func() time.Time { return h.now }),
		releaseverifier.NewMetrics(),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	h.verifier = v
	return h
}

func (h *policyGateHarness) pollAt(at time.Time) releaseverifier.Release {
	h.t.Helper()
	h.now = at.UTC().Truncate(time.Second)
	rel, err := h.verifier.PollOnce(timeout(h.t, 15*time.Second))
	if err != nil {
		h.t.Fatalf("PollOnce at %s: %v", h.now.Format(time.RFC3339), err)
	}
	return rel
}

func (h *policyGateHarness) release(name string) releaseverifier.Release {
	h.t.Helper()
	return getReleaseFromEnvtest(h.t, h.updaterNS, name)
}

func (h *policyGateHarness) approve(name string, spec releaseverifier.ReleaseApprovalSpec) {
	h.t.Helper()
	spec.PinnedRootFingerprint = string(release.DigestBytes(h.pinnedRoot))
	store := releaseverifier.NewK8sReleaseApprovalStore(k8stest.Client(h.t), h.updaterNS)
	if _, err := store.Create(timeout(h.t, 15*time.Second), releaseverifier.ReleaseApproval{
		Metadata: releaseverifier.ObjectMeta{Name: name},
		Spec:     spec,
	}); err != nil {
		h.t.Fatalf("create ReleaseApproval %s: %v", name, err)
	}
}

func (h *policyGateHarness) assertAllowList(want ...string) {
	h.t.Helper()
	spec := getEnvtestImageAllowListSpec(h.t, h.updaterNS, releaseverifier.AllowListObjectName)
	got := spec.Components[h.allowKey]
	expected := append([]string(nil), want...)
	slices.Sort(expected)
	if !slices.Equal(got, expected) {
		h.t.Fatalf("allowlist[%s] = %v, want %v", h.allowKey, got, expected)
	}
}

func (h *policyGateHarness) clearAllowListComponents() {
	h.t.Helper()
	admin := k8stest.Client(h.t)
	path := "/apis/" + releaseverifier.APIVersion + "/namespaces/" + h.updaterNS + "/" + releaseverifier.ImageAllowListResource + "/" + releaseverifier.AllowListObjectName
	raw, st, err := admin.Get(timeout(h.t, 15*time.Second), path)
	if err != nil || st != http.StatusOK {
		h.t.Fatalf("GET %s: HTTP %d, %v", path, st, err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		h.t.Fatalf("decode allowlist: %v", err)
	}
	specMap, _ := obj["spec"].(map[string]any)
	if specMap == nil {
		specMap = make(map[string]any)
	}
	delete(specMap, "components")
	obj["spec"] = specMap
	updated, err := json.Marshal(obj)
	if err != nil {
		h.t.Fatalf("marshal cleared allowlist: %v", err)
	}
	if st, err := admin.Put(timeout(h.t, 15*time.Second), path, updated); err != nil || st != http.StatusOK {
		h.t.Fatalf("PUT cleared allowlist: HTTP %d, %v", st, err)
	}
}

func assertGate(t *testing.T, rel releaseverifier.Release, wantPromoted bool, wantWaiting ...string) {
	t.Helper()
	if rel.Status.Gate == nil {
		t.Fatalf("%s status.gate is nil (status=%+v)", rel.Metadata.Name, rel.Status)
	}
	if rel.Status.Gate.Promoted != wantPromoted {
		t.Fatalf("%s gate.promoted = %v, want %v (gate=%+v)", rel.Metadata.Name, rel.Status.Gate.Promoted, wantPromoted, rel.Status.Gate)
	}
	if !slices.Equal(rel.Status.Gate.WaitingFor, wantWaiting) {
		t.Fatalf("%s gate.waitingFor = %v, want %v (gate=%+v)", rel.Metadata.Name, rel.Status.Gate.WaitingFor, wantWaiting, rel.Status.Gate)
	}
}

func extendPolicyRepoExpiry(repo *testReleaseRepo, until time.Time) {
	repo.signTargetsSnapshotTimestamp(
		repo.targetKeys[:2],
		until.Add(180*24*time.Hour),
		until.Add(30*24*time.Hour),
		until,
	)
}

func writeHoldToLiveFeed(t *testing.T, lfs *liveFeedServer, hold releasetrust.Hold, useSignHold bool) {
	t.Helper()
	var (
		raw []byte
		err error
	)
	if useSignHold {
		raw, err = releasetrust.SignHold(hold, lfs.repo.targetKeys[0].signer)
	} else {
		raw, err = releasetrust.SignEnvelope(hold, lfs.repo.targetKeys[0].signer)
	}
	if err != nil {
		t.Fatalf("sign hold: %v", err)
	}
	holdPath, err := releasetrust.HoldPath(hold.Digest)
	if err != nil {
		t.Fatalf("HoldPath: %v", err)
	}
	lfs.mu.Lock()
	lfs.repo.files[holdPath] = raw
	lfs.mu.Unlock()
}

func publishUnvalidatedManifest(t *testing.T, repo *testReleaseRepo, m release.Manifest, expiryUntil time.Time) release.Digest {
	t.Helper()
	rawManifest, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal raw manifest: %v", err)
	}
	targetPath, err := release.TargetPath(m.Channel, m.Version)
	if err != nil {
		t.Fatalf("TargetPath: %v", err)
	}
	proofPath, err := release.SigsumProofPath(m.Channel, m.Version)
	if err != nil {
		t.Fatalf("SigsumProofPath: %v", err)
	}
	sum := sha256.Sum256(rawManifest)
	hexSum := hex.EncodeToString(sum[:])
	custom := release.TargetCustom{
		Schema:          m.Schema,
		Version:         m.Version,
		Sequence:        m.Sequence,
		Channel:         m.Channel,
		Kind:            m.Kind,
		RequiresUpdater: m.Requires.Updater,
		SigsumProof:     proofPath,
	}
	customBytes, err := json.Marshal(custom)
	if err != nil {
		t.Fatalf("marshal custom: %v", err)
	}
	rawCustom := json.RawMessage(customBytes)
	repo.targets[targetPath] = &metadata.TargetFiles{
		Length: int64(len(rawManifest)),
		Hashes: metadata.Hashes{release.HashSHA256: sum[:]},
		Custom: &rawCustom,
	}
	idx := strings.LastIndex(targetPath, "/")
	hashedPath := targetPath[:idx+1] + hexSum + "." + targetPath[idx+1:]
	repo.files["targets/"+hashedPath] = rawManifest
	repo.files["targets/"+proofPath] = repo.sigsum.prove(t, rawManifest)
	extendPolicyRepoExpiry(repo, expiryUntil)
	return release.Digest("sha256:" + hexSum)
}

func generateECDSAP256CosignKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal PKIX public key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return priv, string(pemBytes)
}

func TestPolicyGateModesSecurityAutoAutoApproveAndManual(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	img141 := "sha256:" + strings.Repeat("1", 64)
	img142 := "sha256:" + strings.Repeat("2", 64)
	img143 := "sha256:" + strings.Repeat("3", 64)
	img151 := "sha256:" + strings.Repeat("4", 64)

	m141 := twoMinorVerifierManifest("1.4.1", 7, release.KindFeature, 1, img141)
	m142 := twoMinorVerifierManifest("1.4.2", 8, release.KindFeature, 1, img142)
	m151 := twoMinorVerifierManifest("1.5.1", 10, release.KindFeature, 1, img151)
	m143 := twoMinorVerifierManifest("1.4.3", 11, release.KindSecurity, 1, img143)

	repo := newTestReleaseRepo(t, t0)
	repo.publishRelease(m141, repo.targetKeys[:2], true)
	repo.publishRelease(m142, repo.targetKeys[:2], true)
	tgt151 := repo.publishRelease(m151, repo.targetKeys[:2], true)
	tgt143 := repo.publishRelease(m143, repo.targetKeys[:2], true)
	extendPolicyRepoExpiry(repo, t0.Add(30*24*time.Hour))

	_, httpRepo := newLiveFeedServer(t, repo)

	t.Run("security-auto", func(t *testing.T) {
		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicySecurityAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})

		h.pollAt(t0)
		h.assertAllowList(img142)
		assertGate(t, h.release("release-1.4.3"), false, releaseverifier.WaitReasonSoak)
		assertGate(t, h.release("release-1.5.1"), false, releaseverifier.WaitReasonSoak, releaseverifier.WaitReasonApproval)

		h.pollAt(t0.Add(71 * time.Hour))
		h.assertAllowList(img142)
		assertGate(t, h.release("release-1.4.3"), false, releaseverifier.WaitReasonSoak)
		assertGate(t, h.release("release-1.5.1"), false, releaseverifier.WaitReasonSoak, releaseverifier.WaitReasonApproval)

		h.pollAt(t0.Add(72 * time.Hour))
		h.assertAllowList(img142, img143)
		assertGate(t, h.release("release-1.4.3"), true)
		assertGate(t, h.release("release-1.5.1"), false, releaseverifier.WaitReasonApproval)

		wrongDigest := "sha256:" + strings.Repeat("0", 64)
		h.approve("approval-1.5.1-wrong", releaseverifier.ReleaseApprovalSpec{
			Version: "1.5.1",
			Digest:  wrongDigest,
			Reason:  "wrong digest must not match",
		})
		h.pollAt(t0.Add(72 * time.Hour))
		h.assertAllowList(img142, img143)
		assertGate(t, h.release("release-1.5.1"), false, releaseverifier.WaitReasonApproval)

		h.approve("approval-1.5.1", releaseverifier.ReleaseApprovalSpec{
			Version: "1.5.1",
			Digest:  string(tgt151.Digest()),
			Reason:  "approved after soak",
		})
		h.pollAt(t0.Add(72 * time.Hour))
		h.assertAllowList(img142, img143, img151)
		assertGate(t, h.release("release-1.5.1"), true)
	})

	t.Run("auto", func(t *testing.T) {
		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})

		h.pollAt(t0)
		h.assertAllowList(img142)

		h.pollAt(t0.Add(71 * time.Hour))
		h.assertAllowList(img142)
		assertGate(t, h.release("release-1.4.3"), false, releaseverifier.WaitReasonSoak)
		assertGate(t, h.release("release-1.5.1"), false, releaseverifier.WaitReasonSoak)

		h.pollAt(t0.Add(72 * time.Hour))
		h.assertAllowList(img142, img143)
		assertGate(t, h.release("release-1.4.3"), true)
		assertGate(t, h.release("release-1.5.1"), false, releaseverifier.WaitReasonSoak)

		h.pollAt(t0.Add(167 * time.Hour))
		h.assertAllowList(img142, img143)
		assertGate(t, h.release("release-1.5.1"), false, releaseverifier.WaitReasonSoak)

		h.pollAt(t0.Add(168 * time.Hour))
		h.assertAllowList(img142, img143, img151)
		assertGate(t, h.release("release-1.5.1"), true)
	})

	t.Run("approve", func(t *testing.T) {
		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyApprove,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})

		h.pollAt(t0)
		h.pollAt(t0.Add(200 * time.Hour))
		h.assertAllowList(img142)
		assertGate(t, h.release("release-1.4.3"), false, releaseverifier.WaitReasonApproval)
		assertGate(t, h.release("release-1.5.1"), false, releaseverifier.WaitReasonApproval)

		h.approve("approval-1.4.3", releaseverifier.ReleaseApprovalSpec{
			Version: "1.4.3",
			Digest:  string(tgt143.Digest()),
		})
		h.pollAt(t0.Add(200 * time.Hour))
		h.assertAllowList(img142, img143)
		assertGate(t, h.release("release-1.4.3"), true)
		assertGate(t, h.release("release-1.5.1"), false, releaseverifier.WaitReasonApproval)

		h.approve("approval-1.5.1", releaseverifier.ReleaseApprovalSpec{
			Version: "1.5.1",
			Digest:  string(tgt151.Digest()),
		})
		h.pollAt(t0.Add(200 * time.Hour))
		h.assertAllowList(img142, img143, img151)
		assertGate(t, h.release("release-1.5.1"), true)
	})

	t.Run("manual", func(t *testing.T) {
		hPromote := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyManual,
			ReleaseVersion:    "1.5.1",
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		hPromote.pollAt(t0)
		hPromote.assertAllowList(img142, img151)
		assertGate(t, hPromote.release("release-1.5.1"), true)
		items := listEnvtestReleases(t, releaseverifier.NewK8sReleaseStore(hPromote.saClient, hPromote.updaterNS))
		assertEnvtestReleaseAbsent(t, "manual 1.5.1", items, "release-1.4.3")

		hRollbackVer := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyManual,
			ReleaseVersion:    "1.4.1",
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		refusedVer := hRollbackVer.pollAt(t0)
		if refusedVer.Status.Phase != releaseverifier.PhaseRefused || refusedVer.Status.Reason != string(releasetrust.ReasonRollback) {
			t.Fatalf("manual version rollback = %+v, want Refused/rollback", refusedVer.Status)
		}
		hRollbackVer.assertAllowList(img142)

		hRollbackSeq := newPolicyGateHarness(t, repo, httpRepo, t0, img143, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyManual,
			ReleaseVersion:    "1.5.1",
			RunningVersion:    "1.4.3",
			InstalledManifest: &m143,
		})
		refusedSeq := hRollbackSeq.pollAt(t0)
		if refusedSeq.Status.Phase != releaseverifier.PhaseRefused || refusedSeq.Status.Reason != string(releasetrust.ReasonRollback) {
			t.Fatalf("manual sequence rollback = %+v, want Refused/rollback", refusedSeq.Status)
		}
		hRollbackSeq.assertAllowList(img143)
	})
}

func TestPolicyGateBackdatedReleaseAndSecurityWithMigrationWaitFullSoak(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	img142 := "sha256:" + strings.Repeat("a", 64)
	img143 := "sha256:" + strings.Repeat("b", 64)
	img152 := "sha256:" + strings.Repeat("c", 64)

	t.Run("backdated-release-counts-from-first-verified", func(t *testing.T) {
		signedAt := t0.Add(-10 * 24 * time.Hour)
		repo := newTestReleaseRepo(t, signedAt)
		m142 := twoMinorVerifierManifest("1.4.2", 8, release.KindFeature, 1, img142)
		m143 := twoMinorVerifierManifest("1.4.3", 11, release.KindSecurity, 1, img143)
		repo.publishRelease(m142, repo.targetKeys[:2], true)
		repo.publishRelease(m143, repo.targetKeys[:2], true)
		repo.signTargetsSnapshotTimestamp(
			repo.targetKeys[:2],
			signedAt.Add(180*24*time.Hour),
			signedAt.Add(30*24*time.Hour),
			t0.Add(14*24*time.Hour),
		)

		_, httpRepo := newLiveFeedServer(t, repo)
		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicySecurityAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})

		h.pollAt(t0)
		rel0 := h.release("release-1.4.3")
		if rel0.Status.FirstVerifiedAt != t0.Format(time.RFC3339) {
			t.Fatalf("firstVerifiedAt = %q, want %q", rel0.Status.FirstVerifiedAt, t0.Format(time.RFC3339))
		}
		assertGate(t, rel0, false, releaseverifier.WaitReasonSoak)
		h.assertAllowList(img142)

		h.pollAt(t0.Add(71 * time.Hour))
		assertGate(t, h.release("release-1.4.3"), false, releaseverifier.WaitReasonSoak)
		h.assertAllowList(img142)

		h.pollAt(t0.Add(72 * time.Hour))
		assertGate(t, h.release("release-1.4.3"), true)
		h.assertAllowList(img142, img143)
	})

	t.Run("security-labelled-manifest-with-expand-migration-refused-by-trust-and-downgraded-by-gate", func(t *testing.T) {
		repo := newTestReleaseRepo(t, t0)
		m142 := twoMinorVerifierManifest("1.4.2", 8, release.KindFeature, 1, img142)
		m143 := twoMinorVerifierManifest("1.4.3", 11, release.KindSecurity, 1, img143)
		m143.Migrations = []release.Migration{{
			ID:        "expand-001",
			Component: "agent",
			Database:  "polaris",
			Job:       "polaris-expand",
			Class:     release.MigrationExpand,
		}}
		repo.publishRelease(m142, repo.targetKeys[:2], true)
		publishUnvalidatedManifest(t, repo, m143, t0.Add(30*24*time.Hour))

		_, httpRepo := newLiveFeedServer(t, repo)
		for _, policy := range []releaseverifier.UpdatePolicy{
			releaseverifier.UpdatePolicySecurityAuto,
			releaseverifier.UpdatePolicyAuto,
		} {
			h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
				UpdatePolicy:      policy,
				RunningVersion:    "1.4.2",
				InstalledManifest: &m142,
			})
			refused := h.pollAt(t0.Add(168 * time.Hour))
			if refused.Status.Phase != releaseverifier.PhaseRefused || refused.Status.Reason != string(releasetrust.ReasonInvalidManifest) {
				t.Fatalf("policy=%s security+migration status = %+v, want Refused/invalid_manifest", policy, refused.Status)
			}
			h.assertAllowList(img142)
		}
	})

	t.Run("cross-minor-security-release-and-feature-migration-wait-full-soak", func(t *testing.T) {
		repo := newTestReleaseRepo(t, t0)
		m142 := twoMinorVerifierManifest("1.4.2", 8, release.KindFeature, 1, img142)
		m143Mig := twoMinorVerifierManifest("1.4.3", 11, release.KindFeature, 1, img143)
		m143Mig.Migrations = []release.Migration{{
			ID:        "expand-001",
			Component: "agent",
			Database:  "polaris",
			Job:       "polaris-expand",
			Class:     release.MigrationExpand,
		}}
		m152Sec := twoMinorVerifierManifest("1.5.2", 12, release.KindSecurity, 1, img152)
		repo.publishRelease(m142, repo.targetKeys[:2], true)
		repo.publishRelease(m143Mig, repo.targetKeys[:2], true)
		repo.publishRelease(m152Sec, repo.targetKeys[:2], true)
		extendPolicyRepoExpiry(repo, t0.Add(30*24*time.Hour))

		_, httpRepo := newLiveFeedServer(t, repo)

		hSecAuto := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicySecurityAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		hSecAuto.pollAt(t0)
		hSecAuto.pollAt(t0.Add(72 * time.Hour))
		hSecAuto.assertAllowList(img142)
		rel152SecAuto := hSecAuto.release("release-1.5.2")
		if rel152SecAuto.Status.Kind != string(release.KindFeature) || rel152SecAuto.Status.DeclaredKind != string(release.KindSecurity) {
			t.Fatalf("release-1.5.2 kind=%q declaredKind=%q, want feature/security", rel152SecAuto.Status.Kind, rel152SecAuto.Status.DeclaredKind)
		}
		assertGate(t, rel152SecAuto, false, releaseverifier.WaitReasonApproval)
		assertGate(t, hSecAuto.release("release-1.4.3"), false, releaseverifier.WaitReasonApproval)

		hAuto := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		hAuto.pollAt(t0)
		hAuto.pollAt(t0.Add(72 * time.Hour))
		hAuto.assertAllowList(img142)
		rel152Auto := hAuto.release("release-1.5.2")
		if rel152Auto.Status.Kind != string(release.KindFeature) || rel152Auto.Status.DeclaredKind != string(release.KindSecurity) {
			t.Fatalf("auto release-1.5.2 kind=%q declaredKind=%q, want feature/security", rel152Auto.Status.Kind, rel152Auto.Status.DeclaredKind)
		}
		assertGate(t, rel152Auto, false, releaseverifier.WaitReasonSoak)
		assertGate(t, hAuto.release("release-1.4.3"), false, releaseverifier.WaitReasonSoak)

		hAuto.pollAt(t0.Add(168 * time.Hour))
		hAuto.assertAllowList(img142, img143, img152)
		assertGate(t, hAuto.release("release-1.5.2"), true)
		assertGate(t, hAuto.release("release-1.4.3"), true)
	})
}

func TestPolicyGateApprovalDuringSoakSkipSoakAndHolds(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	img142 := "sha256:" + strings.Repeat("5", 64)
	img143 := "sha256:" + strings.Repeat("6", 64)
	m142 := twoMinorVerifierManifest("1.4.2", 8, release.KindFeature, 1, img142)
	m143 := twoMinorVerifierManifest("1.4.3", 11, release.KindSecurity, 1, img143)

	newPairRepo := func(t *testing.T) (*testReleaseRepo, *liveFeedServer, releasetrust.Repository, release.Digest) {
		t.Helper()
		repo := newTestReleaseRepo(t, t0)
		repo.publishRelease(m142, repo.targetKeys[:2], true)
		tgt143 := repo.publishRelease(m143, repo.targetKeys[:2], true)
		extendPolicyRepoExpiry(repo, t0.Add(30*24*time.Hour))
		lfs, httpRepo := newLiveFeedServer(t, repo)
		return repo, lfs, httpRepo, tgt143.Digest()
	}

	t.Run("approval-during-soak-still-waits", func(t *testing.T) {
		repo, _, httpRepo, d143 := newPairRepo(t)
		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyApprove,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})

		h.pollAt(t0)
		assertGate(t, h.release("release-1.4.3"), false, releaseverifier.WaitReasonSoak, releaseverifier.WaitReasonApproval)

		h.approve("approval-1.4.3", releaseverifier.ReleaseApprovalSpec{
			Version:  "1.4.3",
			Digest:   string(d143),
			SkipSoak: false,
		})
		h.pollAt(t0.Add(71 * time.Hour))
		rel71 := h.release("release-1.4.3")
		assertGate(t, rel71, false, releaseverifier.WaitReasonSoak)
		if !rel71.Status.Gate.Approved || rel71.Status.Gate.SoakSatisfied {
			t.Fatalf("at 71h gate = %+v, want approved=true soakSatisfied=false", rel71.Status.Gate)
		}
		h.assertAllowList(img142)

		h.pollAt(t0.Add(72 * time.Hour))
		assertGate(t, h.release("release-1.4.3"), true)
		h.assertAllowList(img142, img143)
	})

	t.Run("skip-soak-promotes-immediately", func(t *testing.T) {
		repo, _, httpRepo, d143 := newPairRepo(t)
		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyApprove,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})

		h.pollAt(t0)
		h.approve("approval-1.4.3-skip", releaseverifier.ReleaseApprovalSpec{
			Version:  "1.4.3",
			Digest:   string(d143),
			SkipSoak: true,
		})
		h.pollAt(t0.Add(time.Hour))
		rel := h.release("release-1.4.3")
		assertGate(t, rel, true)
		if !rel.Status.Gate.SkipSoak || !rel.Status.Gate.SoakSatisfied {
			t.Fatalf("skipSoak gate = %+v, want skipSoak=true soakSatisfied=true", rel.Status.Gate)
		}
		h.assertAllowList(img142, img143)
	})

	t.Run("hold-blocks-approved-release-with-or-without-skip-soak", func(t *testing.T) {
		repo, lfs, httpRepo, d143 := newPairRepo(t)
		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyApprove,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})

		h.pollAt(t0)
		writeHoldToLiveFeed(t, lfs, releasetrust.Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   d143,
			Reason:   "regression found during canary",
			IssuedAt: t0.Format(time.RFC3339),
			Expires:  t0.Add(5 * 24 * time.Hour).Format(time.RFC3339),
		}, true)

		h.approve("approval-1.4.3", releaseverifier.ReleaseApprovalSpec{
			Version:  "1.4.3",
			Digest:   string(d143),
			SkipSoak: false,
		})
		held1 := h.pollAt(t0.Add(72 * time.Hour))
		if held1.Status.Phase != releaseverifier.PhaseRefused || held1.Status.Reason != string(releasetrust.ReasonHeld) {
			t.Fatalf("held without skipSoak status = %+v, want Refused/held", held1.Status)
		}
		h.assertAllowList(img142)

		h.approve("approval-1.4.3-skip", releaseverifier.ReleaseApprovalSpec{
			Version:  "1.4.3",
			Digest:   string(d143),
			SkipSoak: true,
		})
		held2 := h.pollAt(t0.Add(72 * time.Hour))
		if held2.Status.Phase != releaseverifier.PhaseRefused || held2.Status.Reason != string(releasetrust.ReasonHeld) {
			t.Fatalf("held with skipSoak status = %+v, want Refused/held", held2.Status)
		}
		relHeld := h.release("release-1.4.3")
		if relHeld.Status.Phase != releaseverifier.PhaseRefused || relHeld.Status.Reason != string(releasetrust.ReasonHeld) {
			t.Fatalf("release-1.4.3 status = %+v, want Refused/held", relHeld.Status)
		}
		h.assertAllowList(img142)
	})

	t.Run("hold-after-promotion-preserves-allowlist", func(t *testing.T) {
		repo, lfs, httpRepo, d143 := newPairRepo(t)
		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicySecurityAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})

		h.pollAt(t0)
		h.pollAt(t0.Add(72 * time.Hour))
		h.assertAllowList(img142, img143)

		writeHoldToLiveFeed(t, lfs, releasetrust.Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   d143,
			Reason:   "late hold after promotion",
			IssuedAt: t0.Add(72 * time.Hour).Format(time.RFC3339),
			Expires:  t0.Add(72*time.Hour + 48*time.Hour).Format(time.RFC3339),
		}, true)
		held := h.pollAt(t0.Add(73 * time.Hour))
		if held.Status.Phase != releaseverifier.PhaseRefused || held.Status.Reason != string(releasetrust.ReasonHeld) {
			t.Fatalf("post-promotion hold status = %+v, want Refused/held", held.Status)
		}
		h.assertAllowList(img142, img143)
	})

	t.Run("hold-exceeding-7d-cap-and-future-skew-ignored", func(t *testing.T) {
		repoCap, lfsCap, httpRepoCap, d143Cap := newPairRepo(t)
		writeHoldToLiveFeed(t, lfsCap, releasetrust.Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   d143Cap,
			Reason:   "exceeds 7 day cap",
			IssuedAt: t0.Format(time.RFC3339),
			Expires:  t0.Add(8 * 24 * time.Hour).Format(time.RFC3339),
		}, false)
		hCap := newPolicyGateHarness(t, repoCap, httpRepoCap, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicySecurityAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		hCap.pollAt(t0)
		assertGate(t, hCap.release("release-1.4.3"), false, releaseverifier.WaitReasonSoak)
		hCap.pollAt(t0.Add(72 * time.Hour))
		assertGate(t, hCap.release("release-1.4.3"), true)
		hCap.assertAllowList(img142, img143)

		repoSkew, lfsSkew, httpRepoSkew, d143Skew := newPairRepo(t)
		writeHoldToLiveFeed(t, lfsSkew, releasetrust.Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   d143Skew,
			Reason:   "future issued_at beyond 5m skew",
			IssuedAt: t0.Add(72*time.Hour + 10*time.Minute).Format(time.RFC3339),
			Expires:  t0.Add(72*time.Hour + 24*time.Hour).Format(time.RFC3339),
		}, true)
		hSkew := newPolicyGateHarness(t, repoSkew, httpRepoSkew, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicySecurityAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		hSkew.pollAt(t0)
		assertGate(t, hSkew.release("release-1.4.3"), false, releaseverifier.WaitReasonSoak)
		hSkew.pollAt(t0.Add(72 * time.Hour))
		assertGate(t, hSkew.release("release-1.4.3"), true)
		hSkew.assertAllowList(img142, img143)
	})
}

func TestPolicyGateRingDelayIrreversibleMigrationFreshInstallCosignAndClockSkew(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	img141 := "sha256:" + strings.Repeat("1", 64)
	img142 := "sha256:" + strings.Repeat("2", 64)
	img143 := "sha256:" + strings.Repeat("3", 64)
	img151 := "sha256:" + strings.Repeat("4", 64)

	m141 := twoMinorVerifierManifest("1.4.1", 7, release.KindFeature, 1, img141)
	m142 := twoMinorVerifierManifest("1.4.2", 8, release.KindFeature, 1, img142)

	t.Run("ring-delay-48h-and-0h", func(t *testing.T) {
		mDelay48 := twoMinorVerifierManifest("1.5.1", 10, release.KindFeature, 1, img151)
		mDelay48.Rollout = &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingStandard: 48}}
		repo48 := newTestReleaseRepo(t, t0)
		repo48.publishRelease(m142, repo48.targetKeys[:2], true)
		repo48.publishRelease(mDelay48, repo48.targetKeys[:2], true)
		extendPolicyRepoExpiry(repo48, t0.Add(30*24*time.Hour))
		_, httpRepo48 := newLiveFeedServer(t, repo48)

		h48 := newPolicyGateHarness(t, repo48, httpRepo48, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyAuto,
			Ring:              release.RingStandard,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		h48.pollAt(t0)
		h48.pollAt(t0.Add(168 * time.Hour))
		rel168 := h48.release("release-1.5.1")
		if rel168.Status.Gate.RingDelayHours != 48 {
			t.Fatalf("ringDelayHours = %d, want 48", rel168.Status.Gate.RingDelayHours)
		}
		assertGate(t, rel168, false, releaseverifier.WaitReasonSoak)
		h48.assertAllowList(img142)

		h48.pollAt(t0.Add(215 * time.Hour))
		assertGate(t, h48.release("release-1.5.1"), false, releaseverifier.WaitReasonSoak)
		h48.assertAllowList(img142)

		h48.pollAt(t0.Add(216 * time.Hour))
		assertGate(t, h48.release("release-1.5.1"), true)
		h48.assertAllowList(img142, img151)

		mDelay0 := twoMinorVerifierManifest("1.5.1", 10, release.KindFeature, 1, img151)
		mDelay0.Rollout = &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingStandard: 0}}
		repo0 := newTestReleaseRepo(t, t0)
		repo0.publishRelease(m142, repo0.targetKeys[:2], true)
		repo0.publishRelease(mDelay0, repo0.targetKeys[:2], true)
		extendPolicyRepoExpiry(repo0, t0.Add(30*24*time.Hour))
		_, httpRepo0 := newLiveFeedServer(t, repo0)

		h0 := newPolicyGateHarness(t, repo0, httpRepo0, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyAuto,
			Ring:              release.RingStandard,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		h0.pollAt(t0)
		h0.pollAt(t0.Add(167 * time.Hour))
		assertGate(t, h0.release("release-1.5.1"), false, releaseverifier.WaitReasonSoak)
		h0.assertAllowList(img142)

		h0.pollAt(t0.Add(168 * time.Hour))
		assertGate(t, h0.release("release-1.5.1"), true)
		h0.assertAllowList(img142, img151)

		mSecDelay48 := twoMinorVerifierManifest("1.4.3", 11, release.KindSecurity, 1, img143)
		mSecDelay48.Rollout = &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingStandard: 48}}
		repoSec := newTestReleaseRepo(t, t0)
		repoSec.publishRelease(m142, repoSec.targetKeys[:2], true)
		repoSec.publishRelease(mSecDelay48, repoSec.targetKeys[:2], true)
		extendPolicyRepoExpiry(repoSec, t0.Add(30*24*time.Hour))
		_, httpRepoSec := newLiveFeedServer(t, repoSec)

		hSec := newPolicyGateHarness(t, repoSec, httpRepoSec, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicySecurityAuto,
			Ring:              release.RingStandard,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		hSec.pollAt(t0)
		relSec0 := hSec.release("release-1.4.3")
		if relSec0.Status.Gate.RingDelayHours != 0 {
			t.Fatalf("security ringDelayHours = %d, want 0", relSec0.Status.Gate.RingDelayHours)
		}
		assertGate(t, relSec0, false, releaseverifier.WaitReasonSoak)
		hSec.pollAt(t0.Add(72 * time.Hour))
		assertGate(t, hSec.release("release-1.4.3"), true)
		hSec.assertAllowList(img142, img143)

		mOverflow := twoMinorVerifierManifest("1.5.1", 10, release.KindFeature, 1, img151)
		mOverflow.Rollout = &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingStandard: 2562048}}
		repoOv := newTestReleaseRepo(t, t0)
		repoOv.publishRelease(m142, repoOv.targetKeys[:2], true)
		repoOv.publishRelease(mOverflow, repoOv.targetKeys[:2], true)
		extendPolicyRepoExpiry(repoOv, t0.Add(30*24*time.Hour))
		_, httpRepoOv := newLiveFeedServer(t, repoOv)

		hOv := newPolicyGateHarness(t, repoOv, httpRepoOv, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyAuto,
			Ring:              release.RingStandard,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		hOv.pollAt(t0)
		assertGate(t, hOv.release("release-1.5.1"), false, releaseverifier.WaitReasonSoak)
		hOv.assertAllowList(img142)
		hOv.pollAt(t0.Add(168 * time.Hour))
		assertGate(t, hOv.release("release-1.5.1"), false, releaseverifier.WaitReasonSoak)
		hOv.assertAllowList(img142)
	})

	t.Run("irreversible-migration-under-auto", func(t *testing.T) {
		mIrrev := twoMinorVerifierManifest("1.5.1", 10, release.KindFeature, 1, img151)
		mIrrev.Migrations = []release.Migration{{
			ID:        "drop-legacy-cols",
			Component: "agent",
			Database:  "polaris",
			Job:       "polaris-contract",
			Class:     release.MigrationIrreversible,
		}}
		repo := newTestReleaseRepo(t, t0)
		repo.publishRelease(m142, repo.targetKeys[:2], true)
		tgt151 := repo.publishRelease(mIrrev, repo.targetKeys[:2], true)
		extendPolicyRepoExpiry(repo, t0.Add(30*24*time.Hour))
		_, httpRepo := newLiveFeedServer(t, repo)

		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
		})
		h.pollAt(t0)
		h.pollAt(t0.Add(168 * time.Hour))
		assertGate(t, h.release("release-1.5.1"), false, releaseverifier.WaitReasonApproval)
		h.assertAllowList(img142)

		h.approve("approval-1.5.1", releaseverifier.ReleaseApprovalSpec{
			Version: "1.5.1",
			Digest:  string(tgt151.Digest()),
		})
		h.pollAt(t0.Add(168 * time.Hour))
		assertGate(t, h.release("release-1.5.1"), true)
		h.assertAllowList(img142, img151)
	})

	t.Run("fresh-install-zero-soak-and-hold", func(t *testing.T) {
		mFresh := twoMinorVerifierManifest("1.5.1", 10, release.KindFeature, 1, img151)
		mFresh.Rollout = &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingStandard: 48}}
		repo := newTestReleaseRepo(t, t0)
		tgtFresh := repo.publishRelease(mFresh, repo.targetKeys[:2], true)
		extendPolicyRepoExpiry(repo, t0.Add(30*24*time.Hour))
		lfs, httpRepo := newLiveFeedServer(t, repo)

		h := newPolicyGateHarness(t, repo, httpRepo, t0, "", releaseverifier.Config{
			UpdatePolicy: releaseverifier.UpdatePolicyAuto,
		})
		h.pollAt(t0)
		assertGate(t, h.release("release-1.5.1"), true)
		h.assertAllowList(img151)

		writeHoldToLiveFeed(t, lfs, releasetrust.Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   tgtFresh.Digest(),
			Reason:   "day-0 hold blocks fresh install",
			IssuedAt: t0.Format(time.RFC3339),
			Expires:  t0.Add(48 * time.Hour).Format(time.RFC3339),
		}, true)
		hHeld := newPolicyGateHarness(t, repo, httpRepo, t0, "", releaseverifier.Config{
			UpdatePolicy: releaseverifier.UpdatePolicyAuto,
		})
		refused := hHeld.pollAt(t0)
		if refused.Status.Phase != releaseverifier.PhaseRefused || refused.Status.Reason != string(releasetrust.ReasonHeld) {
			t.Fatalf("fresh install held status = %+v, want Refused/held", refused.Status)
		}
		hHeld.assertAllowList()
	})

	t.Run("cosigning-1-of-2-ecdsa-p256", func(t *testing.T) {
		_, pem1 := generateECDSAP256CosignKey(t)
		priv2, pem2 := generateECDSAP256CosignKey(t)
		unknownPriv, _ := generateECDSAP256CosignKey(t)

		m143 := twoMinorVerifierManifest("1.4.3", 11, release.KindSecurity, 1, img143)
		repo := newTestReleaseRepo(t, t0)
		repo.publishRelease(m142, repo.targetKeys[:2], true)
		tgt143 := repo.publishRelease(m143, repo.targetKeys[:2], true)
		extendPolicyRepoExpiry(repo, t0.Add(30*24*time.Hour))
		_, httpRepo := newLiveFeedServer(t, repo)

		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicyAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
			CosignPublicKeys:  []string{pem1, pem2},
		})
		h.pollAt(t0)
		h.pollAt(t0.Add(72 * time.Hour))
		relNoCosig := h.release("release-1.4.3")
		assertGate(t, relNoCosig, false, releaseverifier.WaitReasonCosign)
		if relNoCosig.Status.Gate.Cosigned {
			t.Fatalf("expected cosigned=false without approval")
		}
		h.assertAllowList(img142)

		badKeySig, err := releaseverifier.SignCosignPayload(tgt143.Digest(), m143.Sequence, unknownPriv)
		if err != nil {
			t.Fatalf("SignCosignPayload unknown key: %v", err)
		}
		h.approve("approval-unknown-key", releaseverifier.ReleaseApprovalSpec{
			Version:     "1.4.3",
			Digest:      string(tgt143.Digest()),
			Cosignature: badKeySig,
		})
		h.pollAt(t0.Add(72 * time.Hour))
		relBadKey := h.release("release-1.4.3")
		assertGate(t, relBadKey, false, releaseverifier.WaitReasonCosign)
		if relBadKey.Status.Gate.Cosigned {
			t.Fatalf("expected cosigned=false for unknown key")
		}

		wrongSeqSig, err := releaseverifier.SignCosignPayload(tgt143.Digest(), m143.Sequence+1, priv2)
		if err != nil {
			t.Fatalf("SignCosignPayload wrong sequence: %v", err)
		}
		h.approve("approval-wrong-seq", releaseverifier.ReleaseApprovalSpec{
			Version:     "1.4.3",
			Digest:      string(tgt143.Digest()),
			Cosignature: wrongSeqSig,
		})
		h.pollAt(t0.Add(72 * time.Hour))
		relWrongSeq := h.release("release-1.4.3")
		assertGate(t, relWrongSeq, false, releaseverifier.WaitReasonCosign)
		if relWrongSeq.Status.Gate.Cosigned {
			t.Fatalf("expected cosigned=false for wrong sequence")
		}
		h.assertAllowList(img142)

		validSig, err := releaseverifier.SignCosignPayload(tgt143.Digest(), m143.Sequence, priv2)
		if err != nil {
			t.Fatalf("SignCosignPayload key2: %v", err)
		}
		h.approve("approval-key2", releaseverifier.ReleaseApprovalSpec{
			Version:     "1.4.3",
			Digest:      string(tgt143.Digest()),
			Cosignature: validSig,
		})
		h.pollAt(t0.Add(72 * time.Hour))
		relValid := h.release("release-1.4.3")
		assertGate(t, relValid, true)
		if !relValid.Status.Gate.Cosigned {
			t.Fatalf("expected cosigned=true for key2")
		}
		h.assertAllowList(img142, img143)
	})

	t.Run("clock-skew-against-envtest-date-header", func(t *testing.T) {
		realBase := time.Now().UTC().Truncate(time.Second)
		m143 := twoMinorVerifierManifest("1.4.3", 11, release.KindSecurity, 1, img143)
		repo := newTestReleaseRepo(t, realBase.Add(-80*time.Hour))
		repo.publishRelease(m142, repo.targetKeys[:2], true)
		repo.publishRelease(m143, repo.targetKeys[:2], true)
		extendPolicyRepoExpiry(repo, realBase.Add(14*24*time.Hour))
		_, httpRepo := newLiveFeedServer(t, repo)

		updaterNS := k8stest.Namespace(t)
		computeNS := k8stest.Namespace(t)
		saClient, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)
		waitApprovalCRDReady(t, saClient, updaterNS)
		createEnvtestImageAllowList(t, updaterNS, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{})
		createEnvtestPod(t, computeNS, "warehouse-running-0", "trino-coordinator", "trino", "trinodb/trino@"+img142)

		currentNow := realBase.Add(-73 * time.Hour)
		v, err := releaseverifier.NewVerifier(
			releaseverifier.Config{
				PinnedRoot:         repo.pinnedRoot,
				Channel:            release.ChannelStable,
				UpdatePolicy:       releaseverifier.UpdatePolicySecurityAuto,
				RunningVersion:     "1.4.2",
				InstalledManifest:  &m142,
				PlatformNamespaces: []string{computeNS},
				Render:             releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)},
				AllowList:          releaseverifier.NewK8sAllowListStore(saClient, updaterNS, releaseverifier.AllowListObjectName),
				Pods:               releaseverifier.NewK8sPodReader(saClient),
				Approvals:          releaseverifier.NewK8sReleaseApprovalStore(saClient, updaterNS),
				ServerClock:        releaseverifier.NewK8sServerClock(saClient, updaterNS),
				Now:                func() time.Time { return currentNow },
			},
			httpRepo,
			releaseverifier.NewRepoChartSource(httpRepo, "charts"),
			releaseverifier.NewK8sReleaseStore(saClient, updaterNS),
			releaseverifier.NewK8sClusterReader(saClient),
			releaseverifier.NewK8sEventRecorder(saClient, updaterNS, "verifier-0", func() time.Time { return currentNow }),
			releaseverifier.NewMetrics(),
		)
		if err != nil {
			t.Fatalf("NewVerifier clock skew: %v", err)
		}
		allowKey := releaseverifier.AllowListKey(computeNS, "trino-coordinator")

		if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
			t.Fatalf("behind-skewed PollOnce: %v", err)
		}
		behindRel := getReleaseFromEnvtest(t, updaterNS, "release-1.4.3")
		assertGate(t, behindRel, false, releaseverifier.WaitReasonSoak, releaseverifier.WaitReasonClockSkew)
		if !behindRel.Status.Gate.ClockSkewed {
			t.Fatalf("expected clockSkewed=true when 73h behind, got %+v", behindRel.Status.Gate)
		}
		if behindRel.Status.FirstVerifiedAt != "" {
			t.Fatalf("firstVerifiedAt must not be recorded while skewed, got %q", behindRel.Status.FirstVerifiedAt)
		}
		specBehind := getEnvtestImageAllowListSpec(t, updaterNS, releaseverifier.AllowListObjectName)
		if !slices.Equal(specBehind.Components[allowKey], []string{img142}) {
			t.Fatalf("behind-skewed allowlist = %v, want only [%s]", specBehind.Components[allowKey], img142)
		}

		currentNow = time.Now().UTC().Add(10 * time.Minute)
		if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
			t.Fatalf("ahead-skewed PollOnce: %v", err)
		}
		skewedRel := getReleaseFromEnvtest(t, updaterNS, "release-1.4.3")
		assertGate(t, skewedRel, false, releaseverifier.WaitReasonSoak, releaseverifier.WaitReasonClockSkew)
		if !skewedRel.Status.Gate.ClockSkewed {
			t.Fatalf("expected clockSkewed=true, got %+v", skewedRel.Status.Gate)
		}
		if skewedRel.Status.FirstVerifiedAt != "" {
			t.Fatalf("firstVerifiedAt must remain empty while skewed, got %q", skewedRel.Status.FirstVerifiedAt)
		}
		specSkewed := getEnvtestImageAllowListSpec(t, updaterNS, releaseverifier.AllowListObjectName)
		if !slices.Equal(specSkewed.Components[allowKey], []string{img142}) {
			t.Fatalf("skewed allowlist = %v, want only [%s]", specSkewed.Components[allowKey], img142)
		}

		currentNow = time.Now().UTC()
		if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
			t.Fatalf("aligned PollOnce: %v", err)
		}
		alignedRel := getReleaseFromEnvtest(t, updaterNS, "release-1.4.3")
		assertGate(t, alignedRel, false, releaseverifier.WaitReasonSoak)
		if alignedRel.Status.Gate.ClockSkewed {
			t.Fatalf("expected clockSkewed=false, got %+v", alignedRel.Status.Gate)
		}
		if alignedRel.Status.FirstVerifiedAt == "" {
			t.Fatal("expected firstVerifiedAt to be recorded once aligned with API server Date")
		}
		recordedFirst, err := time.Parse(time.RFC3339, alignedRel.Status.FirstVerifiedAt)
		if err != nil {
			t.Fatalf("parse firstVerifiedAt %q: %v", alignedRel.Status.FirstVerifiedAt, err)
		}
		if delta := recordedFirst.Sub(currentNow); delta < -time.Minute || delta > time.Minute {
			t.Fatalf("firstVerifiedAt = %s, want near aligned server time %s", recordedFirst, currentNow)
		}
		specAligned := getEnvtestImageAllowListSpec(t, updaterNS, releaseverifier.AllowListObjectName)
		if !slices.Equal(specAligned.Components[allowKey], []string{img142}) {
			t.Fatalf("aligned allowlist must wait full soak before promoting, got %v", specAligned.Components[allowKey])
		}
	})

	t.Run("clock-skew-full-soak-after-alignment", func(t *testing.T) {
		m143 := twoMinorVerifierManifest("1.4.3", 11, release.KindSecurity, 1, img143)
		repo := newTestReleaseRepo(t, t0.Add(-10*24*time.Hour))
		repo.publishRelease(m142, repo.targetKeys[:2], true)
		repo.publishRelease(m143, repo.targetKeys[:2], true)
		extendPolicyRepoExpiry(repo, t0.Add(30*24*time.Hour))
		_, httpRepo := newLiveFeedServer(t, repo)

		serverNow := t0
		srvClock := symptomServerClockFunc(func() time.Time { return serverNow })
		h := newPolicyGateHarness(t, repo, httpRepo, t0.Add(-7*24*time.Hour), img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicySecurityAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
			ServerClock:       srvClock,
		})

		h.pollAt(t0.Add(-7 * 24 * time.Hour))
		relSkew := h.release("release-1.4.3")
		assertGate(t, relSkew, false, releaseverifier.WaitReasonSoak, releaseverifier.WaitReasonClockSkew)
		if relSkew.Status.FirstVerifiedAt != "" {
			t.Fatalf("skewed poll recorded firstVerifiedAt=%q", relSkew.Status.FirstVerifiedAt)
		}
		h.assertAllowList(img142)

		serverNow = t0
		h.pollAt(t0)
		relAlign := h.release("release-1.4.3")
		assertGate(t, relAlign, false, releaseverifier.WaitReasonSoak)
		if relAlign.Status.FirstVerifiedAt != t0.Format(time.RFC3339) {
			t.Fatalf("aligned firstVerifiedAt = %q, want %q", relAlign.Status.FirstVerifiedAt, t0.Format(time.RFC3339))
		}
		h.assertAllowList(img142)

		serverNow = t0.Add(71 * time.Hour)
		h.pollAt(t0.Add(71 * time.Hour))
		assertGate(t, h.release("release-1.4.3"), false, releaseverifier.WaitReasonSoak)
		h.assertAllowList(img142)

		serverNow = t0.Add(72 * time.Hour)
		h.pollAt(t0.Add(72 * time.Hour))
		assertGate(t, h.release("release-1.4.3"), true)
		h.assertAllowList(img142, img143)
	})

	t.Run("allowlist-retains-current-and-previous-and-never-shrinks", func(t *testing.T) {
		m143 := twoMinorVerifierManifest("1.4.3", 11, release.KindSecurity, 1, img143)
		repo := newTestReleaseRepo(t, t0)
		repo.publishRelease(m141, repo.targetKeys[:2], true)
		repo.publishRelease(m142, repo.targetKeys[:2], true)
		repo.publishRelease(m143, repo.targetKeys[:2], true)
		extendPolicyRepoExpiry(repo, t0.Add(30*24*time.Hour))
		_, httpRepo := newLiveFeedServer(t, repo)

		h := newPolicyGateHarness(t, repo, httpRepo, t0, img142, releaseverifier.Config{
			UpdatePolicy:      releaseverifier.UpdatePolicySecurityAuto,
			RunningVersion:    "1.4.2",
			InstalledManifest: &m142,
			PreviousManifest:  &m141,
		})
		h.pollAt(t0)
		h.assertAllowList(img141, img142)

		h.pollAt(t0.Add(72 * time.Hour))
		h.assertAllowList(img141, img142, img143)

		h.clearAllowListComponents()
		h.pollAt(t0.Add(72 * time.Hour))
		h.assertAllowList(img141, img142, img143)
	})

	t.Run("terraform-module-inputs-and-default-policy", func(t *testing.T) {
		varsRaw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "variables.tf"))
		if err != nil {
			t.Fatalf("read variables.tf: %v", err)
		}
		updaterRaw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "updater.tf"))
		if err != nil {
			t.Fatalf("read updater.tf: %v", err)
		}
		varsTF := string(varsRaw)
		updaterTF := string(updaterRaw)

		updatePolicyBlock := extractHCLBlock(t, varsTF, `variable "update_policy"`)
		if !regexp.MustCompile(`default\s*=\s*"manual"`).MatchString(updatePolicyBlock) {
			t.Fatalf("variable update_policy must default to \"manual\", got:\n%s", updatePolicyBlock)
		}

		for _, varName := range []string{
			"release_version",
			"updater_ring",
			"updater_security_soak",
			"updater_feature_soak",
			"updater_approval_soak",
			"updater_cosign_public_keys",
		} {
			extractHCLBlock(t, varsTF, `variable "`+varName+`"`)
		}

		deployBlock := extractHCLBlock(t, updaterTF, `resource "kubernetes_deployment" "updater"`)
		envBindings := map[string]string{
			"VERIFIER_UPDATE_POLICY":   "var.update_policy",
			"VERIFIER_RELEASE_VERSION": "var.release_version",
			"VERIFIER_RING":            "var.updater_ring",
			"VERIFIER_SECURITY_SOAK":   "var.updater_security_soak",
			"VERIFIER_FEATURE_SOAK":    "var.updater_feature_soak",
			"VERIFIER_APPROVAL_SOAK":   "var.updater_approval_soak",
		}
		for envName, expr := range envBindings {
			pat := regexp.MustCompile(`(?s)env\s*\{\s*name\s*=\s*"` + regexp.QuoteMeta(envName) + `"\s*value\s*=\s*` + regexp.QuoteMeta(expr) + `\s*\}`)
			if !pat.MatchString(deployBlock) {
				t.Errorf("updater.tf deployment missing env %s = %s", envName, expr)
			}
		}
		if !strings.Contains(deployBlock, `VERIFIER_COSIGN_PUBLIC_KEYS_FILE`) || !strings.Contains(deployBlock, `var.updater_cosign_public_keys`) {
			t.Errorf("updater.tf deployment missing VERIFIER_COSIGN_PUBLIC_KEYS_FILE wiring for var.updater_cosign_public_keys")
		}
		cosignCMBlock := extractHCLBlock(t, updaterTF, `resource "kubernetes_config_map" "updater_cosign_keys"`)
		if !strings.Contains(cosignCMBlock, `var.updater_cosign_public_keys`) {
			t.Errorf("updater.tf updater_cosign_keys ConfigMap does not reference var.updater_cosign_public_keys")
		}
	})
}

type symptomServerClockFunc func() time.Time

func (f symptomServerClockFunc) ServerTime(context.Context) (time.Time, error) {
	return f(), nil
}
