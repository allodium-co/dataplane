package releasecli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func TestDiffRefusesTamperedConsistentSnapshotAndDiffsPerChannel(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	t1, _ := f.opener.OpenSigner(f.targSpecs[0])
	t2, _ := f.opener.OpenSigner(f.targSpecs[1])
	defer func() { _ = t1.Close(); _ = t2.Close() }()

	rawStable1 := sampleManifestBytes(t, "1.4.0", 10, release.KindFeature, "1111111111111111111111111111111111111111111111111111111111111111")
	if _, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  rawStable1,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Signers:      []Signer{t1, t2},
		Now:          f.now,
	}); err != nil {
		t.Fatalf("add stable 1.4.0: %v", err)
	}

	rawBeta := sampleManifestBytes(t, "1.5.0-beta.1", 11, release.KindFeature, "2222222222222222222222222222222222222222222222222222222222222222")
	var betaM release.Manifest
	_ = json.Unmarshal(rawBeta, &betaM)
	betaM.Channel = release.ChannelBeta
	rawBeta, _ = json.MarshalIndent(betaM, "", "  ")
	if _, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  rawBeta,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Signers:      []Signer{t1, t2},
		Now:          f.now,
	}); err != nil {
		t.Fatalf("add beta 1.5.0-beta.1: %v", err)
	}

	rawStable2 := sampleManifestBytes(t, "1.4.1", 12, release.KindSecurity, "3333333333333333333333333333333333333333333333333333333333333333")
	if _, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  rawStable2,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Signers:      []Signer{t1, t2},
		Now:          f.now,
	}); err != nil {
		t.Fatalf("add stable 1.4.1: %v", err)
	}

	rep, err := DiffReleases(DiffOptions{RepoDir: f.repoDir})
	if err != nil {
		t.Fatalf("DiffReleases multi-channel: %v", err)
	}
	if rep.From == nil || rep.From.Version != "1.4.0" || rep.To.Version != "1.4.1" {
		t.Fatalf("expected diff on stable channel 1.4.0 -> 1.4.1, got %+v -> %+v", rep.From, rep.To.Version)
	}
	if rep.SecurityCheck != "PASS" {
		t.Fatalf("expected security check PASS, got %q", rep.SecurityCheck)
	}

	if _, err := DiffReleases(DiffOptions{RepoDir: f.repoDir, ChartValuesDir: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("expected error for nonexistent --chart-values directory")
	}

	candPath := filepath.Join(t.TempDir(), "1.4.2.json")
	_ = os.WriteFile(candPath, sampleManifestBytes(t, "1.4.2", 13, release.KindSecurity, "4444444444444444444444444444444444444444444444444444444444444444"), 0o600)
	if _, err := DiffReleases(DiffOptions{RepoDir: filepath.Join(t.TempDir(), "no-such-repo"), ManifestPath: candPath}); err == nil {
		t.Fatal("expected diff --repo --manifest to fail for nonexistent --repo")
	}

	plainPath := filepath.Join(targetsDir(f.repoDir), "releases", "stable", "1.4.1.json")
	if err := os.WriteFile(plainPath, rawStable1, 0o600); err != nil {
		t.Fatalf("tamper plain manifest: %v", err)
	}
	if _, err := DiffReleases(DiffOptions{RepoDir: f.repoDir}); err == nil {
		t.Fatal("expected diff --repo to fail when plain manifest differs from consistent-snapshot target")
	}
	hashedPath := filepath.Join(targetsDir(f.repoDir), "releases", "stable", release.DigestBytes(rawStable2).Hex()+".1.4.1.json")
	if err := os.Remove(hashedPath); err != nil {
		t.Fatalf("remove hashed copy: %v", err)
	}
	if _, err := DiffReleases(DiffOptions{RepoDir: f.repoDir, ManifestPath: candPath}); err == nil {
		t.Fatal("expected diff --repo --manifest to fail when consistent-snapshot target copy is missing")
	}
}

func TestVerifyRequiresRevocationsChecksHoldFilenameAndStrictEnvelopes(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	t1, _ := f.opener.OpenSigner(f.targSpecs[0])
	t2, _ := f.opener.OpenSigner(f.targSpecs[1])
	defer func() { _ = t1.Close(); _ = t2.Close() }()

	raw1 := sampleManifestBytes(t, "1.4.0", 10, release.KindFeature, "1111111111111111111111111111111111111111111111111111111111111111")
	raw2 := sampleManifestBytes(t, "1.4.1", 11, release.KindSecurity, "2222222222222222222222222222222222222222222222222222222222222222")
	for _, raw := range [][]byte{raw1, raw2} {
		if _, err := AddRelease(context.Background(), AddReleaseOptions{
			RepoDir:      f.repoDir,
			RawManifest:  raw,
			SigsumSubmit: f.sigsumLog,
			SigsumSigner: f.sigsumLog.submitSigner,
			Signers:      []Signer{t1, t2},
			Now:          f.now,
		}); err != nil {
			t.Fatalf("AddRelease: %v", err)
		}
	}
	signOnlineRoles(t, f, f.now)

	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, MinSequence: 11, Now: f.now}); err != nil {
		t.Fatalf("VerifyRepo with MinSequence=11 on repo containing seq 10 and 11: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, MinSequence: 12, Now: f.now}); !errors.Is(err, ErrSequenceRegression) {
		t.Fatalf("expected ErrSequenceRegression for MinSequence=12, got %v", err)
	}

	holdRes, err := SignHold(HoldOptions{
		RepoDir: f.repoDir,
		Digest:  release.DigestBytes(raw2),
		Reason:  "soak",
		Signer:  t1,
		Now:     f.now,
	})
	if err != nil {
		t.Fatalf("SignHold: %v", err)
	}
	wrongPath := filepath.Join(holdsDir(f.repoDir), "0000000000000000000000000000000000000000000000000000000000000000.json")
	if err := os.Rename(holdRes.Path, wrongPath); err != nil {
		t.Fatalf("rename hold: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHold) {
		t.Fatalf("expected ErrInvalidHold for misnamed hold file, got %v", err)
	}
	_ = os.Remove(wrongPath)

	if err := os.Remove(revocationsPath(f.repoDir)); err != nil {
		t.Fatalf("remove revocations: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidRevocation) {
		t.Fatalf("expected ErrInvalidRevocation when revocations.json is missing, got %v", err)
	}

	if _, err := ParseRevocationEnvelope([]byte(`{"signed":{},"signatures":[{"keyid":"a","sig":"00"},{"keyid":"a","sig":"00"}]}`)); !errors.Is(err, ErrInvalidRevocation) {
		t.Fatalf("expected duplicate keyid rejection, got %v", err)
	}
	if _, err := ParseHoldEnvelope([]byte(`{"signed":{},"signatures":[{"keyid":"","sig":"00"}]}`)); !errors.Is(err, ErrInvalidHold) {
		t.Fatalf("expected empty keyid rejection, got %v", err)
	}
	if _, err := ParseHoldEnvelope([]byte(`{"signed":{},"signatures":[]} trailing`)); !errors.Is(err, ErrInvalidHold) {
		t.Fatalf("expected trailing JSON rejection, got %v", err)
	}
}

func TestInitRootRejectsDuplicateKeysAndEmptySigsumSubmitKeys(t *testing.T) {
	f := newStagingFixture(t)
	rootKeys, _ := loadPublicKeys(f.opener, f.rootSpecs)
	t1Key, _ := f.opener.LoadPublicKey(f.targSpecs[0])
	snapKey, _ := f.opener.LoadPublicKey(f.snapFile)
	tsKey, _ := f.opener.LoadPublicKey(f.tsFile)

	_, err := InitRoot(RootInitOptions{
		RepoDir:            f.repoDir,
		RootKeys:           rootKeys,
		RootThreshold:      2,
		TargetsKeys:        []*metadata.Key{t1Key, t1Key},
		TargetsThreshold:   2,
		SnapshotKeys:       []*metadata.Key{snapKey},
		SnapshotThreshold:  1,
		TimestampKeys:      []*metadata.Key{tsKey},
		TimestampThreshold: 1,
		Now:                f.now,
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("expected duplicate key error in InitRoot, got %v", err)
	}

	if _, err := ParseSigsumSubmitKeys([]string{"# comment only", "   "}); err == nil {
		t.Fatal("expected error for empty sigsum submit keys")
	}
}

func TestPIVAttestationPrecedenceAndMultiCardAmbiguity(t *testing.T) {
	k1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen k1: %v", err)
	}
	k2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen k2: %v", err)
	}
	c1 := makeSelfSignedCert(k1)
	c2 := makeSelfSignedCert(k2)

	pub, err := resolveSlotPublicKey(SlotSignature, c1, nil, nil, errors.New("no cert"))
	if err != nil || !k1.PublicKey.Equal(pub) {
		t.Fatalf("expected attested key when cert absent: pub=%v err=%v", pub, err)
	}
	pub, err = resolveSlotPublicKey(SlotSignature, c1, nil, c1, nil)
	if err != nil || !k1.PublicKey.Equal(pub) {
		t.Fatalf("expected attested key when cert matches: pub=%v err=%v", pub, err)
	}
	if _, err := resolveSlotPublicKey(SlotSignature, c1, nil, c2, nil); err == nil {
		t.Fatal("expected error when stale cert disagrees with attested key")
	}
	pub, err = resolveSlotPublicKey(SlotSignature, nil, errors.New("no att"), c2, nil)
	if err != nil || !k2.PublicKey.Equal(pub) {
		t.Fatalf("expected cert fallback when attestation absent: pub=%v err=%v", pub, err)
	}
	if _, err := resolveSlotPublicKey(SlotSignature, nil, errors.New("no att"), nil, errors.New("no cert")); err == nil {
		t.Fatal("expected error when both att and cert fail")
	}

	backend := newFakePIVBackend()
	backend.add("Yubico YubiKey 1", newFakePIVCard(t, 111, "123456"))
	backend.add("Yubico YubiKey 2", newFakePIVCard(t, 222, "123456"))
	if _, _, _, err := selectPIVCard(backend, "", 0); err == nil || !strings.Contains(err.Error(), "multiple YubiKeys") {
		t.Fatalf("expected ambiguity error for multiple YubiKeys without serial, got %v", err)
	}
}

func TestAddReleaseRejectsUnauthorizedKeyBeforeSigsumAndRefreshRevocations(t *testing.T) {
	f := newStagingFixture(t)
	tmp := t.TempDir()
	polFile, pubFile, _ := f.sigsumLog.writeFiles(t, tmp)
	deps := CLIDeps{
		SignerOpener: f.opener,
		PIV:          f.pivBackend,
		Sigsum:       f.sigsumLog,
		Now:          func() time.Time { return f.now },
	}
	mustCLI(t, deps,
		"root", "init",
		"--repo", f.repoDir,
		"--root-key", f.rootSpecs[0], "--root-key", f.rootSpecs[1], "--root-key", f.rootSpecs[2],
		"--targets-key", f.targSpecs[0], "--targets-key", f.targSpecs[1], "--targets-key", f.targSpecs[2],
		"--snapshot-key", f.snapFile,
		"--timestamp-key", f.tsFile,
		"--sigsum-mode", "warn",
		"--sign-key", f.rootSpecs[0],
		"--sign-key", f.rootSpecs[1],
	)

	r1, _ := f.opener.OpenSigner(f.rootSpecs[0])
	defer func() { _ = r1.Close() }()
	raw := sampleManifestBytes(t, "1.4.0", 10, release.KindFeature, "1111111111111111111111111111111111111111111111111111111111111111")
	if _, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  raw,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Signers:      []Signer{r1},
		Now:          f.now,
	}); !errors.Is(err, ErrUnauthorizedKey) {
		t.Fatalf("expected ErrUnauthorizedKey when signing targets with root YubiKey, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(targetsDir(f.repoDir), "releases", "stable", "1.4.0.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected no target file written when signer is unauthorized")
	}

	mustCLI(t, deps,
		"root", "rotate",
		"--repo", f.repoDir,
		"--sigsum-policy", polFile,
		"--sigsum-submit-key", pubFile,
		"--sign-key", f.rootSpecs[0],
		"--sign-key", f.rootSpecs[1],
	)
	rootV2, err := loadRootVersion(f.repoDir, 2)
	if err != nil {
		t.Fatalf("load root v2: %v", err)
	}
	cfgV2, err := GetRootSigsumConfig(&rootV2.Signed)
	if err != nil || cfgV2.Mode != releasetrust.LogProofWarn {
		t.Fatalf("expected rotate without --sigsum-mode to preserve warn mode, got %+v err=%v", cfgV2, err)
	}

	out := mustCLI(t, deps,
		"root", "revoke",
		"--repo", f.repoDir,
		"--refresh",
		"--expires-days", "45",
		"--sign-key", f.rootSpecs[0],
		"--sign-key", f.rootSpecs[1],
	)
	if !strings.Contains(out, "(v2)") || !strings.Contains(out, "Signatures: 2/2") {
		t.Fatalf("unexpected refresh output: %s", out)
	}
}
