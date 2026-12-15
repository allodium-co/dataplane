package releasecli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func initSignedStagingRepo(t *testing.T, f *stagingFixture) {
	t.Helper()
	initSignedRepo(t, f, releasetrust.RootEnvironmentStaging)
}

func initSignedRepo(t *testing.T, f *stagingFixture, env releasetrust.RootEnvironment) {
	t.Helper()
	rootKeys, err := loadPublicKeys(f.opener, f.rootSpecs)
	if err != nil {
		t.Fatalf("load root keys: %v", err)
	}
	targKeys, err := loadPublicKeys(f.opener, f.targSpecs)
	if err != nil {
		t.Fatalf("load targets keys: %v", err)
	}
	snapKey, err := f.opener.LoadPublicKey(f.snapFile)
	if err != nil {
		t.Fatalf("load snap key: %v", err)
	}
	tsKey, err := f.opener.LoadPublicKey(f.tsFile)
	if err != nil {
		t.Fatalf("load ts key: %v", err)
	}
	sigsumCfg := f.sigsumLog.rootConfig()
	res, err := InitRoot(RootInitOptions{
		RepoDir:            f.repoDir,
		RootKeys:           rootKeys,
		RootThreshold:      2,
		TargetsKeys:        targKeys,
		TargetsThreshold:   2,
		SnapshotKeys:       []*metadata.Key{snapKey},
		SnapshotThreshold:  1,
		TimestampKeys:      []*metadata.Key{tsKey},
		TimestampThreshold: 1,
		Sigsum:             &sigsumCfg,
		Environment:        env,
		Now:                f.now,
	})
	if err != nil {
		t.Fatalf("InitRoot: %v", err)
	}
	if res.Version != 1 || res.Signatures != 0 {
		t.Fatalf("unexpected InitRoot result: %+v", res)
	}
	for _, spec := range f.rootSpecs[:2] {
		s, err := f.opener.OpenSigner(spec)
		if err != nil {
			t.Fatalf("open root signer: %v", err)
		}
		_, err = SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: metadata.ROOT, Signer: s, Now: f.now})
		if err != nil {
			_ = s.Close()
			t.Fatalf("SignRole root: %v", err)
		}
		_, err = SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: "revocations", Signer: s, Now: f.now})
		_ = s.Close()
		if err != nil {
			t.Fatalf("SignRole revocations: %v", err)
		}
	}
}

func signOnlineRoles(t *testing.T, f *stagingFixture, now time.Time) {
	t.Helper()
	snapSigner, err := f.opener.OpenSigner(f.snapFile)
	if err != nil {
		t.Fatalf("open snap signer: %v", err)
	}
	defer func() { _ = snapSigner.Close() }()
	if _, err := SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: metadata.SNAPSHOT, Signer: snapSigner, Now: now}); err != nil {
		t.Fatalf("sign snapshot: %v", err)
	}
	tsSigner, err := f.opener.OpenSigner(f.tsFile)
	if err != nil {
		t.Fatalf("open ts signer: %v", err)
	}
	defer func() { _ = tsSigner.Close() }()
	if _, err := SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: metadata.TIMESTAMP, Signer: tsSigner, Now: now}); err != nil {
		t.Fatalf("sign timestamp: %v", err)
	}
}

func TestEndToEndStagingLifecycleRotationRevocationAndHold(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)

	if _, err := RotateRoot(RootRotateOptions{RepoDir: f.repoDir, Now: f.now}); err != nil {
		t.Fatalf("RotateRoot v2: %v", err)
	}
	for _, spec := range []string{f.rootSpecs[0], f.rootSpecs[2]} {
		s, err := f.opener.OpenSigner(spec)
		if err != nil {
			t.Fatalf("open root signer: %v", err)
		}
		_, err = SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: metadata.ROOT, Signer: s, Now: f.now})
		_ = s.Close()
		if err != nil {
			t.Fatalf("sign root v2: %v", err)
		}
	}

	rawV1 := sampleManifestBytes(t, "1.4.0", 10, release.KindFeature, "1111111111111111111111111111111111111111111111111111111111111111")
	t1, err := f.opener.OpenSigner(f.targSpecs[0])
	if err != nil {
		t.Fatalf("open T1: %v", err)
	}
	defer func() { _ = t1.Close() }()
	t2, err := f.opener.OpenSigner(f.targSpecs[1])
	if err != nil {
		t.Fatalf("open T2: %v", err)
	}
	defer func() { _ = t2.Close() }()

	addRes, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  rawV1,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Signers:      []Signer{t1},
		Now:          f.now,
	})
	if err != nil {
		t.Fatalf("AddRelease: %v", err)
	}
	if addRes.Signatures != 1 || addRes.Threshold != 2 {
		t.Fatalf("unexpected signatures: %+v", addRes)
	}

	signOnlineRoles(t, f, f.now)
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); err == nil {
		t.Fatal("expected VerifyRepo to refuse targets with only 1 of 2 signatures")
	}

	signRes, err := SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: metadata.TARGETS, Signer: t2, Now: f.now})
	if err != nil {
		t.Fatalf("SignRole targets T2: %v", err)
	}
	if signRes.Signatures != 2 {
		t.Fatalf("want 2 targets signatures, got %d", signRes.Signatures)
	}
	signOnlineRoles(t, f, f.now)

	vr, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
	if err != nil {
		t.Fatalf("VerifyRepo: %v", err)
	}
	if vr.RootVersion != 2 || len(vr.Releases) != 1 || vr.Releases[0].Manifest.Version != "1.4.0" {
		t.Fatalf("unexpected verify result: %+v", vr)
	}

	if _, err := SignHold(HoldOptions{
		RepoDir: f.repoDir,
		Digest:  addRes.ManifestDigest,
		Reason:  "investigating soak regression",
		Signer:  t1,
		Now:     f.now,
	}); err != nil {
		t.Fatalf("SignHold: %v", err)
	}
	signOnlineRoles(t, f, f.now)
	vrHeld, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
	if err != nil {
		t.Fatalf("VerifyRepo with hold: %v", err)
	}
	if vrHeld.Releases[0].ActiveHold == nil || vrHeld.Releases[0].ActiveHold.Reason != "investigating soak regression" {
		t.Fatalf("expected active hold on release, got %+v", vrHeld.Releases[0])
	}

	r1, _ := f.opener.OpenSigner(f.rootSpecs[0])
	r2, _ := f.opener.OpenSigner(f.rootSpecs[1])
	defer func() { _ = r1.Close(); _ = r2.Close() }()
	if _, err := RevokeRelease(RevokeReleaseOptions{
		RepoDir:                f.repoDir,
		Digest:                 addRes.ManifestDigest,
		Version:                "1.4.0",
		Sequence:               10,
		MinReplacementSequence: 11,
		Reason:                 "compromised build",
		Signers:                []Signer{r1},
		Now:                    f.now,
	}); err != nil {
		t.Fatalf("RevokeRelease: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidRevocation) {
		t.Fatalf("expected ErrInvalidRevocation with 1-of-2 root signatures, got %v", err)
	}
	if _, err := SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: "revocations", Signer: r2, Now: f.now}); err != nil {
		t.Fatalf("SignRole revocations R2: %v", err)
	}
	vrRev, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
	if err != nil {
		t.Fatalf("VerifyRepo with valid revocation: %v", err)
	}
	if !vrRev.Releases[0].Revoked {
		t.Fatal("expected release to be marked revoked")
	}
}

func TestTargetsRefusesSoftwareSigner(t *testing.T) {
	f := newStagingFixture(t)
	initSignedRepo(t, f, releasetrust.RootEnvironmentProduction)

	softPriv, err := GenerateSoftwareP256Key()
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	softSigner, err := NewSoftwareSigner(softPriv, "file:soft.pem")
	if err != nil {
		t.Fatalf("NewSoftwareSigner: %v", err)
	}

	raw := sampleManifestBytes(t, "1.4.0", 10, release.KindFeature, "1111111111111111111111111111111111111111111111111111111111111111")
	if _, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  raw,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Signers:      []Signer{softSigner},
		Now:          f.now,
	}); !errors.Is(err, ErrHardwareSignerRequired) {
		t.Fatalf("AddRelease with software signer: want ErrHardwareSignerRequired, got %v", err)
	}

	if _, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  raw,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Now:          f.now,
	}); err != nil {
		t.Fatalf("AddRelease unsigned: %v", err)
	}
	if _, err := SignRole(SignRoleOptions{
		RepoDir: f.repoDir,
		Role:    metadata.TARGETS,
		Signer:  softSigner,
		Now:     f.now,
	}); !errors.Is(err, ErrHardwareSignerRequired) {
		t.Fatalf("SignRole targets with software signer: want ErrHardwareSignerRequired, got %v", err)
	}
}

func TestVerifyRefusals(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)

	t1, _ := f.opener.OpenSigner(f.targSpecs[0])
	t2, _ := f.opener.OpenSigner(f.targSpecs[1])
	defer func() { _ = t1.Close(); _ = t2.Close() }()

	raw := sampleManifestBytes(t, "1.4.0", 10, release.KindFeature, "1111111111111111111111111111111111111111111111111111111111111111")
	addRes, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  raw,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Signers:      []Signer{t1, t2},
		Now:          f.now,
	})
	if err != nil {
		t.Fatalf("AddRelease: %v", err)
	}
	signOnlineRoles(t, f, f.now)

	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now.AddDate(0, 0, 10)}); !errors.Is(err, ErrStaleMetadata) {
		t.Fatalf("expired timestamp: want ErrStaleMetadata, got %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, MinSequence: 11, Now: f.now}); !errors.Is(err, ErrSequenceRegression) {
		t.Fatalf("min-sequence check: want ErrSequenceRegression, got %v", err)
	}

	proofPath := filepath.Join(targetsDir(f.repoDir), filepath.FromSlash(addRes.ProofPath))
	savedProof, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatalf("read proof: %v", err)
	}
	if err := os.Remove(proofPath); err != nil {
		t.Fatalf("remove proof: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrMissingSigsumProof) {
		t.Fatalf("missing proof: want ErrMissingSigsumProof, got %v", err)
	}
	if err := os.WriteFile(proofPath, []byte("version=2\nlog=bad\n"), 0o600); err != nil {
		t.Fatalf("corrupt proof: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidSigsumProof) {
		t.Fatalf("corrupt proof: want ErrInvalidSigsumProof, got %v", err)
	}
	if err := os.WriteFile(proofPath, savedProof, 0o600); err != nil { //nolint:gosec // G703: test writes inside TempDir
		t.Fatalf("restore proof: %v", err)
	}

	targetPath := filepath.Join(targetsDir(f.repoDir), filepath.FromSlash(addRes.TargetPath))
	if err := os.WriteFile(targetPath, append(raw, ' '), 0o600); err != nil {
		t.Fatalf("tamper target: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); err == nil {
		t.Fatal("expected tampered manifest to be refused")
	}
}

func TestInitRootThresholdAndKeyReuseGuards(t *testing.T) {
	f := newStagingFixture(t)
	rootKeys, _ := loadPublicKeys(f.opener, f.rootSpecs)
	targKeys, _ := loadPublicKeys(f.opener, f.targSpecs)
	snapKey, _ := f.opener.LoadPublicKey(f.snapFile)
	tsKey, _ := f.opener.LoadPublicKey(f.tsFile)

	_, err := InitRoot(RootInitOptions{
		RepoDir:            f.repoDir,
		RootKeys:           rootKeys,
		RootThreshold:      2,
		TargetsKeys:        targKeys,
		TargetsThreshold:   1,
		SnapshotKeys:       []*metadata.Key{snapKey},
		SnapshotThreshold:  1,
		TimestampKeys:      []*metadata.Key{tsKey},
		TimestampThreshold: 1,
		Now:                f.now,
	})
	if !errors.Is(err, ErrInvalidThreshold) {
		t.Fatalf("expected ErrInvalidThreshold for targets threshold 1, got %v", err)
	}

	_, err = InitRoot(RootInitOptions{
		RepoDir:            f.repoDir,
		RootKeys:           rootKeys,
		RootThreshold:      2,
		TargetsKeys:        rootKeys,
		TargetsThreshold:   2,
		SnapshotKeys:       []*metadata.Key{snapKey},
		SnapshotThreshold:  1,
		TimestampKeys:      []*metadata.Key{tsKey},
		TimestampThreshold: 1,
		Now:                f.now,
	})
	if !errors.Is(err, ErrKeyReuseAcrossRoles) {
		t.Fatalf("expected ErrKeyReuseAcrossRoles, got %v", err)
	}
}

func TestInitRootRefusesARepositoryItCannotInspect(t *testing.T) {
	t.Run("metadata is not a directory", func(t *testing.T) {
		repoDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(repoDir, "metadata"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := requireUninitialized(repoDir); err == nil {
			t.Fatal("accepted a repository whose metadata cannot be listed")
		}
	})
	t.Run("revocations.json is a dangling link", func(t *testing.T) {
		repoDir := t.TempDir()
		if err := os.Symlink(filepath.Join(repoDir, "absent"), revocationsPath(repoDir)); err != nil {
			t.Fatal(err)
		}
		if err := requireUninitialized(repoDir); !errors.Is(err, ErrRepositoryInitialized) {
			t.Fatalf("got %v, want %v", err, ErrRepositoryInitialized)
		}
	})
}
