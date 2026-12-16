package releasecli

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func mustCLI(t *testing.T, deps CLIDeps, args ...string) string {
	t.Helper()
	code, out, errOut := runCLIForTest(t, deps, args...)
	if code != exitOK {
		t.Fatalf("allodium-release %v failed (code=%d)\nstdout:\n%s\nstderr:\n%s", args, code, out, errOut)
	}
	return out
}

func assertRefusalReason(t *testing.T, err error, want releasetrust.Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected refusal %q, got nil", want)
	}
	got, ok := releasetrust.ReasonOf(err)
	if !ok || got != want {
		t.Fatalf("expected refusal %q, got ok=%v reason=%q err=%v", want, ok, got, err)
	}
}

func TestCLIStagingRepoAcceptedByReleaseTrust(t *testing.T) {
	f := newStagingFixture(t)
	tmp := t.TempDir()
	polFile, pubFile, privFile := f.sigsumLog.writeFiles(t, tmp)

	deps := CLIDeps{
		SignerOpener: f.opener,
		PIV:          f.pivBackend,
		Sigsum:       f.sigsumLog,
		Now:          func() time.Time { return f.now },
	}

	mustCLI(t, deps,
		"root", "init",
		"--environment", "staging",
		"--repo", f.repoDir,
		"--root-key", f.rootSpecs[0], "--root-key", f.rootSpecs[1], "--root-key", f.rootSpecs[2],
		"--targets-key", f.targSpecs[0], "--targets-key", f.targSpecs[1], "--targets-key", f.targSpecs[2],
		"--snapshot-key", f.snapFile,
		"--timestamp-key", f.tsFile,
		"--sigsum-policy", polFile,
		"--sigsum-submit-key", pubFile,
		"--sign-key", f.rootSpecs[0],
		"--sign-key", f.rootSpecs[1],
	)

	pinnedRoot, err := os.ReadFile(filepath.Join(metadataDir(f.repoDir), "1.root.json"))
	if err != nil {
		t.Fatalf("read pinned root: %v", err)
	}

	rawV1 := sampleManifestBytes(t, "1.4.0", 10, "1111111111111111111111111111111111111111111111111111111111111111")
	v1Path := filepath.Join(tmp, "1.4.0.json")
	if err := os.WriteFile(v1Path, rawV1, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	mustCLI(t, deps,
		"add-release",
		"--repo", f.repoDir,
		"--manifest", v1Path,
		"--sigsum-submit-key", privFile,
		"--sign-key", f.targSpecs[0],
	)
	mustCLI(t, deps, "sign", "snapshot", "--repo", f.repoDir, "--key", f.snapFile)
	mustCLI(t, deps, "sign", "timestamp", "--repo", f.repoDir, "--key", f.tsFile)

	repo := releasetrust.NewFSRepository(os.DirFS(f.repoDir))
	baseReq := releasetrust.Request{
		PinnedRoot:  pinnedRoot,
		MinSequence: 1,
		Channel:     release.ChannelStable,
		Now:         func() time.Time { return f.now },
	}

	_, err = releasetrust.Verify(context.Background(), repo, baseReq)
	assertRefusalReason(t, err, releasetrust.ReasonInsufficientSignatures)

	mustCLI(t, deps, "sign", "targets", "--repo", f.repoDir, "--key", f.targSpecs[1])
	mustCLI(t, deps, "sign", "snapshot", "--repo", f.repoDir, "--key", f.snapFile)
	mustCLI(t, deps, "sign", "timestamp", "--repo", f.repoDir, "--key", f.tsFile)

	verifiedV1, err := releasetrust.Verify(context.Background(), repo, baseReq)
	if err != nil {
		t.Fatalf("releasetrust.Verify 2-of-3 staging repo: %v", err)
	}
	if verifiedV1.Manifest.Version != "1.4.0" || verifiedV1.Manifest.Sequence != 10 || verifiedV1.RootVersion != 1 {
		t.Fatalf("unexpected verified result: version=%s seq=%d root=%d", verifiedV1.Manifest.Version, verifiedV1.Manifest.Sequence, verifiedV1.RootVersion)
	}
	if len(verifiedV1.Warnings) != 0 {
		t.Fatalf("expected no warnings in required mode, got %+v", verifiedV1.Warnings)
	}

	proofPath := filepath.Join(targetsDir(f.repoDir), "releases", "stable", "1.4.0.json.proof")
	savedProof, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatalf("read proof: %v", err)
	}
	if err := os.Remove(proofPath); err != nil {
		t.Fatalf("remove proof: %v", err)
	}
	_, err = releasetrust.Verify(context.Background(), repo, baseReq)
	assertRefusalReason(t, err, releasetrust.ReasonMissingLogProof)
	if err := os.WriteFile(proofPath, savedProof, 0o600); err != nil { //nolint:gosec // G703: test writes inside TempDir
		t.Fatalf("restore proof: %v", err)
	}

	digestV1 := release.DigestBytes(rawV1)
	mustCLI(t, deps,
		"hold",
		"--repo", f.repoDir,
		"--digest", string(digestV1),
		"--reason", "soak investigation",
		"--expires-days", "2",
		"--key", f.targSpecs[0],
	)
	_, err = releasetrust.Verify(context.Background(), repo, baseReq)
	assertRefusalReason(t, err, releasetrust.ReasonHeld)

	afterHoldReq := baseReq
	afterHoldReq.Now = func() time.Time { return f.now.AddDate(0, 0, 3) }
	if _, err := releasetrust.Verify(context.Background(), repo, afterHoldReq); err != nil {
		t.Fatalf("releasetrust.Verify after hold expired: %v", err)
	}

	if err := os.Remove(holdFilePath(f.repoDir, digestV1)); err != nil {
		t.Fatalf("remove hold: %v", err)
	}

	mustCLI(t, deps,
		"root", "rotate",
		"--repo", f.repoDir,
		"--sign-key", f.rootSpecs[0],
		"--sign-key", f.rootSpecs[2],
	)
	rotated, err := releasetrust.Verify(context.Background(), repo, baseReq)
	if err != nil {
		t.Fatalf("releasetrust.Verify after root rotation: %v", err)
	}
	if rotated.RootVersion != 2 {
		t.Fatalf("expected RootVersion=2 after rotation, got %d", rotated.RootVersion)
	}

	mustCLI(t, deps,
		"root", "revoke",
		"--repo", f.repoDir,
		"--digest", string(digestV1),
		"--version", "1.4.0",
		"--sequence", "10",
		"--min-replacement-sequence", "11",
		"--reason", "regression in 1.4.0",
		"--sign-key", f.rootSpecs[0],
		"--sign-key", f.rootSpecs[1],
	)
	mustCLI(t, deps, "sign", "snapshot", "--repo", f.repoDir, "--key", f.snapFile)
	mustCLI(t, deps, "sign", "timestamp", "--repo", f.repoDir, "--key", f.tsFile)
	_, err = releasetrust.Verify(context.Background(), repo, baseReq)
	assertRefusalReason(t, err, releasetrust.ReasonRevoked)

	rawV2 := sampleManifestBytes(t, "1.4.1", 11, "2222222222222222222222222222222222222222222222222222222222222222")
	v2Path := filepath.Join(tmp, "1.4.1.json")
	if err := os.WriteFile(v2Path, rawV2, 0o600); err != nil {
		t.Fatalf("write v2 manifest: %v", err)
	}
	mustCLI(t, deps,
		"add-release",
		"--repo", f.repoDir,
		"--manifest", v2Path,
		"--sigsum-submit-key", privFile,
		"--sign-key", f.targSpecs[0],
		"--sign-key", f.targSpecs[1],
	)
	mustCLI(t, deps, "sign", "snapshot", "--repo", f.repoDir, "--key", f.snapFile)
	mustCLI(t, deps, "sign", "timestamp", "--repo", f.repoDir, "--key", f.tsFile)

	recoveryReq := baseReq
	recoveryReq.State = verifiedV1.State
	recovered, err := releasetrust.Verify(context.Background(), repo, recoveryReq)
	if err != nil {
		t.Fatalf("releasetrust.Verify recovery from revoked release: %v", err)
	}
	if recovered.Manifest.Version != "1.4.1" || recovered.Manifest.Sequence != 11 {
		t.Fatalf("unexpected recovered release: %s seq=%d", recovered.Manifest.Version, recovered.Manifest.Sequence)
	}
}

func TestCLISigsumModesRoundTripThroughReleaseTrust(t *testing.T) {
	t.Run("default required mode", func(t *testing.T) {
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
			"--sigsum-policy", polFile,
			"--sigsum-submit-key", pubFile,
			"--sign-key", f.rootSpecs[0],
			"--sign-key", f.rootSpecs[1],
		)

		rootMeta, err := metadata.Root().FromFile(filepath.Join(metadataDir(f.repoDir), "1.root.json"))
		if err != nil {
			t.Fatalf("load root: %v", err)
		}
		cfg, found, err := releasetrust.ExtractRootSigsumConfig(rootMeta)
		if err != nil || !found || cfg.Mode != releasetrust.LogProofRequired {
			t.Fatalf("ExtractRootSigsumConfig = (%+v, %v, %v); want mode=required", cfg, found, err)
		}
	})

	t.Run("warn mode without policy and rotate to required", func(t *testing.T) {
		f := newStagingFixture(t)
		tmp := t.TempDir()
		polFile, pubFile, _ := f.sigsumLog.writeFiles(t, tmp)
		deps := CLIDeps{
			SignerOpener: f.opener,
			PIV:          f.pivBackend,
			Sigsum:       f.sigsumLog,
			Now:          func() time.Time { return f.now },
		}

		if code, _, _ := runCLIForTest(t, deps,
			"root", "init",
			"--repo", f.repoDir,
			"--root-key", f.rootSpecs[0], "--root-key", f.rootSpecs[1], "--root-key", f.rootSpecs[2],
			"--targets-key", f.targSpecs[0], "--targets-key", f.targSpecs[1], "--targets-key", f.targSpecs[2],
			"--snapshot-key", f.snapFile,
			"--timestamp-key", f.tsFile,
			"--sigsum-mode", "bogus",
		); code == exitOK {
			t.Fatal("expected invalid --sigsum-mode to fail")
		}

		mustCLI(t, deps,
			"root", "init",
			"--environment", "staging",
			"--repo", f.repoDir,
			"--root-key", f.rootSpecs[0], "--root-key", f.rootSpecs[1], "--root-key", f.rootSpecs[2],
			"--targets-key", f.targSpecs[0], "--targets-key", f.targSpecs[1], "--targets-key", f.targSpecs[2],
			"--snapshot-key", f.snapFile,
			"--timestamp-key", f.tsFile,
			"--sigsum-mode", "warn",
			"--sign-key", f.rootSpecs[0],
			"--sign-key", f.rootSpecs[1],
		)

		pinnedRoot, err := os.ReadFile(filepath.Join(metadataDir(f.repoDir), "1.root.json"))
		if err != nil {
			t.Fatalf("read pinned root: %v", err)
		}
		rootV1, err := metadata.Root().FromBytes(pinnedRoot)
		if err != nil {
			t.Fatalf("parse root v1: %v", err)
		}
		cfgV1, found, err := releasetrust.ExtractRootSigsumConfig(rootV1)
		if err != nil || !found || cfgV1.Mode != releasetrust.LogProofWarn {
			t.Fatalf("ExtractRootSigsumConfig v1 = (%+v, %v, %v); want mode=warn", cfgV1, found, err)
		}

		rawV1 := sampleManifestBytes(t, "1.4.0", 10, "1111111111111111111111111111111111111111111111111111111111111111")
		v1Path := filepath.Join(tmp, "1.4.0.json")
		if err := os.WriteFile(v1Path, rawV1, 0o600); err != nil {
			t.Fatalf("write manifest: %v", err)
		}

		mustCLI(t, deps,
			"add-release",
			"--repo", f.repoDir,
			"--manifest", v1Path,
			"--sign-key", f.targSpecs[0],
			"--sign-key", f.targSpecs[1],
		)
		mustCLI(t, deps, "sign", "snapshot", "--repo", f.repoDir, "--key", f.snapFile)
		mustCLI(t, deps, "sign", "timestamp", "--repo", f.repoDir, "--key", f.tsFile)

		mustCLI(t, deps, "verify", "--repo", f.repoDir)

		repo := releasetrust.NewFSRepository(os.DirFS(f.repoDir))
		req := releasetrust.Request{
			PinnedRoot:  pinnedRoot,
			MinSequence: 1,
			Channel:     release.ChannelStable,
			Now:         func() time.Time { return f.now },
		}
		warnRes, err := releasetrust.Verify(context.Background(), repo, req)
		if err != nil {
			t.Fatalf("releasetrust.Verify in warn mode: %v", err)
		}
		if len(warnRes.Warnings) != 1 || warnRes.Warnings[0].Reason != releasetrust.ReasonMissingLogProof {
			t.Fatalf("expected 1 missing_log_proof warning, got %+v", warnRes.Warnings)
		}

		mustCLI(t, deps,
			"root", "rotate",
			"--repo", f.repoDir,
			"--sigsum-mode", "warn",
			"--sigsum-policy", polFile,
			"--sigsum-submit-key", pubFile,
			"--sign-key", f.rootSpecs[0],
			"--sign-key", f.rootSpecs[1],
		)
		mustCLI(t, deps,
			"root", "rotate",
			"--repo", f.repoDir,
			"--sigsum-mode", "required",
			"--sign-key", f.rootSpecs[0],
			"--sign-key", f.rootSpecs[2],
		)
		_, err = releasetrust.Verify(context.Background(), repo, req)
		assertRefusalReason(t, err, releasetrust.ReasonMissingLogProof)
	})
}
