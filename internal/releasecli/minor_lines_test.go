package releasecli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func initMinorLineFixture(t *testing.T) *stagingFixture {
	t.Helper()
	f := newStagingFixture(t)
	rootKeys := loadKeysFromSpecs(t, f.opener, f.rootSpecs)
	targKeys := loadKeysFromSpecs(t, f.opener, f.targSpecs)
	snapKey := loadKeyFromSpec(t, f.opener, f.snapFile)
	tsKey := loadKeyFromSpec(t, f.opener, f.tsFile)
	rootSigners := openSignersFromSpecs(t, f.opener, f.rootSpecs[:2])
	sigsumCfg := f.sigsumLog.rootConfig()

	_, err := InitRoot(RootInitOptions{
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
		Environment:        releasetrust.RootEnvironmentStaging,
		Signers:            rootSigners,
		Now:                f.now,
	})
	if err != nil {
		t.Fatalf("InitRoot: %v", err)
	}
	return f
}

func loadKeysFromSpecs(t *testing.T, opener *DefaultSignerOpener, specs []string) []*metadata.Key {
	t.Helper()
	out := make([]*metadata.Key, 0, len(specs))
	for _, spec := range specs {
		out = append(out, loadKeyFromSpec(t, opener, spec))
	}
	return out
}

func loadKeyFromSpec(t *testing.T, opener *DefaultSignerOpener, spec string) *metadata.Key {
	t.Helper()
	k, err := opener.LoadPublicKey(spec)
	if err != nil {
		t.Fatalf("LoadPublicKey(%s): %v", spec, err)
	}
	return k
}

func openSignersFromSpecs(t *testing.T, opener *DefaultSignerOpener, specs []string) []Signer {
	t.Helper()
	out := make([]Signer, 0, len(specs))
	for _, spec := range specs {
		s, err := opener.OpenSigner(spec)
		if err != nil {
			t.Fatalf("OpenSigner(%s): %v", spec, err)
		}
		out = append(out, s)
	}
	return out
}

func manifestBytesWithRequires(t *testing.T, version string, seq int64, kind release.Kind, imgChar string, req release.Requirements) []byte {
	t.Helper()
	raw := sampleManifestBytes(t, version, seq, kind, strings.Repeat(imgChar, 64))
	var m release.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal sample manifest: %v", err)
	}
	m.Requires = req
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return out
}

func addSignedRelease(t *testing.T, f *stagingFixture, raw []byte) error {
	t.Helper()
	targSigners := openSignersFromSpecs(t, f.opener, f.targSpecs[:2])
	_, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  raw,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Signers:      targSigners,
		Now:          f.now,
	})
	if err != nil {
		return err
	}
	signMinorLineOnlineRoles(t, f)
	return nil
}

func signMinorLineOnlineRoles(t *testing.T, f *stagingFixture) {
	t.Helper()
	snapSigner, err := f.opener.OpenSigner(f.snapFile)
	if err != nil {
		t.Fatalf("open snapshot signer: %v", err)
	}
	if _, err := SignRole(SignRoleOptions{
		RepoDir: f.repoDir,
		Role:    metadata.SNAPSHOT,
		Signer:  snapSigner,
		Now:     f.now,
	}); err != nil {
		t.Fatalf("SignRole snapshot: %v", err)
	}
	tsSigner, err := f.opener.OpenSigner(f.tsFile)
	if err != nil {
		t.Fatalf("open timestamp signer: %v", err)
	}
	if _, err := SignRole(SignRoleOptions{
		RepoDir: f.repoDir,
		Role:    metadata.TIMESTAMP,
		Signer:  tsSigner,
		Now:     f.now,
	}); err != nil {
		t.Fatalf("SignRole timestamp: %v", err)
	}
}

func commitReleaseBypassingSecurityCheck(t *testing.T, f *stagingFixture, raw []byte) {
	t.Helper()
	root, err := loadLatestRoot(f.repoDir)
	if err != nil {
		t.Fatalf("loadLatestRoot: %v", err)
	}
	target, manifest, err := wrapAndValidateRelease(raw)
	if err != nil {
		t.Fatalf("wrapAndValidateRelease: %v", err)
	}
	targets, err := loadOrInitTargets(f.repoDir, f.now, 0)
	if err != nil {
		t.Fatalf("loadOrInitTargets: %v", err)
	}
	opts := AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  raw,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Now:          f.now,
	}
	proofBytes, proofPath, err := maybeSubmitSigsumProof(context.Background(), &root.Signed, opts, target)
	if err != nil {
		t.Fatalf("maybeSubmitSigsumProof: %v", err)
	}
	target.Custom.SigsumProof = proofPath
	if err := storeReleaseTarget(f.repoDir, target, raw, proofPath, proofBytes); err != nil {
		t.Fatalf("storeReleaseTarget: %v", err)
	}
	targSigners := openSignersFromSpecs(t, f.opener, f.targSpecs[:2])
	if _, err := finalizeAndWriteTargets(f.repoDir, selfDescribedRoot(&root.Signed), targets, target, manifest, targSigners); err != nil {
		t.Fatalf("finalizeAndWriteTargets: %v", err)
	}
	signMinorLineOnlineRoles(t, f)
}

func TestAddReleaseSupportsTwoMinorLinesBackportAndSameMinorSecurityCheck(t *testing.T) {
	f := initMinorLineFixture(t)
	req14 := release.Requirements{
		Updater:      1,
		CRDRevision:  1,
		ConfigSchema: 1,
		Module:       "0.2.0",
		Kubernetes:   "1.29",
	}
	req15 := release.Requirements{
		Updater:      1,
		CRDRevision:  3,
		ConfigSchema: 3,
		Module:       "0.4.0",
		Kubernetes:   "1.31",
	}

	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.4.2", 8, release.KindFeature, "1", req14)); err != nil {
		t.Fatalf("add 1.4.2: %v", err)
	}
	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.5.1", 10, release.KindFeature, "2", req15)); err != nil {
		t.Fatalf("add 1.5.1: %v", err)
	}

	regressingSeq := manifestBytesWithRequires(t, "1.4.3", 9, release.KindSecurity, "3", req14)
	if err := addSignedRelease(t, f, regressingSeq); !errors.Is(err, ErrSequenceRegression) {
		t.Fatalf("seq 9 after max 10: err = %v, want ErrSequenceRegression", err)
	}

	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.4.3", 11, release.KindSecurity, "3", req14)); err != nil {
		t.Fatalf("add 1.4.3 security backport: %v", err)
	}
	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.5.2", 12, release.KindSecurity, "4", req15)); err != nil {
		t.Fatalf("add 1.5.2 security release: %v", err)
	}

	res, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
	if err != nil {
		t.Fatalf("VerifyRepo: %v", err)
	}
	if len(res.Releases) != 4 {
		t.Fatalf("verified releases = %d, want 4", len(res.Releases))
	}
}

func TestAddReleaseRefusesSecurityBackportRaisingRequiresOverSameMinorEvenBelowOtherMinor(t *testing.T) {
	f := initMinorLineFixture(t)
	req14 := release.Requirements{
		Updater:      1,
		CRDRevision:  1,
		ConfigSchema: 1,
		Module:       "0.2.0",
		Kubernetes:   "1.29",
	}
	req15 := release.Requirements{
		Updater:      3,
		CRDRevision:  3,
		ConfigSchema: 3,
		Module:       "0.4.0",
		Kubernetes:   "1.31",
	}

	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.4.2", 8, release.KindFeature, "1", req14)); err != nil {
		t.Fatalf("add 1.4.2: %v", err)
	}
	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.5.1", 10, release.KindFeature, "2", req15)); err != nil {
		t.Fatalf("add 1.5.1: %v", err)
	}

	badReq := req14
	badReq.CRDRevision = 2
	err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.4.3", 11, release.KindSecurity, "3", badReq))
	if !errors.Is(err, release.ErrInvalidSecurityRelease) {
		t.Fatalf("add 1.4.3 raising crd_revision over 1.4.2: err = %v, want ErrInvalidSecurityRelease", err)
	}
}

func TestDiffReleasesComparesSecurityBackportAgainstSameMinorPredecessor(t *testing.T) {
	f := initMinorLineFixture(t)
	req14 := release.Requirements{
		Updater:      1,
		CRDRevision:  2,
		ConfigSchema: 2,
		Module:       "0.3.0",
		Kubernetes:   "1.30",
	}
	req15 := release.Requirements{
		Updater:      1,
		CRDRevision:  1,
		ConfigSchema: 1,
		Module:       "0.2.0",
		Kubernetes:   "1.29",
	}

	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.4.2", 8, release.KindFeature, "1", req14)); err != nil {
		t.Fatalf("add 1.4.2: %v", err)
	}
	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.5.1", 10, release.KindFeature, "2", req15)); err != nil {
		t.Fatalf("add 1.5.1: %v", err)
	}

	candRaw := manifestBytesWithRequires(t, "1.4.3", 11, release.KindSecurity, "3", req14)
	candPath := filepath.Join(t.TempDir(), "1.4.3.json")
	if err := os.WriteFile(candPath, candRaw, 0o600); err != nil {
		t.Fatalf("write candidate manifest: %v", err)
	}

	candReport, err := DiffReleases(DiffOptions{RepoDir: f.repoDir, ManifestPath: candPath})
	if err != nil {
		t.Fatalf("DiffReleases candidate: %v", err)
	}
	assertSecurityBackportDiff(t, "candidate", candReport)

	if err := addSignedRelease(t, f, candRaw); err != nil {
		t.Fatalf("add 1.4.3: %v", err)
	}
	latestReport, err := DiffReleases(DiffOptions{RepoDir: f.repoDir})
	if err != nil {
		t.Fatalf("DiffReleases latest: %v", err)
	}
	assertSecurityBackportDiff(t, "latest", latestReport)

	featureRaw := manifestBytesWithRequires(t, "1.5.2", 12, release.KindFeature, "4", req15)
	featurePath := filepath.Join(t.TempDir(), "1.5.2.json")
	if err := os.WriteFile(featurePath, featureRaw, 0o600); err != nil {
		t.Fatalf("write feature manifest: %v", err)
	}
	featureReport, err := DiffReleases(DiffOptions{RepoDir: f.repoDir, ManifestPath: featurePath})
	if err != nil {
		t.Fatalf("DiffReleases feature: %v", err)
	}
	if featureReport.From == nil || featureReport.From.Version != "1.4.3" {
		t.Fatalf("feature diff From = %v, want 1.4.3", featureReport.From)
	}
}

func assertSecurityBackportDiff(t *testing.T, label string, rep DiffReport) {
	t.Helper()
	if rep.From == nil || rep.From.Version != "1.4.2" {
		t.Fatalf("%s diff From = %v, want 1.4.2", label, rep.From)
	}
	if rep.To.Version != "1.4.3" {
		t.Fatalf("%s diff To = %s, want 1.4.3", label, rep.To.Version)
	}
	if rep.SecurityCheck != "PASS" {
		t.Fatalf("%s diff SecurityCheck = %q, want PASS", label, rep.SecurityCheck)
	}
}

func TestVerifyRepoRejectsCommittedSecurityReleaseRaisingAnyRequiresField(t *testing.T) {
	base14 := release.Requirements{
		Updater:      1,
		CRDRevision:  1,
		ConfigSchema: 1,
		Module:       "0.2.0",
		Kubernetes:   "1.29",
	}
	higher15 := release.Requirements{
		Updater:      3,
		CRDRevision:  3,
		ConfigSchema: 3,
		Module:       "0.4.0",
		Kubernetes:   "1.31",
	}

	cases := []struct {
		name   string
		mutate func(*release.Requirements)
	}{
		{
			name:   "requires.updater",
			mutate: func(r *release.Requirements) { r.Updater = 2 },
		},
		{
			name:   "requires.crd_revision",
			mutate: func(r *release.Requirements) { r.CRDRevision = 2 },
		},
		{
			name:   "requires.config_schema",
			mutate: func(r *release.Requirements) { r.ConfigSchema = 2 },
		},
		{
			name:   "requires.module",
			mutate: func(r *release.Requirements) { r.Module = "0.3.0" },
		},
		{
			name:   "requires.kubernetes",
			mutate: func(r *release.Requirements) { r.Kubernetes = "1.30" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := initMinorLineFixture(t)
			if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.4.2", 8, release.KindFeature, "1", base14)); err != nil {
				t.Fatalf("add 1.4.2: %v", err)
			}
			if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.5.1", 10, release.KindFeature, "2", higher15)); err != nil {
				t.Fatalf("add 1.5.1: %v", err)
			}
			badReq := base14
			tc.mutate(&badReq)
			commitReleaseBypassingSecurityCheck(t, f, manifestBytesWithRequires(t, "1.4.3", 11, release.KindSecurity, "3", badReq))

			_, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
			if !errors.Is(err, release.ErrInvalidSecurityRelease) {
				t.Fatalf("VerifyRepo(%s) = %v, want release.ErrInvalidSecurityRelease", tc.name, err)
			}
		})
	}
}

func TestMinorLineHelperEdgeCases(t *testing.T) {
	v14, err := releasetrust.ParseSemVer("1.4.2")
	if err != nil {
		t.Fatalf("ParseSemVer: %v", err)
	}
	if isSameChannelMinor(release.TargetCustom{Channel: release.ChannelBeta, Version: "1.4.2"}, release.ChannelStable, v14) {
		t.Fatal("different channel must not match")
	}
	if isSameChannelMinor(release.TargetCustom{Channel: release.ChannelStable, Version: "not-a-semver"}, release.ChannelStable, v14) {
		t.Fatal("invalid version must not match")
	}
	if sameMinorVersions("not-a-semver", "1.4.2") {
		t.Fatal("invalid version must not match same minor")
	}
	if matchesDiffPredecessor(release.Manifest{Channel: release.ChannelBeta}, release.Manifest{Channel: release.ChannelStable}) {
		t.Fatal("different channel must not match diff predecessor")
	}

	v15, _ := releasetrust.ParseSemVer("1.5.0")
	if compareOrderedReleases(
		orderedVerifiedRelease{release: VerifiedRelease{Manifest: release.Manifest{Sequence: 5}}, ver: v14},
		orderedVerifiedRelease{release: VerifiedRelease{Manifest: release.Manifest{Sequence: 5}}, ver: v15},
	) >= 0 {
		t.Fatal("equal sequence tie-break must order lower semver first")
	}

	initialSec := []VerifiedRelease{
		{Path: "releases/stable/1.4.0.json", Manifest: release.Manifest{Channel: release.ChannelStable, Version: "1.4.0", Sequence: 1, Kind: release.KindSecurity}},
	}
	if err := checkCommittedSecurityReleases(initialSec); err != nil {
		t.Fatalf("initial security release without predecessor failed: %v", err)
	}

	badVer := []VerifiedRelease{
		{Path: "releases/stable/bad.json", Manifest: release.Manifest{Channel: release.ChannelStable, Version: "bad", Sequence: 1}},
	}
	if err := checkCommittedSecurityReleases(badVer); err == nil {
		t.Fatal("expected error for invalid semver in checkCommittedSecurityReleases")
	}
}
