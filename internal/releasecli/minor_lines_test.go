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

func manifestBytesWithRequires(t *testing.T, version string, seq int64, imgChar string, req release.Requirements) []byte {
	t.Helper()
	raw := sampleManifestBytes(t, version, seq, strings.Repeat(imgChar, 64))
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

func TestAddReleaseSupportsTwoMinorLinesAndBackports(t *testing.T) {
	f := initMinorLineFixture(t)
	req14 := release.Requirements{
		Updater:      releasetrust.UpdaterVersion,
		CRDRevision:  1,
		ConfigSchema: 1,
		Module:       "0.2.0",
		Kubernetes:   "1.29",
	}
	req15 := release.Requirements{
		Updater:      releasetrust.UpdaterVersion,
		CRDRevision:  3,
		ConfigSchema: 3,
		Module:       "0.4.0",
		Kubernetes:   "1.31",
	}

	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.4.2", 8, "1", req14)); err != nil {
		t.Fatalf("add 1.4.2: %v", err)
	}
	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.5.1", 10, "2", req15)); err != nil {
		t.Fatalf("add 1.5.1: %v", err)
	}

	regressingSeq := manifestBytesWithRequires(t, "1.4.3", 9, "3", req14)
	if err := addSignedRelease(t, f, regressingSeq); !errors.Is(err, ErrSequenceRegression) {
		t.Fatalf("seq 9 after max 10: err = %v, want ErrSequenceRegression", err)
	}

	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.4.3", 11, "3", req14)); err != nil {
		t.Fatalf("add 1.4.3 backport: %v", err)
	}
	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.5.2", 12, "4", req15)); err != nil {
		t.Fatalf("add 1.5.2: %v", err)
	}

	res, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
	if err != nil {
		t.Fatalf("VerifyRepo: %v", err)
	}
	if len(res.Releases) != 4 {
		t.Fatalf("verified releases = %d, want 4", len(res.Releases))
	}
}

func TestDiffComparesAPatchWithItsOwnMinorAndANewMinorWithTheLatestRelease(t *testing.T) {
	f := initMinorLineFixture(t)
	req14 := release.Requirements{
		Updater:      releasetrust.UpdaterVersion,
		CRDRevision:  2,
		ConfigSchema: 2,
		Module:       "0.3.0",
		Kubernetes:   "1.30",
	}
	req15 := release.Requirements{
		Updater:      releasetrust.UpdaterVersion,
		CRDRevision:  1,
		ConfigSchema: 1,
		Module:       "0.2.0",
		Kubernetes:   "1.29",
	}

	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.4.2", 8, "1", req14)); err != nil {
		t.Fatalf("add 1.4.2: %v", err)
	}
	if err := addSignedRelease(t, f, manifestBytesWithRequires(t, "1.5.1", 10, "2", req15)); err != nil {
		t.Fatalf("add 1.5.1: %v", err)
	}

	candRaw := manifestBytesWithRequires(t, "1.4.3", 11, "3", req14)
	candPath := filepath.Join(t.TempDir(), "1.4.3.json")
	if err := os.WriteFile(candPath, candRaw, 0o600); err != nil {
		t.Fatalf("write candidate manifest: %v", err)
	}

	candReport, err := DiffReleases(DiffOptions{RepoDir: f.repoDir, ManifestPath: candPath})
	if err != nil {
		t.Fatalf("DiffReleases candidate: %v", err)
	}
	assertBackportDiff(t, "candidate", candReport)

	if err := addSignedRelease(t, f, candRaw); err != nil {
		t.Fatalf("add 1.4.3: %v", err)
	}
	latestReport, err := DiffReleases(DiffOptions{RepoDir: f.repoDir})
	if err != nil {
		t.Fatalf("DiffReleases latest: %v", err)
	}
	assertBackportDiff(t, "latest", latestReport)

	for version, wantFrom := range map[string]string{"1.5.2": "1.5.1", "1.6.0": "1.4.3", "1.6.1": "1.4.3"} {
		path := filepath.Join(t.TempDir(), version+".json")
		if err := os.WriteFile(path, manifestBytesWithRequires(t, version, 12, "4", req15), 0o600); err != nil {
			t.Fatalf("write %s: %v", version, err)
		}
		report, err := DiffReleases(DiffOptions{RepoDir: f.repoDir, ManifestPath: path})
		if err != nil {
			t.Fatalf("DiffReleases %s: %v", version, err)
		}
		if report.From == nil || report.From.Version != wantFrom {
			t.Errorf("%s diff From = %v, want %s", version, report.From, wantFrom)
		}
	}
}

func assertBackportDiff(t *testing.T, label string, rep DiffReport) {
	t.Helper()
	if rep.From == nil || rep.From.Version != "1.4.2" {
		t.Fatalf("%s diff From = %v, want 1.4.2", label, rep.From)
	}
	if rep.To.Version != "1.4.3" {
		t.Fatalf("%s diff To = %s, want 1.4.3", label, rep.To.Version)
	}
}

func TestAddReleaseRefusesWhatAnOlderUpdaterWouldRejectTheChannelFor(t *testing.T) {
	cases := map[string]struct {
		kind    string
		updater int
		want    error
	}{
		"no kind and an older updater":    {updater: releasetrust.UpdaterVersion - 1, want: ErrBreaksOlderUpdaters},
		"no kind and the current updater": {updater: releasetrust.UpdaterVersion},
		"a kind and an older updater":     {kind: "feature", updater: releasetrust.UpdaterVersion - 1},
		"no kind and a later updater":     {updater: releasetrust.UpdaterVersion + 1},
		"a kind and the current updater":  {kind: "feature", updater: releasetrust.UpdaterVersion},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := initMinorLineFixture(t)
			var m release.Manifest
			if err := json.Unmarshal(sampleManifestBytes(t, "1.4.0", 10, strings.Repeat("1", 64)), &m); err != nil {
				t.Fatalf("unmarshal sample manifest: %v", err)
			}
			m.Kind = tc.kind
			m.Requires.Updater = tc.updater
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("marshal manifest: %v", err)
			}
			if err := addSignedRelease(t, f, raw); !errors.Is(err, tc.want) {
				t.Fatalf("AddRelease = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDiffPredecessor(t *testing.T) {
	released := func(channel release.Channel, version string, sequence int64) indexedManifest {
		return indexedManifest{manifest: release.Manifest{Channel: channel, Version: version, Sequence: sequence}}
	}
	ascending := []indexedManifest{
		released(release.ChannelStable, "1.4.0", 1),
		released(release.ChannelStable, "1.4.1", 2),
		released(release.ChannelStable, "1.5.0", 3),
		released(release.ChannelBeta, "1.4.9", 4),
		released(release.ChannelStable, "1.4.7", 9),
	}
	cases := map[string]struct {
		version  string
		channel  release.Channel
		sequence int64
		want     string
	}{
		"patch compares with its own minor":  {"1.4.2", release.ChannelStable, 5, "1.4.1"},
		"patch of a minor without releases":  {"1.6.1", release.ChannelStable, 5, "1.5.0"},
		"new minor compares with the latest": {"1.6.0", release.ChannelStable, 5, "1.5.0"},
		"x.y.0 ignores its own minor":        {"1.4.0", release.ChannelStable, 5, "1.5.0"},
		"other channels do not count":        {"1.4.10", release.ChannelBeta, 5, "1.4.9"},
		"nothing released before":            {"1.4.1", release.ChannelStable, 1, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := ""
			if prev := diffPredecessor(ascending, release.Manifest{Channel: tc.channel, Version: tc.version, Sequence: tc.sequence}); prev != nil {
				got = prev.Version
			}
			if got != tc.want {
				t.Errorf("diffPredecessor(%s) = %q, want %q", tc.version, got, tc.want)
			}
		})
	}
}
