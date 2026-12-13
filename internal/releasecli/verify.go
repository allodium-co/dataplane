package releasecli

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

type VerifyOptions struct {
	RepoDir        string
	PinnedRootPath string
	MinSequence    int64
	Now            time.Time
}

type VerifiedRelease struct {
	Path       string
	Digest     release.Digest
	Manifest   release.Manifest
	ProofPath  string
	Revoked    bool
	ActiveHold *Hold
}

type VerifyResult struct {
	RootVersion      int64
	TargetsVersion   int64
	SnapshotVersion  int64
	TimestampVersion int64
	Releases         []VerifiedRelease
	Revocations      *release.RevocationList
	ActiveHolds      []Hold
}

func VerifyRepo(opts VerifyOptions) (VerifyResult, error) {
	now := resolveNow(opts.Now)
	tm, err := loadAndWalkRootChain(opts.RepoDir, opts.PinnedRootPath, now)
	if err != nil {
		return VerifyResult{}, err
	}
	if err := verifyOnlineAndTargets(opts.RepoDir, tm); err != nil {
		return VerifyResult{}, err
	}
	sigsumCfg, err := GetRootSigsumConfig(&tm.Root.Signed)
	if err != nil {
		return VerifyResult{}, err
	}
	revList, err := verifyRevocationsIfPresent(opts.RepoDir, &tm.Root.Signed, now)
	if err != nil {
		return VerifyResult{}, err
	}
	activeHolds, err := verifyHoldsIfPresent(opts.RepoDir, &tm.Root.Signed, now)
	if err != nil {
		return VerifyResult{}, err
	}
	releases, err := verifyAllTargets(opts.RepoDir, tm, sigsumCfg, opts.MinSequence, revList, activeHolds)
	if err != nil {
		return VerifyResult{}, err
	}
	return VerifyResult{
		RootVersion:      tm.Root.Signed.Version,
		TargetsVersion:   tm.Targets[metadata.TARGETS].Signed.Version,
		SnapshotVersion:  tm.Snapshot.Signed.Version,
		TimestampVersion: tm.Timestamp.Signed.Version,
		Releases:         releases,
		Revocations:      revList,
		ActiveHolds:      activeHolds,
	}, nil
}

func loadAndWalkRootChain(repoDir, pinnedPath string, now time.Time) (*trustedmetadata.TrustedMetadata, error) {
	if pinnedPath == "" {
		pinnedPath = filepath.Join(metadataDir(repoDir), "1.root.json")
	}
	pinnedBytes, err := os.ReadFile(pinnedPath)
	if err != nil {
		return nil, fmt.Errorf("read pinned root %s: %w", pinnedPath, err)
	}
	tm, err := trustedmetadata.New(pinnedBytes)
	if err != nil {
		return nil, fmt.Errorf("verify pinned root: %w", err)
	}
	tm.RefTime = now
	if err := walkRootRotations(repoDir, tm); err != nil {
		return nil, err
	}
	if tm.Root.Signed.IsExpired(now) {
		return nil, fmt.Errorf("%w: root version %d expired at %s", ErrStaleMetadata, tm.Root.Signed.Version, tm.Root.Signed.Expires.Format(time.RFC3339))
	}
	return tm, nil
}

func walkRootRotations(repoDir string, tm *trustedmetadata.TrustedMetadata) error {
	for nextVer := tm.Root.Signed.Version + 1; ; nextVer++ {
		nextPath := filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.root.json", nextVer))
		raw, err := os.ReadFile(nextPath) //nolint:gosec // G703: nextVer is a formatted int64 inside repo metadata dir
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read root version %d: %w", nextVer, err)
		}
		if _, err := tm.UpdateRoot(raw); err != nil {
			return fmt.Errorf("verify root version %d: %w", nextVer, err)
		}
	}
}

func verifyOnlineAndTargets(repoDir string, tm *trustedmetadata.TrustedMetadata) error {
	if err := verifyTimestampFile(repoDir, tm); err != nil {
		return err
	}
	if err := verifySnapshotFile(repoDir, tm); err != nil {
		return err
	}
	return verifyTargetsFile(repoDir, tm)
}

func verifyTimestampFile(repoDir string, tm *trustedmetadata.TrustedMetadata) error {
	tsBytes, err := os.ReadFile(filepath.Join(metadataDir(repoDir), "timestamp.json"))
	if err != nil {
		return fmt.Errorf("read timestamp.json: %w", err)
	}
	if _, err := tm.UpdateTimestamp(tsBytes); err != nil {
		return classifyTUFError("timestamp", err)
	}
	return nil
}

func verifySnapshotFile(repoDir string, tm *trustedmetadata.TrustedMetadata) error {
	snapMeta := tm.Timestamp.Signed.Meta["snapshot.json"]
	snapFile := filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.snapshot.json", snapMeta.Version))
	snapBytes, err := os.ReadFile(snapFile)
	if err != nil {
		return fmt.Errorf("read snapshot v%d: %w", snapMeta.Version, err)
	}
	if _, err := tm.UpdateSnapshot(snapBytes, false); err != nil {
		return classifyTUFError("snapshot", err)
	}
	return nil
}

func verifyTargetsFile(repoDir string, tm *trustedmetadata.TrustedMetadata) error {
	targetsMeta := tm.Snapshot.Signed.Meta["targets.json"]
	targetsFile := filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.targets.json", targetsMeta.Version))
	targetsBytes, err := os.ReadFile(targetsFile)
	if err != nil {
		return fmt.Errorf("read targets v%d: %w", targetsMeta.Version, err)
	}
	if _, err := tm.UpdateTargets(targetsBytes); err != nil {
		return classifyTUFError("targets", err)
	}
	return nil
}

func classifyTUFError(role string, err error) error {
	var expErr *metadata.ErrExpiredMetadata
	if errors.As(err, &expErr) {
		return fmt.Errorf("%w: %s: %w", ErrStaleMetadata, role, err)
	}
	return fmt.Errorf("verify %s: %w", role, err)
}

func verifyRevocationsIfPresent(repoDir string, root *metadata.RootType, now time.Time) (*release.RevocationList, error) {
	env, ok, err := loadRevocationsIfPresent(repoDir)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	if err := VerifyRevocationEnvelope(env, root, now); err != nil {
		return nil, err
	}
	rl := env.Signed
	return &rl, nil
}

func verifyHoldsIfPresent(repoDir string, root *metadata.RootType, now time.Time) ([]Hold, error) {
	entries, err := os.ReadDir(holdsDir(repoDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read holds directory: %w", err)
	}
	return collectActiveHolds(holdsDir(repoDir), entries, root, now)
}

func collectActiveHolds(dir string, entries []os.DirEntry, root *metadata.RootType, now time.Time) ([]Hold, error) {
	var active []Hold
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		h, isActive, err := verifyHoldFile(filepath.Join(dir, entry.Name()), root, now)
		if err != nil {
			return nil, fmt.Errorf("hold %s: %w", entry.Name(), err)
		}
		if isActive {
			active = append(active, h)
		}
	}
	return active, nil
}

func verifyHoldFile(path string, root *metadata.RootType, now time.Time) (Hold, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Hold{}, false, err
	}
	env, err := ParseHoldEnvelope(raw)
	if err != nil {
		return Hold{}, false, err
	}
	if err := VerifyHoldEnvelope(env, root); err != nil {
		return Hold{}, false, err
	}
	return env.Signed, env.Signed.IsActive(now), nil
}

func verifyAllTargets(
	repoDir string,
	tm *trustedmetadata.TrustedMetadata,
	sigsumCfg SigsumRootConfig,
	minSeq int64,
	revList *release.RevocationList,
	activeHolds []Hold,
) ([]VerifiedRelease, error) {
	targets := tm.Targets[metadata.TARGETS].Signed.Targets
	paths := make([]string, 0, len(targets))
	for p := range targets {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	out := make([]VerifiedRelease, 0, len(paths))
	for _, path := range paths {
		vr, err := verifySingleTarget(repoDir, path, targets[path], sigsumCfg, minSeq, revList, activeHolds)
		if err != nil {
			return nil, err
		}
		out = append(out, vr)
	}
	return out, nil
}

func verifySingleTarget(
	repoDir, path string,
	tf *metadata.TargetFiles,
	sigsumCfg SigsumRootConfig,
	minSeq int64,
	revList *release.RevocationList,
	activeHolds []Hold,
) (VerifiedRelease, error) {
	target, manifest, rawManifest, err := unwrapAndCheckTarget(repoDir, path, tf, minSeq)
	if err != nil {
		return VerifiedRelease{}, err
	}
	if err := verifyTargetSigsumProof(repoDir, target, rawManifest, sigsumCfg); err != nil {
		return VerifiedRelease{}, fmt.Errorf("target %s: %w", path, err)
	}
	digest := target.Digest()
	return VerifiedRelease{
		Path:       path,
		Digest:     digest,
		Manifest:   manifest,
		ProofPath:  target.Custom.SigsumProof,
		Revoked:    revList != nil && revList.IsRevoked(digest),
		ActiveHold: findActiveHold(activeHolds, digest),
	}, nil
}

func unwrapAndCheckTarget(repoDir, path string, tf *metadata.TargetFiles, minSeq int64) (release.Target, release.Manifest, []byte, error) {
	target, err := fromMetadataTargetFiles(path, tf)
	if err != nil {
		return release.Target{}, release.Manifest{}, nil, fmt.Errorf("target %s: %w", path, err)
	}
	rawManifest, err := readAndCheckConsistentTarget(repoDir, target)
	if err != nil {
		return release.Target{}, release.Manifest{}, nil, fmt.Errorf("target %s: %w", path, err)
	}
	manifest, err := target.Unwrap(rawManifest)
	if err != nil {
		return release.Target{}, release.Manifest{}, nil, fmt.Errorf("target %s: %w", path, err)
	}
	if minSeq > 0 && manifest.Sequence < minSeq {
		return release.Target{}, release.Manifest{}, nil, fmt.Errorf("%w: target %s sequence %d is below minimum %d", ErrSequenceRegression, path, manifest.Sequence, minSeq)
	}
	return target, manifest, rawManifest, nil
}

func findActiveHold(holds []Hold, digest release.Digest) *Hold {
	for i := range holds {
		if holds[i].Digest == digest {
			h := holds[i]
			return &h
		}
	}
	return nil
}

func fromMetadataTargetFiles(path string, tf *metadata.TargetFiles) (release.Target, error) {
	if tf == nil || tf.Custom == nil {
		return release.Target{}, release.ErrInvalidTarget
	}
	custom, err := release.ParseTargetCustom(*tf.Custom)
	if err != nil {
		return release.Target{}, err
	}
	hashes := make(map[string]string, len(tf.Hashes))
	for alg, raw := range tf.Hashes {
		hashes[alg] = hex.EncodeToString(raw)
	}
	target := release.Target{
		Path:   path,
		Length: tf.Length,
		Hashes: hashes,
		Custom: custom,
	}
	if err := target.Validate(); err != nil {
		return release.Target{}, err
	}
	return target, nil
}

func readAndCheckConsistentTarget(repoDir string, target release.Target) ([]byte, error) {
	plainPath := filepath.Join(targetsDir(repoDir), filepath.FromSlash(target.Path))
	raw, err := os.ReadFile(plainPath)
	if err != nil {
		return nil, fmt.Errorf("read target: %w", err)
	}
	hashedPath := filepath.Join(targetsDir(repoDir), filepath.FromSlash(consistentTargetPath(target.Path, target.Hashes[release.HashSHA256])))
	hashedRaw, err := os.ReadFile(hashedPath)
	if err != nil {
		return nil, fmt.Errorf("read consistent-snapshot target: %w", err)
	}
	if !bytes.Equal(raw, hashedRaw) {
		return nil, errors.New("consistent-snapshot target copy differs from plain target")
	}
	return raw, nil
}

func verifyTargetSigsumProof(repoDir string, target release.Target, rawManifest []byte, sigsumCfg SigsumRootConfig) error {
	if target.Custom.SigsumProof == "" {
		return ErrMissingSigsumProof
	}
	proofFile := filepath.Join(targetsDir(repoDir), filepath.FromSlash(target.Custom.SigsumProof))
	rawProof, err := os.ReadFile(proofFile)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrMissingSigsumProof, target.Custom.SigsumProof)
	}
	if err != nil {
		return fmt.Errorf("read sigsum proof %s: %w", target.Custom.SigsumProof, err)
	}
	return VerifySigsumProof(rawManifest, rawProof, sigsumCfg)
}
