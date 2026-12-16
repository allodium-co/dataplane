package releasecli

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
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
	Path          string
	Digest        release.Digest
	Manifest      release.Manifest
	ProofPath     string
	SigsumWarning string
	Revoked       bool
	ActiveHold    *Hold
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
	tm, err := loadRootChainWithoutReturningKeys(opts.RepoDir, opts.PinnedRootPath, now)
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
	revList, err := verifyRevocations(opts.RepoDir, &tm.Root.Signed, now)
	if err != nil {
		return VerifyResult{}, err
	}
	activeHolds, err := verifyHoldsAndIndex(opts.RepoDir, tm, now)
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
	if snapMeta == nil {
		return errors.New("timestamp metadata missing snapshot.json entry")
	}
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
	if targetsMeta == nil {
		return errors.New("snapshot metadata missing targets.json entry")
	}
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

func verifyRevocations(repoDir string, root *metadata.RootType, now time.Time) (*release.RevocationList, error) {
	env, ok, err := loadRevocationsIfPresent(repoDir)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: revocations.json is missing", ErrInvalidRevocation)
	}
	if err := VerifyRevocationEnvelope(env, root, now); err != nil {
		return nil, err
	}
	rl := env.Signed
	return &rl, nil
}

func verifyHoldsAndIndex(repoDir string, tm *trustedmetadata.TrustedMetadata, now time.Time) ([]Hold, error) {
	idx, err := verifyHoldsIndexFile(repoDir, &tm.Snapshot.Signed)
	if err != nil {
		return nil, err
	}
	activeEntries, err := collectActiveHoldEntries(repoDir, &tm.Root.Signed, now)
	if err != nil {
		return nil, err
	}
	if err := matchHoldsIndex(idx, activeEntries); err != nil {
		return nil, err
	}
	return extractVerifiedHolds(activeEntries), nil
}

func verifyHoldsIndexFile(repoDir string, snap *metadata.SnapshotType) (HoldsIndex, error) {
	meta, wantHash, err := extractHoldsIndexMeta(snap)
	if err != nil {
		return HoldsIndex{}, err
	}
	raw, err := readAndVerifyHoldsIndexBytes(repoDir, meta, wantHash)
	if err != nil {
		return HoldsIndex{}, err
	}
	return ParseHoldsIndex(raw)
}

func extractHoldsIndexMeta(snap *metadata.SnapshotType) (*metadata.MetaFiles, []byte, error) {
	meta := snap.Meta[HoldsIndexMetaKey]
	if meta == nil {
		return nil, nil, fmt.Errorf("%w: snapshot metadata missing %s entry", ErrInvalidHoldsIndex, HoldsIndexMetaKey)
	}
	if meta.Version != snap.Version {
		return nil, nil, fmt.Errorf("%w: %s version %d does not match snapshot version %d", ErrInvalidHoldsIndex, HoldsIndexMetaKey, meta.Version, snap.Version)
	}
	if meta.Length <= 0 {
		return nil, nil, fmt.Errorf("%w: %s length must be positive, got %d", ErrInvalidHoldsIndex, HoldsIndexMetaKey, meta.Length)
	}
	wantHash := meta.Hashes["sha256"]
	if len(wantHash) != sha256.Size {
		return nil, nil, fmt.Errorf("%w: %s missing valid sha256 hash", ErrInvalidHoldsIndex, HoldsIndexMetaKey)
	}
	return meta, wantHash, nil
}

func readAndVerifyHoldsIndexBytes(repoDir string, meta *metadata.MetaFiles, wantHash []byte) ([]byte, error) {
	path := holdsIndexPath(repoDir, meta.Version)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %w", ErrInvalidHoldsIndex, filepath.Base(path), err)
	}
	if int64(len(raw)) != meta.Length {
		return nil, fmt.Errorf("%w: %s length mismatch: got %d, want %d", ErrInvalidHoldsIndex, filepath.Base(path), len(raw), meta.Length)
	}
	sum := sha256.Sum256(raw)
	if !bytes.Equal(sum[:], wantHash) {
		return nil, fmt.Errorf("%w: %s sha256 mismatch", ErrInvalidHoldsIndex, filepath.Base(path))
	}
	return raw, nil
}

func extractVerifiedHolds(entries []verifiedHoldEntry) []Hold {
	if len(entries) == 0 {
		return nil
	}
	out := make([]Hold, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry.hold)
	}
	return out
}

func collectActiveHoldEntries(repoDir string, root *metadata.RootType, now time.Time) ([]verifiedHoldEntry, error) {
	entries, err := os.ReadDir(holdsDir(repoDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read holds directory: %w", err)
	}
	return collectActiveHoldsFromDir(holdsDir(repoDir), entries, root, now)
}

func collectActiveHoldsFromDir(dir string, entries []os.DirEntry, root *metadata.RootType, now time.Time) ([]verifiedHoldEntry, error) {
	var active []verifiedHoldEntry
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		verified, isActive, err := verifyHoldFile(filepath.Join(dir, entry.Name()), root, now)
		if err != nil {
			return nil, fmt.Errorf("hold %s: %w", entry.Name(), err)
		}
		if isActive {
			active = append(active, verified)
		}
	}
	return active, nil
}

func verifyHoldFile(path string, root *metadata.RootType, now time.Time) (verifiedHoldEntry, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return verifiedHoldEntry{}, false, err
	}
	env, err := ParseHoldEnvelope(raw)
	if err != nil {
		return verifiedHoldEntry{}, false, err
	}
	wantName := env.Signed.Digest.Hex() + ".json"
	if filepath.Base(path) != wantName {
		return verifiedHoldEntry{}, false, fmt.Errorf("%w: hold filename %q does not match digest filename %q", ErrInvalidHold, filepath.Base(path), wantName)
	}
	if err := VerifyHoldEnvelope(env, root); err != nil {
		return verifiedHoldEntry{}, false, err
	}
	return verifiedHoldEntry{
		hold:   env.Signed,
		rawSum: release.DigestBytes(raw),
	}, env.Signed.IsActive(now), nil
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
	paths := sortedTargetPaths(targets)

	out := make([]VerifiedRelease, 0, len(paths))
	for _, path := range paths {
		vr, err := verifySingleTarget(repoDir, path, targets[path], sigsumCfg, revList, activeHolds)
		if err != nil {
			return nil, err
		}
		out = append(out, vr)
	}
	if err := checkMinSequenceFloor(out, minSeq); err != nil {
		return nil, err
	}
	if err := checkCommittedSecurityReleases(out); err != nil {
		return nil, err
	}
	return out, nil
}

func sortedTargetPaths(targets map[string]*metadata.TargetFiles) []string {
	paths := make([]string, 0, len(targets))
	for p := range targets {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	return paths
}

type channelMinorKey struct {
	channel release.Channel
	major   int
	minor   int
}

type orderedVerifiedRelease struct {
	release VerifiedRelease
	ver     releasetrust.SemVer
}

func checkCommittedSecurityReleases(releases []VerifiedRelease) error {
	ordered, err := sortVerifiedReleases(releases)
	if err != nil {
		return err
	}
	prevByLine := make(map[channelMinorKey]release.Manifest)
	for _, item := range ordered {
		key := channelMinorKey{
			channel: item.release.Manifest.Channel,
			major:   item.ver.Major,
			minor:   item.ver.Minor,
		}
		if err := checkSecurityAgainstLinePrev(item.release, prevByLine, key); err != nil {
			return err
		}
		prevByLine[key] = item.release.Manifest
	}
	return nil
}

func sortVerifiedReleases(releases []VerifiedRelease) ([]orderedVerifiedRelease, error) {
	ordered := make([]orderedVerifiedRelease, 0, len(releases))
	for _, r := range releases {
		ver, err := releasetrust.ParseSemVer(r.Manifest.Version)
		if err != nil {
			return nil, fmt.Errorf("target %s: %w", r.Path, err)
		}
		ordered = append(ordered, orderedVerifiedRelease{release: r, ver: ver})
	}
	slices.SortFunc(ordered, compareOrderedReleases)
	return ordered, nil
}

func compareOrderedReleases(a, b orderedVerifiedRelease) int {
	if c := cmp.Compare(a.release.Manifest.Sequence, b.release.Manifest.Sequence); c != 0 {
		return c
	}
	return releasetrust.CompareSemVer(a.ver, b.ver)
}

func checkSecurityAgainstLinePrev(r VerifiedRelease, prevByLine map[channelMinorKey]release.Manifest, key channelMinorKey) error {
	if r.Manifest.Kind != release.KindSecurity {
		return nil
	}
	prev, ok := prevByLine[key]
	if !ok {
		return nil
	}
	if err := r.Manifest.CheckSecurityAgainst(prev); err != nil {
		return fmt.Errorf("target %s: %w", r.Path, err)
	}
	return nil
}

func checkMinSequenceFloor(releases []VerifiedRelease, minSeq int64) error {
	if minSeq <= 0 {
		return nil
	}
	var maxSeq int64
	for _, r := range releases {
		if r.Manifest.Sequence > maxSeq {
			maxSeq = r.Manifest.Sequence
		}
	}
	if maxSeq < minSeq {
		return fmt.Errorf("%w: highest release sequence %d is below minimum %d", ErrSequenceRegression, maxSeq, minSeq)
	}
	return nil
}

func verifySingleTarget(
	repoDir, path string,
	tf *metadata.TargetFiles,
	sigsumCfg SigsumRootConfig,
	revList *release.RevocationList,
	activeHolds []Hold,
) (VerifiedRelease, error) {
	target, manifest, rawManifest, err := unwrapTargetFromRepo(repoDir, path, tf)
	if err != nil {
		return VerifiedRelease{}, err
	}
	sigsumWarning, err := verifyTargetSigsumProofWithMode(repoDir, target, rawManifest, sigsumCfg)
	if err != nil {
		return VerifiedRelease{}, fmt.Errorf("target %s: %w", path, err)
	}
	digest := target.Digest()
	return VerifiedRelease{
		Path:          path,
		Digest:        digest,
		Manifest:      manifest,
		ProofPath:     target.Custom.SigsumProof,
		SigsumWarning: sigsumWarning,
		Revoked:       revList != nil && revList.IsRevoked(digest),
		ActiveHold:    findActiveHold(activeHolds, digest),
	}, nil
}

func unwrapTargetFromRepo(repoDir, path string, tf *metadata.TargetFiles) (release.Target, release.Manifest, []byte, error) {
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

func verifyTargetSigsumProofWithMode(repoDir string, target release.Target, rawManifest []byte, sigsumCfg SigsumRootConfig) (string, error) {
	err := verifyTargetSigsumProof(repoDir, target, rawManifest, sigsumCfg)
	if err == nil {
		return "", nil
	}
	if sigsumCfg.Mode == releasetrust.LogProofWarn {
		return err.Error(), nil
	}
	return "", err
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
