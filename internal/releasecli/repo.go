package releasecli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	sigsumcrypto "sigsum.org/sigsum-go/pkg/crypto"
)

const (
	DefaultRootExpiryDays       = 365
	DefaultTargetsExpiryDays    = 180
	DefaultSnapshotExpiryDays   = 30
	DefaultTimestampExpiryDays  = 7
	DefaultRevocationExpiryDays = 30
	DefaultHoldExpiryDays       = 7
)

type RootInitOptions struct {
	RepoDir            string
	RootKeys           []*metadata.Key
	RootThreshold      int
	TargetsKeys        []*metadata.Key
	TargetsThreshold   int
	SnapshotKeys       []*metadata.Key
	SnapshotThreshold  int
	TimestampKeys      []*metadata.Key
	TimestampThreshold int
	ExpiresDays        int
	Sigsum             *SigsumRootConfig
	Environment        releasetrust.RootEnvironment
	Signers            []Signer
	Now                time.Time
}

type RootInitResult struct {
	Version    int64
	Path       string
	SHA256     string
	Signatures int
	Threshold  int
	Warnings   []string
}

type RootRotateOptions struct {
	RepoDir     string
	AddKeys     map[string][]*metadata.Key
	RemoveKeys  map[string][]string
	Thresholds  map[string]int
	ExpiresDays int
	SigsumMode  releasetrust.LogProofMode
	Sigsum      *SigsumRootConfig
	Environment releasetrust.RootEnvironment
	Signers     []Signer
	Now         time.Time
}

type RevokeReleaseOptions struct {
	RepoDir                string
	Digest                 release.Digest
	Version                string
	Sequence               int64
	MinReplacementSequence int64
	Reason                 string
	AllowStranded          bool
	ExpiresDays            int
	Signers                []Signer
	Now                    time.Time
}

type RevokeReleaseResult struct {
	Version    int64
	Path       string
	Signatures int
	Threshold  int
	Stranded   StrandedReleases
}

type AddReleaseOptions struct {
	RepoDir      string
	RawManifest  []byte
	SigsumSubmit SigsumSubmitter
	SigsumSigner sigsumcrypto.Signer
	SigsumDomain string
	SigsumPolicy string
	ExpiresDays  int
	Signers      []Signer
	Now          time.Time
}

type AddReleaseResult struct {
	TargetPath     string
	ProofPath      string
	ManifestDigest release.Digest
	Version        string
	Sequence       int64
	TargetsVersion int64
	Signatures     int
	Threshold      int
}

type SignRoleOptions struct {
	RepoDir     string
	Role        string
	Signer      Signer
	ExpiresDays int
	Now         time.Time
}

type SignRoleResult struct {
	Role       string
	Version    int64
	Path       string
	KeyID      string
	Signatures int
	Threshold  int
}

type HoldOptions struct {
	RepoDir     string
	Digest      release.Digest
	Reason      string
	Signer      Signer
	ExpiresDays int
	Now         time.Time
}

type HoldResult struct {
	Path    string
	Digest  release.Digest
	KeyID   string
	Expires string
}

func InitRoot(opts RootInitOptions) (RootInitResult, error) {
	if err := requireUninitialized(opts.RepoDir); err != nil {
		return RootInitResult{}, err
	}
	if err := validateInitThresholds(opts); err != nil {
		return RootInitResult{}, err
	}
	root, err := buildInitialRoot(opts)
	if err != nil {
		return RootInitResult{}, err
	}
	res, err := signAndWriteRoot(opts.RepoDir, root, nil, opts.Signers)
	if err != nil {
		return RootInitResult{}, err
	}
	if err := ensureRepoDirs(opts.RepoDir); err != nil {
		return RootInitResult{}, err
	}
	if err := writeInitialRevocations(opts.RepoDir, &root.Signed, opts.Signers, resolveNow(opts.Now)); err != nil {
		return RootInitResult{}, err
	}
	return res, nil
}

func requireUninitialized(repoDir string) error {
	entries, err := os.ReadDir(metadataDir(repoDir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == "root.json" || strings.HasSuffix(entry.Name(), ".root.json") {
			return fmt.Errorf("%w: found %s", ErrRepositoryInitialized, filepath.Join(metadataDir(repoDir), entry.Name()))
		}
	}
	return requireNoRevocations(repoDir)
}

func requireNoRevocations(repoDir string) error {
	_, err := os.Lstat(revocationsPath(repoDir))
	if err == nil {
		return fmt.Errorf("%w: found %s", ErrRepositoryInitialized, revocationsPath(repoDir))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeInitialRevocations(repoDir string, root *metadata.RootType, signers []Signer, now time.Time) error {
	rl := release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: 1,
		Expires: now.AddDate(0, 0, DefaultRevocationExpiryDays).Format(time.RFC3339),
		Revoked: []release.Revocation{},
	}
	_, err := signAndWriteRevocations(repoDir, rl, selfDescribedRoot(root), signers)
	return err
}

func buildInitialRoot(opts RootInitOptions) (*metadata.Metadata[metadata.RootType], error) {
	now := resolveNow(opts.Now)
	expires := now.AddDate(0, 0, defaultPositive(opts.ExpiresDays, DefaultRootExpiryDays))
	root := metadata.Root(expires)
	root.Signed.ConsistentSnapshot = true
	root.Signed.Version = 1
	if err := populateInitialRootRoles(root.Signed, opts); err != nil {
		return nil, err
	}
	if err := validateRootRoles(root.Signed); err != nil {
		return nil, err
	}
	if err := checkDistinctRoleKeys(root.Signed); err != nil {
		return nil, err
	}
	if err := applyInitialEnvironment(&root.Signed, opts.Environment); err != nil {
		return nil, err
	}
	if opts.Sigsum != nil {
		if err := SetRootSigsumConfig(&root.Signed, *opts.Sigsum); err != nil {
			return nil, err
		}
	}
	return root, nil
}

func populateInitialRootRoles(root metadata.RootType, opts RootInitOptions) error {
	specs := []struct {
		role      string
		keys      []*metadata.Key
		threshold int
	}{
		{metadata.ROOT, opts.RootKeys, opts.RootThreshold},
		{metadata.TARGETS, opts.TargetsKeys, opts.TargetsThreshold},
		{metadata.SNAPSHOT, opts.SnapshotKeys, opts.SnapshotThreshold},
		{metadata.TIMESTAMP, opts.TimestampKeys, opts.TimestampThreshold},
	}
	for _, s := range specs {
		if err := addRoleKeys(root, s.role, s.keys, s.threshold); err != nil {
			return err
		}
	}
	return nil
}

func signAndWriteRoot(repoDir string, cur, prev *metadata.Metadata[metadata.RootType], signers []Signer) (RootInitResult, error) {
	for _, s := range signers {
		if err := signRootWith(cur, prev, s); err != nil {
			return RootInitResult{}, err
		}
	}
	path, digest, err := writeVersionedMetadata(repoDir, metadata.ROOT, cur.Signed.Version, cur)
	if err != nil {
		return RootInitResult{}, err
	}
	return RootInitResult{
		Version:    cur.Signed.Version,
		Path:       path,
		SHA256:     digest,
		Signatures: len(cur.Signatures),
		Threshold:  cur.Signed.Roles[metadata.ROOT].Threshold,
	}, nil
}

func RotateRoot(opts RootRotateOptions) (RootInitResult, error) {
	prev, err := loadLatestRoot(opts.RepoDir)
	if err != nil {
		return RootInitResult{}, err
	}
	next, err := prepareRotatedRoot(prev, opts)
	if err != nil {
		return RootInitResult{}, err
	}
	if err := refuseReturningKeysInRoot(opts.RepoDir, next); err != nil {
		return RootInitResult{}, err
	}
	warnings, err := droppedKeyWarnings(&prev.Signed, &next.Signed)
	if err != nil {
		return RootInitResult{}, err
	}
	res, err := signAndWriteRoot(opts.RepoDir, next, prev, opts.Signers)
	if err != nil {
		return RootInitResult{}, err
	}
	res.Warnings = warnings
	return res, nil
}

func prepareRotatedRoot(prev *metadata.Metadata[metadata.RootType], opts RootRotateOptions) (*metadata.Metadata[metadata.RootType], error) {
	next, err := cloneRoot(prev)
	if err != nil {
		return nil, err
	}
	now := resolveNow(opts.Now)
	next.Signed.Version = prev.Signed.Version + 1
	next.Signed.Expires = now.AddDate(0, 0, defaultPositive(opts.ExpiresDays, DefaultRootExpiryDays))
	next.ClearSignatures()
	if err := applyRootMutations(next.Signed, opts); err != nil {
		return nil, err
	}
	if err := validateRotatedRoot(next, opts.Sigsum, opts.SigsumMode); err != nil {
		return nil, err
	}
	if err := applyRotatedEnvironment(&next.Signed, opts.Environment); err != nil {
		return nil, err
	}
	return next, nil
}

func validateRotatedRoot(next *metadata.Metadata[metadata.RootType], sigsum *SigsumRootConfig, modeOverride releasetrust.LogProofMode) error {
	if err := validateRootRoles(next.Signed); err != nil {
		return err
	}
	if err := checkDistinctRoleKeys(next.Signed); err != nil {
		return err
	}
	return applyRotatedSigsumConfig(&next.Signed, sigsum, modeOverride)
}

func applyRotatedSigsumConfig(root *metadata.RootType, sigsum *SigsumRootConfig, modeOverride releasetrust.LogProofMode) error {
	if sigsum != nil {
		merged := *sigsum
		if merged.Mode == "" {
			if existing, err := GetRootSigsumConfig(root); err == nil {
				merged.Mode = existing.Mode
			}
		}
		return SetRootSigsumConfig(root, merged)
	}
	if modeOverride == "" {
		return nil
	}
	existing, err := GetRootSigsumConfig(root)
	if err != nil && !errors.Is(err, ErrMissingSigsumPolicy) {
		return err
	}
	existing.Mode = modeOverride
	return SetRootSigsumConfig(root, existing)
}

func applyInitialEnvironment(root *metadata.RootType, env releasetrust.RootEnvironment) error {
	if env == "" {
		env = releasetrust.RootEnvironmentProduction
	}
	return setRootEnvironment(root, env)
}

func applyRotatedEnvironment(root *metadata.RootType, env releasetrust.RootEnvironment) error {
	if env == "" {
		return nil
	}
	if err := checkEnvironmentNotLoosened(root, env); err != nil {
		return err
	}
	return setRootEnvironment(root, env)
}

func checkEnvironmentNotLoosened(prev *metadata.RootType, next releasetrust.RootEnvironment) error {
	if !releasetrust.HasRootEnvironmentMarker(prev) {
		return nil
	}
	if current := releasetrust.RootEnvironmentOf(prev); next.LooserThan(current) {
		return fmt.Errorf("%w: refusing to change a %s root to %s", ErrEnvironmentLoosened, current, next)
	}
	return nil
}

func setRootEnvironment(root *metadata.RootType, env releasetrust.RootEnvironment) error {
	known, err := releasetrust.ParseRootEnvironment(string(env))
	if err != nil {
		return err
	}
	if root.UnrecognizedFields == nil {
		root.UnrecognizedFields = make(map[string]any)
	}
	root.UnrecognizedFields[releasetrust.RootEnvironmentExtensionKey] = string(known)
	return nil
}

func RefreshRevocations(repoDir string, expiresDays int, signers []Signer, now time.Time) (RevokeReleaseResult, error) {
	root, err := loadSigningRoot(repoDir)
	if err != nil {
		return RevokeReleaseResult{}, err
	}
	prev, hasPrev, err := loadRevocationsIfPresent(repoDir)
	if err != nil {
		return RevokeReleaseResult{}, err
	}
	nextVersion, revoked := nextRevocationSeed(prev, hasPrev)
	if revoked == nil {
		revoked = []release.Revocation{}
	}
	now = resolveNow(now)
	rl := release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: nextVersion,
		Expires: now.AddDate(0, 0, defaultPositive(expiresDays, DefaultRevocationExpiryDays)).Format(time.RFC3339),
		Revoked: revoked,
	}
	if _, err := validateNextRevocationList(rl, prev, hasPrev); err != nil {
		return RevokeReleaseResult{}, err
	}
	return signAndWriteRevocations(repoDir, rl, root, signers)
}

func RevokeRelease(opts RevokeReleaseOptions) (RevokeReleaseResult, error) {
	root, err := loadSigningRoot(opts.RepoDir)
	if err != nil {
		return RevokeReleaseResult{}, err
	}
	rl, err := buildNextRevocationList(opts)
	if err != nil {
		return RevokeReleaseResult{}, err
	}
	stranded, err := checkRevocationStrands(opts, rl)
	if err != nil {
		return RevokeReleaseResult{}, err
	}
	res, err := signAndWriteRevocations(opts.RepoDir, rl, root, opts.Signers)
	res.Stranded = stranded
	return res, err
}

func buildNextRevocationList(opts RevokeReleaseOptions) (release.RevocationList, error) {
	now := resolveNow(opts.Now)
	prev, hasPrev, err := loadRevocationsIfPresent(opts.RepoDir)
	if err != nil {
		return release.RevocationList{}, err
	}
	nextVersion, revoked := nextRevocationSeed(prev, hasPrev)
	revoked = append(revoked, release.Revocation{
		Digest:                 opts.Digest,
		Version:                opts.Version,
		Sequence:               opts.Sequence,
		MinReplacementSequence: opts.MinReplacementSequence,
		Reason:                 strings.TrimSpace(opts.Reason),
		RevokedAt:              now.Format(time.RFC3339),
	})
	rl := release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: nextVersion,
		Expires: now.AddDate(0, 0, defaultPositive(opts.ExpiresDays, DefaultRevocationExpiryDays)).Format(time.RFC3339),
		Revoked: revoked,
	}
	return validateNextRevocationList(rl, prev, hasPrev)
}

func nextRevocationSeed(prev RevocationEnvelope, hasPrev bool) (int64, []release.Revocation) {
	if !hasPrev {
		return 1, nil
	}
	revoked := make([]release.Revocation, len(prev.Signed.Revoked))
	copy(revoked, prev.Signed.Revoked)
	return prev.Signed.Version + 1, revoked
}

func validateNextRevocationList(rl release.RevocationList, prev RevocationEnvelope, hasPrev bool) (release.RevocationList, error) {
	if err := rl.Validate(); err != nil {
		return release.RevocationList{}, err
	}
	if hasPrev {
		if err := rl.CheckUpdate(prev.Signed); err != nil {
			return release.RevocationList{}, err
		}
	}
	return rl, nil
}

func signAndWriteRevocations(repoDir string, rl release.RevocationList, root signingRoot, signers []Signer) (RevokeReleaseResult, error) {
	env := RevocationEnvelope{Signed: rl}
	for _, s := range signers {
		if err := signRevocationWith(&env, root, s); err != nil {
			return RevokeReleaseResult{}, err
		}
	}
	path := revocationsPath(repoDir)
	if err := writeJSONPretty(path, env); err != nil {
		return RevokeReleaseResult{}, err
	}
	return RevokeReleaseResult{
		Version:    rl.Version,
		Path:       path,
		Signatures: len(env.Signatures),
		Threshold:  root.Roles[metadata.ROOT].Threshold,
	}, nil
}

func AddRelease(ctx context.Context, opts AddReleaseOptions) (AddReleaseResult, error) {
	root, err := loadSigningRoot(opts.RepoDir)
	if err != nil {
		return AddReleaseResult{}, err
	}
	if err := validateTargetSigners(root, opts.Signers); err != nil {
		return AddReleaseResult{}, err
	}
	target, manifest, targets, err := prepareReleaseTargets(ctx, root.RootType, opts)
	if err != nil {
		return AddReleaseResult{}, err
	}
	return finalizeAndWriteTargets(opts.RepoDir, root, targets, target, manifest, opts.Signers)
}

func validateTargetSigners(root signingRoot, signers []Signer) error {
	for _, s := range signers {
		if err := checkKeyAuthorized(root, metadata.TARGETS, s); err != nil {
			return err
		}
	}
	return nil
}

func prepareReleaseTargets(ctx context.Context, root *metadata.RootType, opts AddReleaseOptions) (release.Target, release.Manifest, *metadata.Metadata[metadata.TargetsType], error) {
	target, manifest, err := wrapAndValidateRelease(opts.RawManifest)
	if err != nil {
		return release.Target{}, release.Manifest{}, nil, err
	}
	targets, err := loadOrInitTargets(opts.RepoDir, resolveNow(opts.Now), opts.ExpiresDays)
	if err != nil {
		return release.Target{}, release.Manifest{}, nil, err
	}
	if err := checkReleaseMonotonicity(targets, target); err != nil {
		return release.Target{}, release.Manifest{}, nil, err
	}
	if err := checkReleaseHasPath(opts.RepoDir, targets.Signed.Targets, target.Digest(), manifest); err != nil {
		return release.Target{}, release.Manifest{}, nil, err
	}
	proofBytes, proofPath, err := maybeSubmitSigsumProof(ctx, root, opts, target)
	if err != nil {
		return release.Target{}, release.Manifest{}, nil, err
	}
	target.Custom.SigsumProof = proofPath
	if err := storeReleaseTarget(opts.RepoDir, target, opts.RawManifest, proofPath, proofBytes); err != nil {
		return release.Target{}, release.Manifest{}, nil, err
	}
	return target, manifest, targets, nil
}

func maybeSubmitSigsumProof(ctx context.Context, root *metadata.RootType, opts AddReleaseOptions, target release.Target) ([]byte, string, error) {
	rootCfg, err := GetRootSigsumConfig(root)
	if err != nil {
		return nil, "", err
	}
	if rootCfg.Mode == releasetrust.LogProofWarn && opts.SigsumSigner == nil {
		return nil, "", nil
	}
	return submitAndEncodeSigsumProof(ctx, rootCfg, opts, target)
}

func storeReleaseTarget(repoDir string, target release.Target, rawManifest []byte, proofPath string, proofBytes []byte) error {
	if err := target.Validate(); err != nil {
		return err
	}
	return writeReleaseArtifacts(repoDir, target, rawManifest, proofPath, proofBytes)
}

func finalizeAndWriteTargets(repoDir string, root signingRoot, targets *metadata.Metadata[metadata.TargetsType], target release.Target, manifest release.Manifest, signers []Signer) (AddReleaseResult, error) {
	tufTarget, err := toMetadataTargetFiles(target)
	if err != nil {
		return AddReleaseResult{}, err
	}
	targets.Signed.Targets[target.Path] = tufTarget
	targets.ClearSignatures()
	for _, s := range signers {
		if err := signTargetsWith(targets, root, s); err != nil {
			return AddReleaseResult{}, err
		}
	}
	if _, _, err := writeVersionedMetadata(repoDir, metadata.TARGETS, targets.Signed.Version, targets); err != nil {
		return AddReleaseResult{}, err
	}
	return AddReleaseResult{
		TargetPath:     target.Path,
		ProofPath:      target.Custom.SigsumProof,
		ManifestDigest: target.Digest(),
		Version:        manifest.Version,
		Sequence:       manifest.Sequence,
		TargetsVersion: targets.Signed.Version,
		Signatures:     len(targets.Signatures),
		Threshold:      root.Roles[metadata.TARGETS].Threshold,
	}, nil
}

func SignRole(opts SignRoleOptions) (SignRoleResult, error) {
	if opts.Signer == nil {
		return SignRoleResult{}, errors.New("signer is required")
	}
	switch opts.Role {
	case metadata.ROOT:
		return signRootRole(opts)
	case metadata.TARGETS:
		return signTargetsRole(opts)
	case metadata.SNAPSHOT:
		return signSnapshotRole(opts)
	case metadata.TIMESTAMP:
		return signTimestampRole(opts)
	case "revocations":
		return signRevocationsRole(opts)
	default:
		return SignRoleResult{}, fmt.Errorf("unsupported role %q (use root, targets, snapshot, timestamp, or revocations)", opts.Role)
	}
}

func SignHold(opts HoldOptions) (HoldResult, error) {
	if opts.Signer == nil {
		return HoldResult{}, errors.New("signer is required")
	}
	keyID, err := authorizeHoldSigner(opts.RepoDir, opts.Signer)
	if err != nil {
		return HoldResult{}, err
	}
	h, err := buildValidatedHold(opts)
	if err != nil {
		return HoldResult{}, err
	}
	return writeSignedHold(opts.RepoDir, h, keyID, opts.Signer)
}

func authorizeHoldSigner(repoDir string, s Signer) (string, error) {
	root, err := loadSigningRoot(repoDir)
	if err != nil {
		return "", err
	}
	return authorizeSigner(root, s, holdAllowedKeyIDs(root.RootType), "is neither a root nor targets key")
}

func buildValidatedHold(opts HoldOptions) (Hold, error) {
	now := resolveNow(opts.Now)
	expires := now.AddDate(0, 0, defaultPositive(opts.ExpiresDays, DefaultHoldExpiryDays)).Format(time.RFC3339)
	h := Hold{
		Schema:   CurrentHoldSchemaVersion,
		Digest:   opts.Digest,
		Reason:   strings.TrimSpace(opts.Reason),
		IssuedAt: now.Format(time.RFC3339),
		Expires:  expires,
	}
	if err := h.Validate(); err != nil {
		return Hold{}, err
	}
	return h, nil
}

func writeSignedHold(repoDir string, h Hold, keyID string, s Signer) (HoldResult, error) {
	sig, err := SignCanonical(h, s)
	if err != nil {
		return HoldResult{}, err
	}
	env := HoldEnvelope{Signed: h, Signatures: []metadata.Signature{sig}}
	path := holdFilePath(repoDir, h.Digest)
	if err := writeJSONPretty(path, env); err != nil {
		return HoldResult{}, err
	}
	return HoldResult{
		Path:    path,
		Digest:  h.Digest,
		KeyID:   keyID,
		Expires: h.Expires,
	}, nil
}

func signRootRole(opts SignRoleOptions) (SignRoleResult, error) {
	cur, err := loadLatestRoot(opts.RepoDir)
	if err != nil {
		return SignRoleResult{}, err
	}
	var prev *metadata.Metadata[metadata.RootType]
	if cur.Signed.Version > 1 {
		prev, err = loadRootVersion(opts.RepoDir, cur.Signed.Version-1)
		if err != nil {
			return SignRoleResult{}, err
		}
	}
	if err := refuseReturningKeysInRoot(opts.RepoDir, cur); err != nil {
		return SignRoleResult{}, err
	}
	if err := signRootWith(cur, prev, opts.Signer); err != nil {
		return SignRoleResult{}, err
	}
	path, _, err := writeVersionedMetadata(opts.RepoDir, metadata.ROOT, cur.Signed.Version, cur)
	if err != nil {
		return SignRoleResult{}, err
	}
	keyID, _ := opts.Signer.KeyID()
	return SignRoleResult{
		Role:       metadata.ROOT,
		Version:    cur.Signed.Version,
		Path:       path,
		KeyID:      keyID,
		Signatures: len(cur.Signatures),
		Threshold:  cur.Signed.Roles[metadata.ROOT].Threshold,
	}, nil
}

func signTargetsRole(opts SignRoleOptions) (SignRoleResult, error) {
	root, err := loadSigningRoot(opts.RepoDir)
	if err != nil {
		return SignRoleResult{}, err
	}
	targets, err := loadLatestTargets(opts.RepoDir)
	if err != nil {
		return SignRoleResult{}, err
	}
	if err := signTargetsWith(targets, root, opts.Signer); err != nil {
		return SignRoleResult{}, err
	}
	path, _, err := writeVersionedMetadata(opts.RepoDir, metadata.TARGETS, targets.Signed.Version, targets)
	if err != nil {
		return SignRoleResult{}, err
	}
	keyID, _ := opts.Signer.KeyID()
	return SignRoleResult{
		Role:       metadata.TARGETS,
		Version:    targets.Signed.Version,
		Path:       path,
		KeyID:      keyID,
		Signatures: len(targets.Signatures),
		Threshold:  root.Roles[metadata.TARGETS].Threshold,
	}, nil
}

func signSnapshotRole(opts SignRoleOptions) (SignRoleResult, error) {
	root, err := loadSigningRoot(opts.RepoDir)
	if err != nil {
		return SignRoleResult{}, err
	}
	if err := checkKeyAuthorized(root, metadata.SNAPSHOT, opts.Signer); err != nil {
		return SignRoleResult{}, err
	}
	list, err := revocationsForNextSnapshot(opts, root.RootType)
	if err != nil {
		return SignRoleResult{}, err
	}
	snap, indexBytes, err := prepareNextSnapshot(opts, root.RootType)
	if err != nil {
		return SignRoleResult{}, err
	}
	snap.Signed.Meta[RevocationsMetaKey] = metaFilesForBytes(list.version(), list.raw)
	return signAndWriteSnapshot(opts, root.RootType, snap, indexBytes, list)
}

func prepareNextSnapshot(opts SignRoleOptions, root *metadata.RootType) (*metadata.Metadata[metadata.SnapshotType], []byte, error) {
	targets, targetsBytes, err := loadLatestTargetsWithBytes(opts.RepoDir)
	if err != nil {
		return nil, nil, err
	}
	now := resolveNow(opts.Now)
	activeHolds, err := collectActiveHoldEntries(opts.RepoDir, root, now)
	if err != nil {
		return nil, nil, err
	}
	indexBytes, err := EncodeHoldsIndex(buildHoldsIndex(activeHolds))
	if err != nil {
		return nil, nil, err
	}
	return buildNextSnapshot(opts, now, targets.Signed.Version, targetsBytes, indexBytes), indexBytes, nil
}

func signAndWriteSnapshot(opts SignRoleOptions, root *metadata.RootType, snap *metadata.Metadata[metadata.SnapshotType], indexBytes []byte, list revocationsFile) (SignRoleResult, error) {
	if err := signMetadataWith(snap, opts.Signer); err != nil {
		return SignRoleResult{}, err
	}
	if err := writeRepoFile(holdsIndexPath(opts.RepoDir, snap.Signed.Version), indexBytes); err != nil {
		return SignRoleResult{}, err
	}
	if err := writeRepoFile(versionedRevocationsPath(opts.RepoDir, list.version()), list.raw); err != nil {
		return SignRoleResult{}, err
	}
	path, _, err := writeVersionedMetadata(opts.RepoDir, metadata.SNAPSHOT, snap.Signed.Version, snap)
	if err != nil {
		return SignRoleResult{}, err
	}
	keyID, _ := opts.Signer.KeyID()
	return SignRoleResult{
		Role:       metadata.SNAPSHOT,
		Version:    snap.Signed.Version,
		Path:       path,
		KeyID:      keyID,
		Signatures: len(snap.Signatures),
		Threshold:  root.Roles[metadata.SNAPSHOT].Threshold,
	}, nil
}

func buildNextSnapshot(opts SignRoleOptions, now time.Time, targetsVer int64, targetsBytes, indexBytes []byte) *metadata.Metadata[metadata.SnapshotType] {
	snap := metadata.Snapshot(now.AddDate(0, 0, defaultPositive(opts.ExpiresDays, DefaultSnapshotExpiryDays)))
	snap.Signed.Version = latestMetadataVersion(opts.RepoDir, metadata.SNAPSHOT) + 1
	snap.Signed.Meta["targets.json"] = metaFilesForBytes(targetsVer, targetsBytes)
	snap.Signed.Meta[HoldsIndexMetaKey] = metaFilesForBytes(snap.Signed.Version, indexBytes)
	return snap
}

func metaFilesForBytes(version int64, raw []byte) *metadata.MetaFiles {
	sum := sha256.Sum256(raw)
	return &metadata.MetaFiles{
		Version: version,
		Length:  int64(len(raw)),
		Hashes:  metadata.Hashes{"sha256": metadata.HexBytes(sum[:])},
	}
}

func signTimestampRole(opts SignRoleOptions) (SignRoleResult, error) {
	root, err := loadSigningRoot(opts.RepoDir)
	if err != nil {
		return SignRoleResult{}, err
	}
	if err := checkKeyAuthorized(root, metadata.TIMESTAMP, opts.Signer); err != nil {
		return SignRoleResult{}, err
	}
	snap, snapBytes, err := loadLatestSnapshotWithBytes(opts.RepoDir)
	if err != nil {
		return SignRoleResult{}, err
	}
	if err := requireLatestRevocationsCovered(opts.RepoDir, &snap.Signed); err != nil {
		return SignRoleResult{}, err
	}
	ts := buildNextTimestamp(opts, snap.Signed.Version, snapBytes)
	if err := signMetadataWith(ts, opts.Signer); err != nil {
		return SignRoleResult{}, err
	}
	path := filepath.Join(metadataDir(opts.RepoDir), "timestamp.json")
	if err := writeTimestampMetadata(path, ts); err != nil {
		return SignRoleResult{}, err
	}
	keyID, _ := opts.Signer.KeyID()
	return SignRoleResult{
		Role:       metadata.TIMESTAMP,
		Version:    ts.Signed.Version,
		Path:       path,
		KeyID:      keyID,
		Signatures: len(ts.Signatures),
		Threshold:  root.Roles[metadata.TIMESTAMP].Threshold,
	}, nil
}

func buildNextTimestamp(opts SignRoleOptions, snapVer int64, snapBytes []byte) *metadata.Metadata[metadata.TimestampType] {
	now := resolveNow(opts.Now)
	ts := metadata.Timestamp(now.AddDate(0, 0, defaultPositive(opts.ExpiresDays, DefaultTimestampExpiryDays)))
	ts.Signed.Version = latestTimestampVersion(opts.RepoDir) + 1
	sum := sha256.Sum256(snapBytes)
	ts.Signed.Meta["snapshot.json"] = &metadata.MetaFiles{
		Version: snapVer,
		Length:  int64(len(snapBytes)),
		Hashes:  metadata.Hashes{"sha256": metadata.HexBytes(sum[:])},
	}
	return ts
}

func writeTimestampMetadata(path string, ts *metadata.Metadata[metadata.TimestampType]) error {
	raw, err := ts.ToBytes(true)
	if err != nil {
		return err
	}
	return writeRepoFile(path, raw)
}

func signRevocationsRole(opts SignRoleOptions) (SignRoleResult, error) {
	root, err := loadSigningRoot(opts.RepoDir)
	if err != nil {
		return SignRoleResult{}, err
	}
	env, hasPrev, err := loadRevocationsIfPresent(opts.RepoDir)
	if err != nil {
		return SignRoleResult{}, err
	}
	if !hasPrev {
		return SignRoleResult{}, fmt.Errorf("%w: revocations.json does not exist", ErrInvalidRevocation)
	}
	if err := signRevocationWith(&env, root, opts.Signer); err != nil {
		return SignRoleResult{}, err
	}
	path := revocationsPath(opts.RepoDir)
	if err := writeJSONPretty(path, env); err != nil {
		return SignRoleResult{}, err
	}
	keyID, _ := opts.Signer.KeyID()
	return SignRoleResult{
		Role:       "revocations",
		Version:    env.Signed.Version,
		Path:       path,
		KeyID:      keyID,
		Signatures: len(env.Signatures),
		Threshold:  root.Roles[metadata.ROOT].Threshold,
	}, nil
}

func validateInitThresholds(opts RootInitOptions) error {
	checks := []struct {
		role         string
		keys         int
		threshold    int
		minThreshold int
	}{
		{metadata.ROOT, len(opts.RootKeys), opts.RootThreshold, 2},
		{metadata.TARGETS, len(opts.TargetsKeys), opts.TargetsThreshold, 2},
		{metadata.SNAPSHOT, len(opts.SnapshotKeys), opts.SnapshotThreshold, 1},
		{metadata.TIMESTAMP, len(opts.TimestampKeys), opts.TimestampThreshold, 1},
	}
	for _, c := range checks {
		if c.threshold < c.minThreshold || c.keys < c.threshold {
			return fmt.Errorf("%w: %s requires threshold >= %d and at least threshold keys (got threshold=%d keys=%d)", ErrInvalidThreshold, c.role, c.minThreshold, c.threshold, c.keys)
		}
	}
	return nil
}

func validateRootRoles(root metadata.RootType) error {
	for _, name := range metadata.TOP_LEVEL_ROLE_NAMES {
		if err := validateSingleRootRole(root.Roles[name], name); err != nil {
			return err
		}
	}
	return nil
}

func validateSingleRootRole(role *metadata.Role, name string) error {
	if role == nil {
		return fmt.Errorf("%w: missing role %s", ErrInvalidThreshold, name)
	}
	minThreshold := 1
	if name == metadata.ROOT || name == metadata.TARGETS {
		minThreshold = 2
	}
	if role.Threshold < minThreshold || len(role.KeyIDs) < role.Threshold {
		return fmt.Errorf("%w: role %s requires threshold >= %d and at least threshold keys (got threshold=%d keys=%d)", ErrInvalidThreshold, name, minThreshold, role.Threshold, len(role.KeyIDs))
	}
	return nil
}

func addRoleKeys(root metadata.RootType, role string, keys []*metadata.Key, threshold int) error {
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		id, err := k.ID()
		if err != nil {
			return fmt.Errorf("compute %s key ID: %w", role, err)
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("duplicate key %s in role %s", id, role)
		}
		seen[id] = struct{}{}
		if err := root.AddKey(k, role); err != nil {
			return fmt.Errorf("add %s key: %w", role, err)
		}
	}
	root.Roles[role].Threshold = threshold
	return nil
}

func checkDistinctRoleKeys(root metadata.RootType) error {
	seen := make(map[string]string)
	for _, roleName := range metadata.TOP_LEVEL_ROLE_NAMES {
		if err := recordRoleKeyIDs(seen, root.Roles[roleName], roleName); err != nil {
			return err
		}
	}
	return nil
}

func recordRoleKeyIDs(seen map[string]string, role *metadata.Role, roleName string) error {
	if role == nil {
		return nil
	}
	for _, id := range role.KeyIDs {
		if prev, dup := seen[id]; dup && prev != roleName && isSeparateRolePair(prev, roleName) {
			return fmt.Errorf("%w: key %s is assigned to both %s and %s", ErrKeyReuseAcrossRoles, id, prev, roleName)
		}
		seen[id] = roleName
	}
	return nil
}

func isSeparateRolePair(a, b string) bool {
	if (a == metadata.SNAPSHOT && b == metadata.TIMESTAMP) || (a == metadata.TIMESTAMP && b == metadata.SNAPSHOT) {
		return false
	}
	return true
}

func applyRootMutations(root metadata.RootType, opts RootRotateOptions) error {
	if err := applyRoleRemovals(root, opts.RemoveKeys); err != nil {
		return err
	}
	if err := applyRoleAdditions(root, opts.AddKeys); err != nil {
		return err
	}
	return applyRoleThresholds(root, opts.Thresholds)
}

func applyRoleRemovals(root metadata.RootType, removeKeys map[string][]string) error {
	for role, keyIDs := range removeKeys {
		for _, id := range keyIDs {
			if err := root.RevokeKey(id, role); err != nil {
				return fmt.Errorf("revoke key %s from %s: %w", id, role, err)
			}
		}
	}
	return nil
}

func applyRoleAdditions(root metadata.RootType, addKeys map[string][]*metadata.Key) error {
	for role, keys := range addKeys {
		for _, k := range keys {
			if err := root.AddKey(k, role); err != nil {
				return fmt.Errorf("add key to %s: %w", role, err)
			}
		}
	}
	return nil
}

func applyRoleThresholds(root metadata.RootType, thresholds map[string]int) error {
	for role, threshold := range thresholds {
		r, ok := root.Roles[role]
		if !ok || r == nil {
			return fmt.Errorf("unknown role %q", role)
		}
		r.Threshold = threshold
	}
	return nil
}

func cloneRoot(prev *metadata.Metadata[metadata.RootType]) (*metadata.Metadata[metadata.RootType], error) {
	raw, err := prev.ToBytes(false)
	if err != nil {
		return nil, err
	}
	return metadata.Root().FromBytes(raw)
}

func signRootWith(cur, prev *metadata.Metadata[metadata.RootType], s Signer) error {
	rootKeyIDs := slices.Clone(cur.Signed.Roles[metadata.ROOT].KeyIDs)
	if prev != nil {
		if err := checkEnvironmentNotLoosened(&prev.Signed, releasetrust.RootEnvironmentOf(&cur.Signed)); err != nil {
			return err
		}
		rootKeyIDs = append(rootKeyIDs, prev.Signed.Roles[metadata.ROOT].KeyIDs...)
	}
	if _, err := authorizeSigner(selfDescribedRoot(&cur.Signed), s, rootKeyIDs, "is not in root role"); err != nil {
		return err
	}
	return signMetadataWith(cur, s)
}

func signTargetsWith(targets *metadata.Metadata[metadata.TargetsType], root signingRoot, s Signer) error {
	if err := checkKeyAuthorized(root, metadata.TARGETS, s); err != nil {
		return err
	}
	return signMetadataWith(targets, s)
}

func signRevocationWith(env *RevocationEnvelope, root signingRoot, s Signer) error {
	if err := checkKeyAuthorized(root, metadata.ROOT, s); err != nil {
		return err
	}
	sig, err := SignCanonical(env.Signed, s)
	if err != nil {
		return err
	}
	env.Signatures = upsertSignature(env.Signatures, sig)
	return nil
}

func checkKeyAuthorized(root signingRoot, roleName string, s Signer) error {
	var roleKeyIDs []string
	if role := root.Roles[roleName]; role != nil {
		roleKeyIDs = role.KeyIDs
	}
	_, err := authorizeSigner(root, s, roleKeyIDs, "is not authorized for "+roleName)
	return err
}

func authorizeSigner(root signingRoot, s Signer, allowedKeyIDs []string, refusal string) (string, error) {
	if err := requireSignerAllowed(root, s); err != nil {
		return "", err
	}
	keyID, err := s.KeyID()
	if err != nil {
		return "", err
	}
	if !slices.Contains(allowedKeyIDs, keyID) {
		return "", fmt.Errorf("%w: key %s %s", ErrUnauthorizedKey, keyID, refusal)
	}
	return keyID, nil
}

func requireSignerAllowed(root signingRoot, s Signer) error {
	if s.Hardware() {
		return nil
	}
	if err := requireSoftwareKeysAllowed(root.RootType); err != nil {
		return err
	}
	if !root.trustedEnvironment.AllowsSoftwareKeys() {
		return fmt.Errorf("%w: root version %d is marked %s but lacks the root signatures it needs to take effect, so the repository still counts as %s; `allodium-release sign root` adds them",
			ErrHardwareSignerRequired, root.Version, releasetrust.RootEnvironmentOf(root.RootType), root.trustedEnvironment)
	}
	return nil
}

func requireSoftwareKeysAllowed(root *metadata.RootType) error {
	env := releasetrust.RootEnvironmentOf(root)
	if env.AllowsSoftwareKeys() {
		return nil
	}
	if !releasetrust.HasRootEnvironmentMarker(root) {
		return fmt.Errorf("%w: this root has no %s marker, so it counts as %s; if it is a staging root, `allodium-release root rotate --environment staging` marks it",
			ErrHardwareSignerRequired, releasetrust.RootEnvironmentExtensionKey, env)
	}
	return fmt.Errorf("%w: this root's environment is %s", ErrHardwareSignerRequired, env)
}

func signMetadataWith[T metadata.Roles](meta *metadata.Metadata[T], s Signer) error {
	tufSigner, err := newTUFSigner(s)
	if err != nil {
		return err
	}
	sig, err := meta.Sign(tufSigner)
	if err != nil {
		return err
	}
	meta.Signatures = deduplicateSignatures(meta.Signatures, *sig)
	return nil
}

func deduplicateSignatures(sigs []metadata.Signature, latest metadata.Signature) []metadata.Signature {
	out := make([]metadata.Signature, 0, len(sigs))
	for _, s := range sigs {
		if s.KeyID == latest.KeyID {
			continue
		}
		out = append(out, s)
	}
	return append(out, latest)
}

func wrapAndValidateRelease(raw []byte) (release.Target, release.Manifest, error) {
	target, err := release.WrapTarget(raw)
	if err != nil {
		return release.Target{}, release.Manifest{}, err
	}
	manifest, err := release.ParseManifest(raw)
	if err != nil {
		return release.Target{}, release.Manifest{}, err
	}
	if err := checkOlderUpdatersSkipRelease(manifest); err != nil {
		return release.Target{}, release.Manifest{}, err
	}
	return target, manifest, nil
}

func checkOlderUpdatersSkipRelease(manifest release.Manifest) error {
	if manifest.Kind != "" || manifest.Requires.Updater >= releasetrust.UpdaterVersion {
		return nil
	}
	return fmt.Errorf("%w: release %s sets requires.updater to %d and names no kind, so it must require updater %d or later",
		ErrBreaksOlderUpdaters, manifest.Version, manifest.Requires.Updater, releasetrust.UpdaterVersion)
}

func loadOrInitTargets(repoDir string, now time.Time, expiresDays int) (*metadata.Metadata[metadata.TargetsType], error) {
	expires := now.AddDate(0, 0, defaultPositive(expiresDays, DefaultTargetsExpiryDays))
	existing, err := loadLatestTargets(repoDir)
	if errors.Is(err, os.ErrNotExist) {
		t := metadata.Targets(expires)
		t.Signed.Version = 1
		return t, nil
	}
	if err != nil {
		return nil, err
	}
	existing.Signed.Version++
	existing.Signed.Expires = expires
	return existing, nil
}

func checkReleaseMonotonicity(targets *metadata.Metadata[metadata.TargetsType], next release.Target) error {
	if _, dup := targets.Signed.Targets[next.Path]; dup {
		return fmt.Errorf("%w: %s", ErrDuplicateRelease, next.Path)
	}
	maxSeq := findSequenceHighWater(targets.Signed.Targets)
	if next.Custom.Sequence <= maxSeq {
		return fmt.Errorf("%w: sequence %d is not greater than existing max %d", ErrSequenceRegression, next.Custom.Sequence, maxSeq)
	}
	return nil
}

func findSequenceHighWater(targets map[string]*metadata.TargetFiles) int64 {
	var maxSeq int64
	for _, tf := range targets {
		if custom, ok := parseTargetCustomIfPresent(tf); ok {
			maxSeq = max(maxSeq, custom.Sequence)
		}
	}
	return maxSeq
}

func parseTargetCustomIfPresent(tf *metadata.TargetFiles) (release.TargetCustom, bool) {
	if tf == nil || tf.Custom == nil {
		return release.TargetCustom{}, false
	}
	custom, err := release.ParseTargetCustom(*tf.Custom)
	if err != nil {
		return release.TargetCustom{}, false
	}
	return custom, true
}

func submitAndEncodeSigsumProof(ctx context.Context, rootCfg SigsumRootConfig, opts AddReleaseOptions, target release.Target) ([]byte, string, error) {
	polText, err := resolveSigsumSubmitPolicy(rootCfg, opts)
	if err != nil {
		return nil, "", err
	}
	proofBytes, err := submitManifestAndVerifyProof(ctx, opts, rootCfg, polText)
	if err != nil {
		return nil, "", err
	}
	proofPath, err := release.SigsumProofPath(target.Custom.Channel, target.Custom.Version)
	if err != nil {
		return nil, "", err
	}
	return proofBytes, proofPath, nil
}

func resolveSigsumSubmitPolicy(rootCfg SigsumRootConfig, opts AddReleaseOptions) (string, error) {
	if opts.SigsumSubmit == nil {
		return "", errors.New("sigsum submitter is required")
	}
	if opts.SigsumSigner == nil {
		return "", errors.New("sigsum submit private key is required")
	}
	if strings.TrimSpace(opts.SigsumPolicy) != "" {
		return opts.SigsumPolicy, nil
	}
	if strings.TrimSpace(rootCfg.Policy) == "" {
		return "", ErrMissingSigsumPolicy
	}
	return rootCfg.Policy, nil
}

func submitManifestAndVerifyProof(ctx context.Context, opts AddReleaseOptions, rootCfg SigsumRootConfig, polText string) ([]byte, error) {
	pol, err := ParseSigsumPolicyText(polText)
	if err != nil {
		return nil, err
	}
	sp, err := opts.SigsumSubmit.Submit(ctx, SigsumSubmitRequest{
		Message: sigsumcrypto.HashBytes(opts.RawManifest),
		Signer:  opts.SigsumSigner,
		Policy:  pol,
		Domain:  opts.SigsumDomain,
	})
	if err != nil {
		return nil, fmt.Errorf("submit manifest to sigsum: %w", err)
	}
	proofBytes, err := EncodeSigsumProof(sp)
	if err != nil {
		return nil, err
	}
	if err := VerifySigsumProof(opts.RawManifest, proofBytes, rootCfg); err != nil {
		return nil, err
	}
	return proofBytes, nil
}

func writeReleaseArtifacts(repoDir string, target release.Target, rawManifest []byte, proofPath string, proofBytes []byte) error {
	plainTarget := filepath.Join(targetsDir(repoDir), filepath.FromSlash(target.Path))
	if err := writeRepoFile(plainTarget, rawManifest); err != nil {
		return err
	}
	hashedTarget := filepath.Join(targetsDir(repoDir), filepath.FromSlash(consistentTargetPath(target.Path, target.Hashes[release.HashSHA256])))
	if err := writeRepoFile(hashedTarget, rawManifest); err != nil {
		return err
	}
	if proofPath == "" {
		return nil
	}
	proofFile := filepath.Join(targetsDir(repoDir), filepath.FromSlash(proofPath))
	return writeRepoFile(proofFile, proofBytes)
}

func consistentTargetPath(targetPath, sha256Hex string) string {
	idx := strings.LastIndex(targetPath, "/")
	if idx < 0 {
		return sha256Hex + "." + targetPath
	}
	return targetPath[:idx+1] + sha256Hex + "." + targetPath[idx+1:]
}

func toMetadataTargetFiles(target release.Target) (*metadata.TargetFiles, error) {
	hashes := make(metadata.Hashes, len(target.Hashes))
	for alg, hexStr := range target.Hashes {
		raw, err := hex.DecodeString(hexStr)
		if err != nil {
			return nil, fmt.Errorf("decode target hash %s: %w", alg, err)
		}
		hashes[alg] = metadata.HexBytes(raw)
	}
	customBytes, err := json.Marshal(target.Custom)
	if err != nil {
		return nil, fmt.Errorf("marshal target custom: %w", err)
	}
	rawMsg := json.RawMessage(customBytes)
	return &metadata.TargetFiles{
		Length: target.Length,
		Hashes: hashes,
		Custom: &rawMsg,
		Path:   target.Path,
	}, nil
}

func metadataDir(repoDir string) string {
	return filepath.Join(repoDir, "metadata")
}

func targetsDir(repoDir string) string {
	return filepath.Join(repoDir, "targets")
}

func holdsDir(repoDir string) string {
	return filepath.Join(repoDir, "holds")
}

func revocationsPath(repoDir string) string {
	return filepath.Join(repoDir, "revocations.json")
}

func holdFilePath(repoDir string, digest release.Digest) string {
	return filepath.Join(holdsDir(repoDir), digest.Hex()+".json")
}

func ensureRepoDirs(repoDir string) error {
	for _, dir := range []string{metadataDir(repoDir), targetsDir(repoDir), holdsDir(repoDir)} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	return nil
}

func writeVersionedMetadata[T metadata.Roles](repoDir, role string, version int64, meta *metadata.Metadata[T]) (string, string, error) {
	raw, err := meta.ToBytes(true)
	if err != nil {
		return "", "", err
	}
	versioned := filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.%s.json", version, role))
	if err := writeRepoFile(versioned, raw); err != nil {
		return "", "", err
	}
	latest := filepath.Join(metadataDir(repoDir), fmt.Sprintf("%s.json", role))
	if err := writeRepoFile(latest, raw); err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(raw)
	return versioned, hex.EncodeToString(sum[:]), nil
}

func writeJSONPretty(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeRepoFile(path, raw)
}

func writeRepoFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return replaceFile(path, data)
}

func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Chmod(0o644), tmp.Close()); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	return nil
}

func loadLatestRoot(repoDir string) (*metadata.Metadata[metadata.RootType], error) {
	ver := latestMetadataVersion(repoDir, metadata.ROOT)
	if ver == 0 {
		return nil, fmt.Errorf("no root metadata found in %s: %w", metadataDir(repoDir), os.ErrNotExist)
	}
	return loadRootVersion(repoDir, ver)
}

func loadRootVersion(repoDir string, version int64) (*metadata.Metadata[metadata.RootType], error) {
	path := filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.root.json", version))
	return metadata.Root().FromFile(path)
}

func loadLatestTargets(repoDir string) (*metadata.Metadata[metadata.TargetsType], error) {
	t, _, err := loadLatestTargetsWithBytes(repoDir)
	return t, err
}

func loadLatestTargetsWithBytes(repoDir string) (*metadata.Metadata[metadata.TargetsType], []byte, error) {
	ver := latestMetadataVersion(repoDir, metadata.TARGETS)
	if ver == 0 {
		return nil, nil, fmt.Errorf("no targets metadata found in %s: %w", metadataDir(repoDir), os.ErrNotExist)
	}
	path := filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.targets.json", ver))
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	t, err := metadata.Targets().FromBytes(raw)
	if err != nil {
		return nil, nil, err
	}
	return t, raw, nil
}

func loadLatestSnapshotWithBytes(repoDir string) (*metadata.Metadata[metadata.SnapshotType], []byte, error) {
	ver := latestMetadataVersion(repoDir, metadata.SNAPSHOT)
	if ver == 0 {
		return nil, nil, fmt.Errorf("no snapshot metadata found in %s: %w", metadataDir(repoDir), os.ErrNotExist)
	}
	path := filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.snapshot.json", ver))
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	s, err := metadata.Snapshot().FromBytes(raw)
	if err != nil {
		return nil, nil, err
	}
	return s, raw, nil
}

func loadRevocationsIfPresent(repoDir string) (RevocationEnvelope, bool, error) {
	raw, err := os.ReadFile(revocationsPath(repoDir))
	if errors.Is(err, os.ErrNotExist) {
		return RevocationEnvelope{}, false, nil
	}
	if err != nil {
		return RevocationEnvelope{}, false, err
	}
	env, err := ParseRevocationEnvelope(raw)
	if err != nil {
		return RevocationEnvelope{}, false, err
	}
	return env, true, nil
}

func latestMetadataVersion(repoDir, role string) int64 {
	entries, err := os.ReadDir(metadataDir(repoDir))
	if err != nil {
		return 0
	}
	suffix := "." + role + ".json"
	var maxVer int64
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		prefix, ok := strings.CutSuffix(entry.Name(), suffix)
		if !ok {
			continue
		}
		v, err := strconv.ParseInt(prefix, 10, 64)
		if err == nil && v > maxVer {
			maxVer = v
		}
	}
	return maxVer
}

func latestTimestampVersion(repoDir string) int64 {
	path := filepath.Join(metadataDir(repoDir), "timestamp.json")
	ts, err := metadata.Timestamp().FromFile(path)
	if err != nil {
		return 0
	}
	return ts.Signed.Version
}

func resolveNow(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC().Truncate(time.Second)
	}
	return t.UTC().Truncate(time.Second)
}

func defaultPositive(val, fallback int) int {
	if val <= 0 {
		return fallback
	}
	return val
}
