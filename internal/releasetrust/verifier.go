package releasetrust

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

const RevocationsPath = "revocations.json"

type State struct {
	Root              []byte                  `json:"root,omitempty"`
	Timestamp         []byte                  `json:"timestamp,omitempty"`
	Snapshot          []byte                  `json:"snapshot,omitempty"`
	Targets           []byte                  `json:"targets,omitempty"`
	RevocationList    *release.RevocationList `json:"revocation_list,omitempty"`
	LastSeenSequence  int64                   `json:"last_seen_sequence,omitempty"`
	LastSeenDigest    release.Digest          `json:"last_seen_digest,omitempty"`
	InstalledManifest *release.Manifest       `json:"installed_manifest,omitempty"`
}

type Request struct {
	PinnedRoot     []byte
	MinSequence    int64
	Channel        release.Channel
	RunningUpdater int
	TargetPath     string
	Sigsum         *SigsumConfig
	State          State
	Now            func() time.Time
}

type Result struct {
	Manifest    release.Manifest
	Target      release.Target
	Digest      release.Digest
	RawManifest []byte
	Revocations release.RevocationList
	RootVersion int64
	Warnings    []Warning
	State       State
}

type validatedRequest struct {
	pinnedRoot     []byte
	minSequence    int64
	channel        release.Channel
	runningUpdater int
	targetPath     string
	sigsum         *SigsumConfig
	state          State
	now            time.Time
}

type targetCandidate struct {
	path   string
	target release.Target
	tuf    *metadata.TargetFiles
}

func Verify(ctx context.Context, repo Repository, req Request) (Result, error) {
	vreq, err := validateRequest(repo, req)
	if err != nil {
		return Result{}, err
	}
	store, err := initMetadataStore(vreq.pinnedRoot, vreq.state)
	if err != nil {
		return Result{}, err
	}
	upd, err := refreshTUF(ctx, repo, store, vreq.pinnedRoot, vreq.now)
	if err != nil {
		return Result{}, err
	}
	trusted := upd.GetTrustedMetadataSet()
	revocations, err := loadRevocationList(ctx, repo, trusted.Root, vreq.state.RevocationList, vreq.now)
	if err != nil {
		return Result{}, err
	}
	sigsumPolicy, err := resolveSigsum(trusted.Root, vreq.sigsum)
	if err != nil {
		return Result{}, err
	}
	cand, err := selectTarget(upd.GetTopLevelTargets(), vreq, revocations)
	if err != nil {
		return Result{}, err
	}
	return verifyCandidate(ctx, repo, trusted.Root, store, cand, revocations, sigsumPolicy, vreq)
}

func verifyCandidate(
	ctx context.Context,
	repo Repository,
	finalRoot *metadata.Metadata[metadata.RootType],
	store *memoryMetadataStore,
	cand targetCandidate,
	revocations release.RevocationList,
	sigsumPolicy resolvedSigsum,
	vreq validatedRequest,
) (Result, error) {
	installedRevoked, err := checkSequenceAndRevocation(cand.target, revocations, vreq.minSequence, vreq.state)
	if err != nil {
		return Result{}, err
	}
	rawManifest, manifest, err := fetchAndVerifyManifest(ctx, repo, finalRoot, cand, vreq, installedRevoked)
	if err != nil {
		return Result{}, err
	}
	warnings, err := verifyLogProof(ctx, repo, cand.target, manifest, rawManifest, sigsumPolicy)
	if err != nil {
		return Result{}, err
	}
	if err := checkHold(ctx, repo, cand.target.Digest(), finalRoot, vreq.now); err != nil {
		return Result{}, err
	}
	return buildResult(manifest, cand.target, rawManifest, revocations, finalRoot.Signed.Version, warnings, store, vreq.state), nil
}

func validateRequest(repo Repository, req Request) (validatedRequest, error) {
	if repo == nil {
		return validatedRequest{}, errors.New("repository is required")
	}
	if len(req.PinnedRoot) == 0 {
		return validatedRequest{}, refuse(ReasonBrokenRootChain, "pinned root metadata is empty", nil)
	}
	if !req.Channel.Valid() {
		return validatedRequest{}, fmt.Errorf("%w: %q", release.ErrUnknownChannel, req.Channel)
	}
	minSeq, updaterVer, err := normalizeRequestBounds(req.MinSequence, req.RunningUpdater)
	if err != nil {
		return validatedRequest{}, err
	}
	now := time.Now().UTC()
	if req.Now != nil {
		now = req.Now().UTC()
	}
	return validatedRequest{
		pinnedRoot:     req.PinnedRoot,
		minSequence:    minSeq,
		channel:        req.Channel,
		runningUpdater: updaterVer,
		targetPath:     req.TargetPath,
		sigsum:         req.Sigsum,
		state:          req.State,
		now:            now,
	}, nil
}

func normalizeRequestBounds(minSeq int64, runningUpdater int) (int64, int, error) {
	if minSeq < 0 {
		return 0, 0, fmt.Errorf("min sequence must be non-negative, got %d", minSeq)
	}
	if minSeq == 0 {
		minSeq = 1
	}
	if runningUpdater < 0 {
		return 0, 0, fmt.Errorf("running updater version must be non-negative, got %d", runningUpdater)
	}
	if runningUpdater == 0 {
		runningUpdater = release.CurrentSchemaVersion
	}
	return minSeq, runningUpdater, nil
}

func initMetadataStore(pinnedRoot []byte, state State) (*memoryMetadataStore, error) {
	pinned, err := metadata.Root().FromBytes(pinnedRoot)
	if err != nil {
		return nil, refuse(ReasonBrokenRootChain, "invalid pinned root", err)
	}
	store := newMemoryMetadataStore()
	if len(state.Root) == 0 {
		return store, nil
	}
	cached, err := metadata.Root().FromBytes(state.Root)
	if err != nil {
		return nil, refuse(ReasonBrokenRootChain, "invalid cached root state", err)
	}
	if cached.Signed.Version < pinned.Signed.Version {
		return store, nil
	}
	store.seed(metadata.ROOT, state.Root)
	store.seed(metadata.TIMESTAMP, state.Timestamp)
	store.seed(metadata.SNAPSHOT, state.Snapshot)
	store.seed(metadata.TARGETS, state.Targets)
	return store, nil
}

func refreshTUF(
	ctx context.Context,
	repo Repository,
	store *memoryMetadataStore,
	pinnedRoot []byte,
	now time.Time,
) (*updater.Updater, error) {
	cfg, err := config.New(tufMetadataURL, pinnedRoot)
	if err != nil {
		return nil, refuse(ReasonBrokenRootChain, "configure TUF updater", err)
	}
	rf := &repoFetcher{repo: repo}
	cfg.RemoteTargetsURL = tufTargetsURL
	cfg.MetadataStore = store
	cfg.Fetcher = rf
	cfg.DisableLocalCache = false
	cfg.PrefixTargetsWithHash = true

	upd, err := updater.NewContext(ctx, cfg)
	if err != nil {
		return nil, refuse(ReasonBrokenRootChain, "load initial trusted root", err)
	}
	upd.UnsafeSetRefTime(now)
	if err := upd.RefreshContext(ctx); err != nil {
		return nil, classifyTUFError(upd.GetTrustedMetadataSet(), rf.getLastRole(), err)
	}
	return upd, nil
}

func classifyTUFError(trusted trustedmetadata.TrustedMetadata, lastRole string, err error) error {
	if isFetchUnavailable(err) {
		return refuse(ReasonRepositoryUnavailable, "fetch TUF metadata", err)
	}
	if isRootChainError(trusted, lastRole, err) {
		return refuse(ReasonBrokenRootChain, "root metadata chain verification failed", err)
	}
	return classifyNonRootTUFError(err)
}

func isFetchUnavailable(err error) bool {
	if errors.Is(err, errRepositoryFetch) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var httpErr *metadata.ErrDownloadHTTP
	return errors.As(err, &httpErr) && httpErr.StatusCode != http.StatusNotFound
}

func isRootChainError(trusted trustedmetadata.TrustedMetadata, lastRole string, err error) bool {
	if trusted.Timestamp == nil && lastRole == metadata.ROOT {
		return true
	}
	var expErr *metadata.ErrExpiredMetadata
	return errors.As(err, &expErr) && strings.Contains(expErr.Msg, "root.json")
}

func classifyNonRootTUFError(err error) error {
	var expErr *metadata.ErrExpiredMetadata
	if errors.As(err, &expErr) {
		return refuse(ReasonStale, expErr.Msg, err)
	}
	var unsignedErr *metadata.ErrUnsignedMetadata
	if errors.As(err, &unsignedErr) {
		return refuse(ReasonInsufficientSignatures, unsignedErr.Msg, err)
	}
	var badVerErr *metadata.ErrBadVersionNumber
	if errors.As(err, &badVerErr) {
		return refuse(ReasonRollback, badVerErr.Msg, err)
	}
	return refuse(ReasonTampered, "TUF metadata verification failed", err)
}

func loadRevocationList(
	ctx context.Context,
	repo Repository,
	root *metadata.Metadata[metadata.RootType],
	prev *release.RevocationList,
	now time.Time,
) (release.RevocationList, error) {
	raw, err := repo.Fetch(ctx, RevocationsPath, maxRevocationBytes)
	if err != nil {
		return release.RevocationList{}, classifyRevocationFetchError(err)
	}
	rl, err := ParseAndVerifyRevocationList(raw, root)
	if err != nil {
		return release.RevocationList{}, refuse(ReasonInvalidRevocationList, "verify revocation list", err)
	}
	if err := rl.CheckFresh(now); err != nil {
		return release.RevocationList{}, refuse(ReasonStale, "revocation list is expired", err)
	}
	if prev != nil {
		if err := rl.CheckUpdate(*prev); err != nil {
			return release.RevocationList{}, refuse(ReasonInvalidRevocationList, "revocation list replay or conflict", err)
		}
	}
	return rl, nil
}

func classifyRevocationFetchError(err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errResponseTooLarge) {
		return refuse(ReasonInvalidRevocationList, "revocation list missing or oversized", err)
	}
	return refuse(ReasonRepositoryUnavailable, "fetch revocation list", err)
}

func resolveSigsum(
	root *metadata.Metadata[metadata.RootType],
	fallback *SigsumConfig,
) (resolvedSigsum, error) {
	rootCfg, found, err := ExtractRootSigsumConfig(root)
	if err != nil {
		return resolvedSigsum{}, refuse(ReasonBrokenRootChain, "invalid root sigsum policy extension", err)
	}
	if found {
		rs, err := parseResolvedSigsum(*rootCfg)
		if err != nil {
			return resolvedSigsum{}, refuse(ReasonBrokenRootChain, "invalid root sigsum policy", err)
		}
		return rs, nil
	}
	if fallback == nil {
		return resolvedSigsum{}, refuse(ReasonInvalidLogProof, "no sigsum policy configured", nil)
	}
	rs, err := parseResolvedSigsum(*fallback)
	if err != nil {
		return resolvedSigsum{}, refuse(ReasonInvalidLogProof, "invalid pinned sigsum policy", err)
	}
	return rs, nil
}

func selectTarget(
	targets map[string]*metadata.TargetFiles,
	vreq validatedRequest,
	revocations release.RevocationList,
) (targetCandidate, error) {
	if vreq.targetPath != "" {
		return selectExplicitTarget(targets, vreq)
	}
	return selectLatestChannelTarget(targets, vreq, revocations)
}

func selectExplicitTarget(
	targets map[string]*metadata.TargetFiles,
	vreq validatedRequest,
) (targetCandidate, error) {
	tf, ok := targets[vreq.targetPath]
	if !ok || tf == nil {
		return targetCandidate{}, refuse(ReasonNoRelease, fmt.Sprintf("target %q not found", vreq.targetPath), nil)
	}
	parsed, err := parseTUFTarget(vreq.targetPath, tf, vreq.runningUpdater)
	if err != nil {
		return targetCandidate{}, err
	}
	if parsed.Custom.Channel != vreq.channel {
		return targetCandidate{}, refuse(ReasonInvalidManifest, fmt.Sprintf("target channel %q does not match requested %q", parsed.Custom.Channel, vreq.channel), nil)
	}
	return targetCandidate{path: vreq.targetPath, target: parsed, tuf: tf}, nil
}

func selectLatestChannelTarget(
	targets map[string]*metadata.TargetFiles,
	vreq validatedRequest,
	revocations release.RevocationList,
) (targetCandidate, error) {
	candidates, err := parseChannelTargets(targets, vreq.channel, vreq.runningUpdater)
	if err != nil {
		return targetCandidate{}, err
	}
	if len(candidates) == 0 {
		return targetCandidate{}, refuse(ReasonNoRelease, fmt.Sprintf("no releases found for channel %q", vreq.channel), nil)
	}
	installedRevoked := vreq.state.LastSeenDigest != "" && revocations.IsRevoked(vreq.state.LastSeenDigest)
	return pickCandidate(candidates, revocations, installedRevoked)
}

func parseChannelTargets(
	targets map[string]*metadata.TargetFiles,
	channel release.Channel,
	runningUpdater int,
) ([]targetCandidate, error) {
	prefix := "releases/" + string(channel) + "/"
	seenSeq := make(map[int64]string)
	var out []targetCandidate
	for p, tf := range targets {
		if !isChannelManifestPath(p, prefix) || tf == nil {
			continue
		}
		parsed, err := parseTUFTarget(p, tf, runningUpdater)
		if err != nil {
			return nil, err
		}
		if prevPath, dup := seenSeq[parsed.Custom.Sequence]; dup {
			return nil, refuse(ReasonInvalidManifest, fmt.Sprintf("duplicate sequence %d on targets %q and %q", parsed.Custom.Sequence, prevPath, p), nil)
		}
		seenSeq[parsed.Custom.Sequence] = p
		out = append(out, targetCandidate{path: p, target: parsed, tuf: tf})
	}
	return out, nil
}

func isChannelManifestPath(p, prefix string) bool {
	return strings.HasPrefix(p, prefix) && strings.HasSuffix(p, ".json")
}

func pickCandidate(
	candidates []targetCandidate,
	revocations release.RevocationList,
	installedRevoked bool,
) (targetCandidate, error) {
	var best targetCandidate
	found := false
	for _, c := range candidates {
		if installedRevoked && revocations.IsRevoked(c.target.Digest()) {
			continue
		}
		if !found || c.target.Custom.Sequence > best.target.Custom.Sequence {
			best = c
			found = true
		}
	}
	if !found {
		return targetCandidate{}, refuse(ReasonRevoked, "all available releases on channel are revoked", nil)
	}
	return best, nil
}

type rawTargetEnvelope struct {
	Path   string            `json:"path"`
	Length int64             `json:"length"`
	Hashes map[string]string `json:"hashes"`
	Custom json.RawMessage   `json:"custom"`
}

func parseTUFTarget(path string, tf *metadata.TargetFiles, runningUpdater int) (release.Target, error) {
	if tf.Custom == nil {
		return release.Target{}, refuse(ReasonInvalidManifest, fmt.Sprintf("target %q missing custom metadata", path), release.ErrInvalidTarget)
	}
	hashes := make(map[string]string, len(tf.Hashes))
	for alg, digest := range tf.Hashes {
		hashes[alg] = hex.EncodeToString(digest)
	}
	raw, err := json.Marshal(rawTargetEnvelope{
		Path:   path,
		Length: tf.Length,
		Hashes: hashes,
		Custom: *tf.Custom,
	})
	if err != nil {
		return release.Target{}, refuse(ReasonInvalidManifest, "encode target envelope", err)
	}
	parsed, err := release.ParseTargetForUpdater(raw, runningUpdater)
	if err != nil {
		if errors.Is(err, release.ErrUpdaterTooOld) {
			return release.Target{}, refuse(ReasonUpdaterTooOld, "target requires newer updater", err)
		}
		return release.Target{}, refuse(ReasonInvalidManifest, "invalid TUF target metadata", err)
	}
	return parsed, nil
}

func checkSequenceAndRevocation(
	target release.Target,
	revocations release.RevocationList,
	minSequence int64,
	state State,
) (bool, error) {
	if revocations.IsRevoked(target.Digest()) {
		return false, refuse(ReasonRevoked, fmt.Sprintf("release %s (%s) is revoked", target.Custom.Version, target.Digest()), nil)
	}
	if entry, revoked := revocations.Lookup(state.LastSeenDigest); revoked {
		return true, checkRevocationRecoverySequence(target.Custom.Sequence, entry, revocations, minSequence, state)
	}
	return false, checkNormalSequence(target, revocations, minSequence, state)
}

func checkRevocationRecoverySequence(
	candidateSeq int64,
	entry release.Revocation,
	revocations release.RevocationList,
	minSequence int64,
	state State,
) error {
	revFloor := revocations.MinSequenceFor(state.LastSeenDigest, state.LastSeenSequence)
	floor := max(minSequence, revFloor)
	if !entry.AllowsReplacement(candidateSeq) || candidateSeq < floor {
		return refuse(ReasonRollback, fmt.Sprintf("replacement sequence %d below minimum %d", candidateSeq, floor), nil)
	}
	return nil
}

func checkNormalSequence(
	target release.Target,
	revocations release.RevocationList,
	minSequence int64,
	state State,
) error {
	seqFloor := revocations.MinSequenceFor(state.LastSeenDigest, state.LastSeenSequence)
	floor := max(minSequence, seqFloor)
	if target.Custom.Sequence < floor {
		return refuse(ReasonRollback, fmt.Sprintf("release sequence %d is below floor %d", target.Custom.Sequence, floor), nil)
	}
	if state.LastSeenSequence > 0 && target.Custom.Sequence == state.LastSeenSequence && state.LastSeenDigest != "" && target.Digest() != state.LastSeenDigest {
		return refuse(ReasonRollback, fmt.Sprintf("sequence %d conflicts with previously seen digest %s", target.Custom.Sequence, state.LastSeenDigest), nil)
	}
	return nil
}

func fetchAndVerifyManifest(
	ctx context.Context,
	repo Repository,
	root *metadata.Metadata[metadata.RootType],
	cand targetCandidate,
	vreq validatedRequest,
	installedRevoked bool,
) ([]byte, release.Manifest, error) {
	if cand.tuf.Length > maxManifestBytes {
		return nil, release.Manifest{}, refuse(ReasonInvalidManifest, fmt.Sprintf("manifest length %d exceeds limit %d", cand.tuf.Length, maxManifestBytes), nil)
	}
	remotePath := targetRemotePath(cand.path, cand.tuf, root.Signed.ConsistentSnapshot)
	raw, err := repo.Fetch(ctx, "targets/"+remotePath, cand.tuf.Length)
	if err != nil {
		return nil, release.Manifest{}, classifyTargetFetchError(err)
	}
	if err := cand.tuf.VerifyLengthHashes(raw); err != nil {
		return nil, release.Manifest{}, refuse(ReasonTampered, "manifest bytes do not match signed target hash", err)
	}
	manifest, err := unwrapManifest(cand.target, raw, vreq, installedRevoked)
	if err != nil {
		return nil, release.Manifest{}, err
	}
	return raw, manifest, nil
}

func classifyTargetFetchError(err error) error {
	if errors.Is(err, errResponseTooLarge) {
		return refuse(ReasonTampered, "manifest length exceeds signed target length", err)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return refuse(ReasonTampered, "signed target manifest missing from repository", err)
	}
	return refuse(ReasonRepositoryUnavailable, "fetch target manifest", err)
}

func unwrapManifest(
	target release.Target,
	raw []byte,
	vreq validatedRequest,
	installedRevoked bool,
) (release.Manifest, error) {
	if _, err := release.ParseManifestForUpdater(raw, vreq.runningUpdater); err != nil {
		if errors.Is(err, release.ErrUpdaterTooOld) {
			return release.Manifest{}, refuse(ReasonUpdaterTooOld, "manifest requires newer updater", err)
		}
		return release.Manifest{}, refuse(ReasonInvalidManifest, "invalid release manifest", err)
	}
	manifest, err := target.Unwrap(raw)
	if err != nil {
		if errors.Is(err, release.ErrTargetMismatch) {
			return release.Manifest{}, refuse(ReasonTampered, "manifest does not match TUF target", err)
		}
		return release.Manifest{}, refuse(ReasonInvalidManifest, "unwrap release manifest", err)
	}
	if err := checkSecurityTransition(manifest, target.Digest(), vreq.state, installedRevoked); err != nil {
		return release.Manifest{}, err
	}
	return manifest, nil
}

func checkSecurityTransition(
	manifest release.Manifest,
	digest release.Digest,
	state State,
	installedRevoked bool,
) error {
	if state.InstalledManifest == nil || installedRevoked || digest == state.LastSeenDigest {
		return nil
	}
	if err := manifest.CheckSecurityAgainst(*state.InstalledManifest); err != nil {
		return refuse(ReasonInvalidManifest, "invalid security release transition", err)
	}
	return nil
}

func targetRemotePath(targetPath string, tf *metadata.TargetFiles, consistentSnapshot bool) string {
	if !consistentSnapshot {
		return targetPath
	}
	prefix := selectHashPrefix(tf.Hashes)
	if prefix == "" {
		return targetPath
	}
	idx := strings.LastIndex(targetPath, "/")
	if idx < 0 {
		return prefix + "." + targetPath
	}
	return targetPath[:idx+1] + prefix + "." + targetPath[idx+1:]
}

func selectHashPrefix(hashes metadata.Hashes) string {
	if h, ok := hashes[release.HashSHA256]; ok {
		return hex.EncodeToString(h)
	}
	if h, ok := hashes[release.HashSHA512]; ok {
		return hex.EncodeToString(h)
	}
	return ""
}

func verifyLogProof(
	ctx context.Context,
	repo Repository,
	target release.Target,
	manifest release.Manifest,
	rawManifest []byte,
	sigsumPolicy resolvedSigsum,
) ([]Warning, error) {
	proofRelPath, err := resolveProofPath(target, manifest)
	if err != nil {
		return nil, refuse(ReasonInvalidManifest, "resolve sigsum proof path", err)
	}
	proofBytes, err := repo.Fetch(ctx, "targets/"+proofRelPath, maxSigsumProofBytes)
	if err != nil {
		return handleLogProofFailure(classifyProofFetchError(err), sigsumPolicy.mode)
	}
	if err := VerifySigsumProof(rawManifest, proofBytes, sigsumPolicy.policy, sigsumPolicy.submitKeys); err != nil {
		return handleLogProofFailure(refuse(ReasonInvalidLogProof, "sigsum inclusion proof failed", err), sigsumPolicy.mode)
	}
	return nil, nil
}

func handleLogProofFailure(err error, mode LogProofMode) ([]Warning, error) {
	if mode != LogProofWarn {
		return nil, err
	}
	var ref *RefusalError
	if errors.As(err, &ref) && (ref.Reason == ReasonMissingLogProof || ref.Reason == ReasonInvalidLogProof) {
		return []Warning{{
			Reason: ref.Reason,
			Detail: ref.Detail,
			Cause:  ref.Cause,
		}}, nil
	}
	return nil, err
}

func resolveProofPath(target release.Target, manifest release.Manifest) (string, error) {
	if target.Custom.SigsumProof != "" {
		return target.Custom.SigsumProof, nil
	}
	return release.SigsumProofPath(manifest.Channel, manifest.Version)
}

func classifyProofFetchError(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return refuse(ReasonMissingLogProof, "sigsum inclusion proof missing", err)
	}
	if errors.Is(err, errResponseTooLarge) {
		return refuse(ReasonInvalidLogProof, "sigsum inclusion proof exceeds size limit", err)
	}
	return refuse(ReasonRepositoryUnavailable, "fetch sigsum proof", err)
}

func checkHold(
	ctx context.Context,
	repo Repository,
	digest release.Digest,
	root *metadata.Metadata[metadata.RootType],
	now time.Time,
) error {
	holdPath, err := HoldPath(digest)
	if err != nil {
		return refuse(ReasonInvalidManifest, "invalid manifest digest for hold lookup", err)
	}
	raw, err := repo.Fetch(ctx, holdPath, maxHoldBytes)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if errors.Is(err, errResponseTooLarge) {
			return nil
		}
		return refuse(ReasonRepositoryUnavailable, "fetch hold status", err)
	}
	hold, active := VerifyHold(raw, digest, root, now)
	if active {
		return &RefusalError{
			Reason: ReasonHeld,
			Detail: fmt.Sprintf("release %s is held until %s: %s", digest, hold.Expires, hold.Reason),
			Hold:   hold,
		}
	}
	return nil
}

func buildResult(
	manifest release.Manifest,
	target release.Target,
	rawManifest []byte,
	revocations release.RevocationList,
	rootVersion int64,
	warnings []Warning,
	store *memoryMetadataStore,
	prev State,
) Result {
	rlCopy := revocations
	rlCopy.Revoked = slices.Clone(revocations.Revoked)
	nextState := State{
		Root:              store.get(metadata.ROOT),
		Timestamp:         store.get(metadata.TIMESTAMP),
		Snapshot:          store.get(metadata.SNAPSHOT),
		Targets:           store.get(metadata.TARGETS),
		RevocationList:    &rlCopy,
		LastSeenSequence:  manifest.Sequence,
		LastSeenDigest:    target.Digest(),
		InstalledManifest: prev.InstalledManifest,
	}
	return Result{
		Manifest:    manifest,
		Target:      target,
		Digest:      target.Digest(),
		RawManifest: rawManifest,
		Revocations: revocations,
		RootVersion: rootVersion,
		Warnings:    warnings,
		State:       nextState,
	}
}
