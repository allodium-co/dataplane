package releasetrust

import (
	"context"
	"crypto/subtle"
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
	PinnedRoot      []byte
	MinSequence     int64
	Channel         release.Channel
	RunningUpdater  int
	RunningVersion  string
	RunningSequence int64
	TargetPath      string
	Sigsum          *SigsumConfig
	State           State
	Floor           MetadataVersions
	Carried         []MetadataVersions
	Now             func() time.Time
}

type Candidate struct {
	Manifest    release.Manifest
	Target      release.Target
	Digest      release.Digest
	RawManifest []byte
	Warnings    []Warning
}

type CandidateRefusal struct {
	Target release.Target
	Err    error
}

type Result struct {
	Manifest    release.Manifest
	Target      release.Target
	Digest      release.Digest
	RawManifest []byte
	SameMinor   *Candidate
	NextMinor   *Candidate
	Candidates  []Candidate
	Refusals    []CandidateRefusal
	Revocations release.RevocationList
	RootVersion int64
	SigsumMode  LogProofMode
	Warnings    []Warning
	State       State
	Versions    MetadataVersions
}

type validatedRequest struct {
	pinnedRoot     []byte
	minSequence    int64
	channel        release.Channel
	runningUpdater int
	runningVer     SemVer
	hasRunningVer  bool
	runningSeq     int64
	targetPath     string
	sigsum         *SigsumConfig
	state          State
	floor          MetadataVersions
	carried        []MetadataVersions
	now            time.Time
}

func (r validatedRequest) recorded() []MetadataVersions {
	return append([]MetadataVersions{r.floor}, r.carried...)
}

type candidateSlot int

const (
	slotSingle candidateSlot = iota
	slotSameMinor
	slotNextMinor
)

type targetCandidate struct {
	path       string
	target     release.Target
	tuf        *metadata.TargetFiles
	ver        SemVer
	updaterErr error
	slot       candidateSlot
}

type selectionPlan struct {
	candidates       []targetCandidate
	installedRevoked bool
	revEntry         release.Revocation
	runningSeq       int64
}

type verifiedCandidate struct {
	slot      candidateSlot
	candidate Candidate
}

type trustContext struct {
	root        *metadata.Metadata[metadata.RootType]
	snapshot    *metadata.Metadata[metadata.SnapshotType]
	targets     map[string]*metadata.TargetFiles
	state       State
	versions    MetadataVersions
	revocations release.RevocationList
	sigsum      resolvedSigsum
	holds       HoldsIndex
}

func (tc trustContext) withoutCandidates() Result {
	return Result{Revocations: tc.revocations, State: tc.state, Versions: tc.versions}
}

func Verify(ctx context.Context, repo Repository, req Request) (Result, error) {
	vreq, err := validateRequest(repo, req)
	if err != nil {
		return Result{State: req.State, Versions: req.Floor}, err
	}
	tc, err := refreshTrustContext(ctx, repo, vreq)
	if err != nil {
		return tc.withoutCandidates(), err
	}
	plan, err := selectTargets(tc.targets, vreq, tc.revocations)
	if err != nil {
		return tc.withoutCandidates(), err
	}
	return verifyPlan(ctx, repo, tc, plan, vreq)
}

func Refresh(ctx context.Context, repo Repository, req Request) (Result, error) {
	vreq, err := validateRequest(repo, req)
	if err != nil {
		return Result{State: req.State, Versions: req.Floor}, err
	}
	tc, err := refreshTrustContext(ctx, repo, vreq)
	return tc.withoutCandidates(), err
}

func refreshTrustContext(ctx context.Context, repo Repository, vreq validatedRequest) (trustContext, error) {
	tc, err := refreshMetadata(ctx, repo, vreq)
	if err != nil {
		return tc, err
	}
	tc.holds, err = loadHoldsIndex(ctx, repo, tc.snapshot)
	if err != nil {
		return tc, err
	}
	revocations, err := loadRevocationList(ctx, repo, tc.root, vreq)
	if err != nil {
		return tc, err
	}
	tc.acceptRevocations(revocations)
	tc.sigsum, err = resolveSigsum(tc.root, vreq.sigsum)
	return tc, err
}

func refreshMetadata(ctx context.Context, repo Repository, vreq validatedRequest) (trustContext, error) {
	tc := trustContext{state: vreq.state, versions: vreq.floor}
	store, err := initMetadataStore(vreq.pinnedRoot, vreq.state)
	if err != nil {
		return tc, err
	}
	upd, rf, err := newTUFUpdater(ctx, repo, store, vreq.pinnedRoot, vreq.now)
	if err != nil {
		return tc, err
	}
	refreshErr := upd.RefreshContext(ctx)
	trusted := upd.GetTrustedMetadataSet()
	served := observedVersions(trusted, store.get(metadata.ROOT))
	tc.versions = vreq.floor.advancedBy(served)
	if refreshErr != nil {
		tc.state = store.stateAfter(vreq.state)
		return tc, classifyTUFError(trusted, rf.getLastRole(), refreshErr)
	}
	if err := served.checkMetadataAgainst(vreq.recorded()); err != nil {
		return tc, err
	}
	tc.state = store.stateAfter(vreq.state)
	tc.root = trusted.Root
	tc.snapshot = trusted.Snapshot
	tc.targets = upd.GetTopLevelTargets()
	return tc, nil
}

func (tc *trustContext) acceptRevocations(list release.RevocationList) {
	kept := list
	kept.Revoked = slices.Clone(list.Revoked)
	tc.state.RevocationList = &kept
	tc.revocations = list
	tc.versions.Revocations = max(tc.versions.Revocations, list.Version)
}

func verifyPlan(
	ctx context.Context,
	repo Repository,
	tc trustContext,
	plan selectionPlan,
	vreq validatedRequest,
) (Result, error) {
	verified, refusals, err := verifySelectedCandidates(ctx, repo, tc, plan, vreq)
	if err != nil {
		return tc.withoutCandidates(), err
	}
	return buildResult(verified, refusals, tc, plan.installedRevoked), nil
}

func verifySelectedCandidates(
	ctx context.Context,
	repo Repository,
	tc trustContext,
	plan selectionPlan,
	vreq validatedRequest,
) ([]verifiedCandidate, []CandidateRefusal, error) {
	var verified []verifiedCandidate
	var refusals []CandidateRefusal
	for _, cand := range plan.candidates {
		vc, err := verifySingleCandidate(ctx, repo, tc, cand, plan, vreq)
		if err != nil {
			if shouldIsolateCandidateError(len(plan.candidates), err) {
				refusals = append(refusals, CandidateRefusal{Target: cand.target, Err: err})
				continue
			}
			return nil, nil, err
		}
		verified = append(verified, verifiedCandidate{slot: cand.slot, candidate: vc})
	}
	if err := checkAllCandidatesRefused(verified, refusals); err != nil {
		return nil, nil, err
	}
	return verified, refusals, nil
}

func verifySingleCandidate(
	ctx context.Context,
	repo Repository,
	tc trustContext,
	cand targetCandidate,
	plan selectionPlan,
	vreq validatedRequest,
) (Candidate, error) {
	if err := checkCandidatePreconditions(cand, plan, tc.revocations, vreq); err != nil {
		return Candidate{}, err
	}
	rawManifest, manifest, err := fetchAndVerifyManifest(ctx, repo, tc.root, cand, vreq, plan.installedRevoked)
	if err != nil {
		return Candidate{}, err
	}
	warnings, err := verifyLogProof(ctx, repo, cand.target, manifest, rawManifest, tc.sigsum)
	if err != nil {
		return Candidate{}, err
	}
	if err := checkHold(ctx, repo, cand.target.Digest(), tc.root, tc.holds, vreq.now); err != nil {
		return Candidate{}, err
	}
	return Candidate{
		Manifest:    manifest,
		Target:      cand.target,
		Digest:      cand.target.Digest(),
		RawManifest: rawManifest,
		Warnings:    warnings,
	}, nil
}

func checkCandidatePreconditions(
	cand targetCandidate,
	plan selectionPlan,
	revocations release.RevocationList,
	vreq validatedRequest,
) error {
	if cand.updaterErr != nil {
		return cand.updaterErr
	}
	if revocations.IsRevoked(cand.target.Digest()) {
		return refuse(ReasonRevoked, fmt.Sprintf("release %s (%s) is revoked", cand.target.Custom.Version, cand.target.Digest()), nil)
	}
	if plan.installedRevoked {
		return checkRevocationRecoverySequence(cand.target.Custom.Sequence, plan.revEntry, revocations, vreq.minSequence, vreq.state)
	}
	if needsNormalSequenceCheck(vreq) {
		return checkNormalSequence(cand.target, revocations, max(vreq.minSequence, plan.runningSeq), vreq.state)
	}
	return nil
}

func needsNormalSequenceCheck(vreq validatedRequest) bool {
	return !vreq.hasRunningVer || vreq.targetPath != ""
}

func shouldIsolateCandidateError(totalCandidates int, err error) bool {
	return totalCandidates > 1 && isCandidateScopedRefusal(err)
}

func isCandidateScopedRefusal(err error) bool {
	reason, ok := ReasonOf(err)
	if !ok {
		return false
	}
	switch reason {
	case ReasonHeld, ReasonUpdaterTooOld, ReasonRevoked:
		return true
	default:
		return false
	}
}

func checkAllCandidatesRefused(verified []verifiedCandidate, refusals []CandidateRefusal) error {
	if len(verified) == 0 && len(refusals) > 0 {
		return refusals[0].Err
	}
	return nil
}

func validateRequest(repo Repository, req Request) (validatedRequest, error) {
	if err := validateRequiredInputs(repo, req); err != nil {
		return validatedRequest{}, err
	}
	minSeq, updaterVer, err := normalizeRequestBounds(req.MinSequence, req.RunningUpdater)
	if err != nil {
		return validatedRequest{}, err
	}
	runningVer, hasRunningVer, runningSeq, err := normalizeRunningState(req)
	if err != nil {
		return validatedRequest{}, err
	}
	return validatedRequest{
		pinnedRoot:     req.PinnedRoot,
		minSequence:    minSeq,
		channel:        req.Channel,
		runningUpdater: updaterVer,
		runningVer:     runningVer,
		hasRunningVer:  hasRunningVer,
		runningSeq:     runningSeq,
		targetPath:     req.TargetPath,
		sigsum:         req.Sigsum,
		state:          req.State,
		floor:          req.Floor,
		carried:        req.Carried,
		now:            resolveRequestTime(req.Now),
	}, nil
}

func validateRequiredInputs(repo Repository, req Request) error {
	if repo == nil {
		return errors.New("repository is required")
	}
	if len(req.PinnedRoot) == 0 {
		return refuse(ReasonBrokenRootChain, "pinned root metadata is empty", nil)
	}
	if !req.Channel.Valid() {
		return fmt.Errorf("%w: %q", release.ErrUnknownChannel, req.Channel)
	}
	return nil
}

func resolveRequestTime(nowFn func() time.Time) time.Time {
	if nowFn != nil {
		return nowFn().UTC()
	}
	return time.Now().UTC()
}

func normalizeRunningState(req Request) (SemVer, bool, int64, error) {
	if req.RunningSequence < 0 {
		return SemVer{}, false, 0, fmt.Errorf("running sequence must be non-negative, got %d", req.RunningSequence)
	}
	runningSeq := effectiveRunningSequence(req)
	rawVer := effectiveRunningVersion(req)
	if rawVer == "" {
		return SemVer{}, false, runningSeq, nil
	}
	parsed, err := ParseRunningVersion(rawVer)
	if err != nil {
		return SemVer{}, false, 0, fmt.Errorf("invalid running version %q: %w", rawVer, err)
	}
	return parsed, true, runningSeq, nil
}

func effectiveRunningVersion(req Request) string {
	if req.State.InstalledManifest != nil && req.State.InstalledManifest.Version != "" {
		return req.State.InstalledManifest.Version
	}
	return req.RunningVersion
}

func effectiveRunningSequence(req Request) int64 {
	if req.State.InstalledManifest != nil {
		return max(req.RunningSequence, req.State.InstalledManifest.Sequence)
	}
	return req.RunningSequence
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

func newTUFUpdater(
	ctx context.Context,
	repo Repository,
	store *memoryMetadataStore,
	pinnedRoot []byte,
	now time.Time,
) (*updater.Updater, *repoFetcher, error) {
	cfg, err := config.New(tufMetadataURL, pinnedRoot)
	if err != nil {
		return nil, nil, refuse(ReasonBrokenRootChain, "configure TUF updater", err)
	}
	rf := &repoFetcher{repo: repo}
	cfg.RemoteTargetsURL = tufTargetsURL
	cfg.MetadataStore = store
	cfg.Fetcher = rf
	cfg.DisableLocalCache = false
	cfg.PrefixTargetsWithHash = true

	upd, err := updater.NewContext(ctx, cfg)
	if err != nil {
		return nil, nil, refuse(ReasonBrokenRootChain, "load initial trusted root", err)
	}
	upd.UnsafeSetRefTime(now)
	return upd, rf, nil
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
	vreq validatedRequest,
) (release.RevocationList, error) {
	raw, err := repo.Fetch(ctx, RevocationsPath, maxRevocationBytes)
	if err != nil {
		return release.RevocationList{}, classifyRevocationFetchError(err)
	}
	rl, err := ParseAndVerifyRevocationList(raw, root)
	if err != nil {
		return release.RevocationList{}, refuse(ReasonInvalidRevocationList, "verify revocation list", err)
	}
	if err := rl.CheckFresh(vreq.now); err != nil {
		return release.RevocationList{}, refuse(ReasonStale, "revocation list is expired", err)
	}
	if err := checkRevocationsVersion(rl, highestRevocations(vreq.recorded())); err != nil {
		return release.RevocationList{}, err
	}
	if err := checkRevocationsUpdate(rl, vreq.state.RevocationList); err != nil {
		return release.RevocationList{}, err
	}
	return rl, nil
}

func checkRevocationsUpdate(list release.RevocationList, prev *release.RevocationList) error {
	if prev == nil {
		return nil
	}
	if err := list.CheckUpdate(*prev); err != nil {
		return refuse(ReasonInvalidRevocationList, "revocation list replay or conflict", err)
	}
	return nil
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
		rs.rootMode = rs.mode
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

func selectTargets(
	targets map[string]*metadata.TargetFiles,
	vreq validatedRequest,
	revocations release.RevocationList,
) (selectionPlan, error) {
	if vreq.targetPath != "" {
		return selectExplicitPlan(targets, vreq, revocations)
	}
	return selectChannelPlan(targets, vreq, revocations)
}

func selectExplicitPlan(
	targets map[string]*metadata.TargetFiles,
	vreq validatedRequest,
	revocations release.RevocationList,
) (selectionPlan, error) {
	cand, err := selectExplicitTarget(targets, vreq)
	if err != nil {
		return selectionPlan{}, err
	}
	runningTargets := findRunningChannelTarget(targets, vreq)
	revEntry, installedRevoked := detectInstalledRevocation(runningTargets, vreq, revocations)
	runningSeq := resolveRunningSequence(runningTargets, vreq)
	if isExplicitVersionRollback(cand.ver, vreq, installedRevoked) {
		return selectionPlan{}, refuse(ReasonRollback, fmt.Sprintf("target version %s is older than running version %s", cand.ver, vreq.runningVer), nil)
	}
	cand.slot = slotSingle
	return selectionPlan{
		candidates:       []targetCandidate{cand},
		installedRevoked: installedRevoked,
		revEntry:         revEntry,
		runningSeq:       runningSeq,
	}, nil
}

func findRunningChannelTarget(targets map[string]*metadata.TargetFiles, vreq validatedRequest) []targetCandidate {
	if !vreq.hasRunningVer {
		return nil
	}
	path, err := release.TargetPath(vreq.channel, vreq.runningVer.String())
	if err != nil {
		return nil
	}
	tf, ok := targets[path]
	if !ok || tf == nil {
		return nil
	}
	cand, err := parseTUFTarget(path, tf, vreq.runningUpdater)
	if err != nil {
		return nil
	}
	return []targetCandidate{cand}
}

func isExplicitVersionRollback(targetVer SemVer, vreq validatedRequest, installedRevoked bool) bool {
	return !installedRevoked && vreq.hasRunningVer && CompareSemVer(targetVer, vreq.runningVer) < 0
}

func selectExplicitTarget(
	targets map[string]*metadata.TargetFiles,
	vreq validatedRequest,
) (targetCandidate, error) {
	tf, ok := targets[vreq.targetPath]
	if !ok || tf == nil {
		return targetCandidate{}, refuse(ReasonNoRelease, fmt.Sprintf("target %q not found", vreq.targetPath), nil)
	}
	cand, err := parseTUFTarget(vreq.targetPath, tf, vreq.runningUpdater)
	if err != nil {
		return targetCandidate{}, err
	}
	if cand.target.Custom.Channel != vreq.channel {
		return targetCandidate{}, refuse(ReasonInvalidManifest, fmt.Sprintf("target channel %q does not match requested %q", cand.target.Custom.Channel, vreq.channel), nil)
	}
	return cand, nil
}

func selectChannelPlan(
	targets map[string]*metadata.TargetFiles,
	vreq validatedRequest,
	revocations release.RevocationList,
) (selectionPlan, error) {
	candidates, err := parseChannelTargets(targets, vreq.channel, vreq.runningUpdater)
	if err != nil {
		return selectionPlan{}, err
	}
	if len(candidates) == 0 {
		return selectionPlan{}, refuse(ReasonNoRelease, fmt.Sprintf("no releases found for channel %q", vreq.channel), nil)
	}
	revEntry, installedRevoked := detectInstalledRevocation(candidates, vreq, revocations)
	runningSeq := resolveRunningSequence(candidates, vreq)
	if installedRevoked {
		return buildRecoveryPlan(candidates, vreq, revocations, revEntry, runningSeq)
	}
	return buildNormalPlan(candidates, vreq, runningSeq)
}

func buildRecoveryPlan(
	candidates []targetCandidate,
	vreq validatedRequest,
	revocations release.RevocationList,
	revEntry release.Revocation,
	runningSeq int64,
) (selectionPlan, error) {
	selected, err := selectRevocationRecovery(candidates, vreq, revocations, revEntry, runningSeq)
	if err != nil {
		return selectionPlan{}, err
	}
	return selectionPlan{
		candidates:       selected,
		installedRevoked: true,
		revEntry:         revEntry,
		runningSeq:       runningSeq,
	}, nil
}

func buildNormalPlan(
	candidates []targetCandidate,
	vreq validatedRequest,
	runningSeq int64,
) (selectionPlan, error) {
	if err := checkFeedAntiRollback(candidates, vreq, runningSeq); err != nil {
		return selectionPlan{}, err
	}
	return selectionPlan{
		candidates: selectNormalCandidates(candidates, vreq, runningSeq),
		runningSeq: runningSeq,
	}, nil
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
		if !isChannelManifestTarget(p, prefix, tf) {
			continue
		}
		cand, err := parseTUFTarget(p, tf, runningUpdater)
		if err != nil {
			return nil, err
		}
		if prevPath, dup := seenSeq[cand.target.Custom.Sequence]; dup {
			return nil, refuse(ReasonInvalidManifest, fmt.Sprintf("duplicate sequence %d on targets %q and %q", cand.target.Custom.Sequence, prevPath, p), nil)
		}
		seenSeq[cand.target.Custom.Sequence] = p
		out = append(out, cand)
	}
	return out, nil
}

func isChannelManifestTarget(p, prefix string, tf *metadata.TargetFiles) bool {
	return tf != nil && strings.HasPrefix(p, prefix) && strings.HasSuffix(p, ".json")
}

func detectInstalledRevocation(
	candidates []targetCandidate,
	vreq validatedRequest,
	revocations release.RevocationList,
) (release.Revocation, bool) {
	if vreq.state.LastSeenDigest != "" {
		if entry, ok := revocations.Lookup(vreq.state.LastSeenDigest); ok {
			return entry, true
		}
	}
	if !vreq.hasRunningVer {
		return release.Revocation{}, false
	}
	return findRevokedRunningTarget(candidates, vreq.runningVer, revocations)
}

func findRevokedRunningTarget(
	candidates []targetCandidate,
	runningVer SemVer,
	revocations release.RevocationList,
) (release.Revocation, bool) {
	for _, c := range candidates {
		if CompareSemVer(c.ver, runningVer) != 0 {
			continue
		}
		if entry, ok := revocations.Lookup(c.target.Digest()); ok {
			return entry, true
		}
	}
	return release.Revocation{}, false
}

func resolveRunningSequence(candidates []targetCandidate, vreq validatedRequest) int64 {
	runningSeq := vreq.runningSeq
	if !vreq.hasRunningVer {
		return runningSeq
	}
	for _, c := range candidates {
		if CompareSemVer(c.ver, vreq.runningVer) == 0 {
			runningSeq = max(runningSeq, c.target.Custom.Sequence)
		}
	}
	return runningSeq
}

func checkFeedAntiRollback(candidates []targetCandidate, vreq validatedRequest, runningSeq int64) error {
	var maxSeq int64
	for _, c := range candidates {
		maxSeq = max(maxSeq, c.target.Custom.Sequence)
		if isEquivocatedTarget(c.target, vreq.state) {
			return refuse(ReasonRollback, fmt.Sprintf("sequence %d conflicts with previously seen digest %s", c.target.Custom.Sequence, vreq.state.LastSeenDigest), nil)
		}
	}
	feedFloor := max(vreq.minSequence, vreq.state.LastSeenSequence, runningSeq)
	if maxSeq < feedFloor {
		return refuse(ReasonRollback, fmt.Sprintf("channel max sequence %d is below floor %d", maxSeq, feedFloor), nil)
	}
	return nil
}

func isEquivocatedTarget(target release.Target, state State) bool {
	if state.LastSeenSequence <= 0 || state.LastSeenDigest == "" {
		return false
	}
	return target.Custom.Sequence == state.LastSeenSequence && target.Digest() != state.LastSeenDigest
}

func selectRevocationRecovery(
	candidates []targetCandidate,
	vreq validatedRequest,
	revocations release.RevocationList,
	revEntry release.Revocation,
	runningSeq int64,
) ([]targetCandidate, error) {
	nonRevoked := filterNonRevoked(candidates, revocations)
	if len(nonRevoked) == 0 {
		return nil, refuse(ReasonRevoked, "all available releases on channel are revoked", nil)
	}
	if !vreq.hasRunningVer {
		best := pickHighestSequence(nonRevoked)
		best.slot = slotSingle
		return []targetCandidate{best}, nil
	}
	return selectVersionedRevocationRecovery(nonRevoked, vreq, revEntry, runningSeq)
}

func selectVersionedRevocationRecovery(
	nonRevoked []targetCandidate,
	vreq validatedRequest,
	revEntry release.Revocation,
	runningSeq int64,
) ([]targetCandidate, error) {
	floor := max(vreq.minSequence, revEntry.MinReplacementSequence)
	if buckets := selectTwoMinorBuckets(nonRevoked, vreq.runningVer, func(c targetCandidate) bool {
		return CompareSemVer(c.ver, vreq.runningVer) >= 0 && c.target.Custom.Sequence >= floor
	}); len(buckets) > 0 {
		return buckets, nil
	}
	if allowsSequenceReset(revEntry, runningSeq, vreq.state.LastSeenSequence) {
		best := pickHighestSequence(nonRevoked)
		best.slot = slotSingle
		return []targetCandidate{best}, nil
	}
	return nil, refuse(ReasonRollback, fmt.Sprintf("no replacement release >= %s meets minimum sequence %d", vreq.runningVer, floor), nil)
}

func allowsSequenceReset(revEntry release.Revocation, runningSeq, lastSeenSeq int64) bool {
	revokedSeq := max(revEntry.Sequence, runningSeq, lastSeenSeq)
	return revokedSeq > 0 && revEntry.MinReplacementSequence <= revokedSeq
}

func filterNonRevoked(candidates []targetCandidate, revocations release.RevocationList) []targetCandidate {
	out := make([]targetCandidate, 0, len(candidates))
	for _, c := range candidates {
		if !revocations.IsRevoked(c.target.Digest()) {
			out = append(out, c)
		}
	}
	return out
}

func selectNormalCandidates(candidates []targetCandidate, vreq validatedRequest, runningSeq int64) []targetCandidate {
	if !vreq.hasRunningVer {
		best := pickHighestSequence(candidates)
		best.slot = slotSingle
		return []targetCandidate{best}
	}
	return selectTwoMinorBuckets(candidates, vreq.runningVer, func(c targetCandidate) bool {
		return isEligibleNormalCandidate(c, vreq, runningSeq)
	})
}

func isEligibleNormalCandidate(c targetCandidate, vreq validatedRequest, runningSeq int64) bool {
	if CompareSemVer(c.ver, vreq.runningVer) < 0 {
		return false
	}
	if c.target.Custom.Sequence < vreq.minSequence {
		return false
	}
	if runningSeq > 0 {
		return c.target.Custom.Sequence > runningSeq
	}
	return CompareSemVer(c.ver, vreq.runningVer) > 0
}

func selectTwoMinorBuckets(
	candidates []targetCandidate,
	runningVer SemVer,
	eligible func(targetCandidate) bool,
) []targetCandidate {
	var sameMinor, nextMinor *targetCandidate
	for _, c := range candidates {
		if !eligible(c) {
			continue
		}
		if SameMinor(c.ver, runningVer) {
			sameMinor = pickNewerCandidate(sameMinor, c, slotSameMinor)
		} else {
			nextMinor = pickNewerCandidate(nextMinor, c, slotNextMinor)
		}
	}
	return orderedBuckets(sameMinor, nextMinor)
}

func orderedBuckets(sameMinor, nextMinor *targetCandidate) []targetCandidate {
	var out []targetCandidate
	if sameMinor != nil {
		out = append(out, *sameMinor)
	}
	if nextMinor != nil {
		out = append(out, *nextMinor)
	}
	return out
}

func pickNewerCandidate(best *targetCandidate, cand targetCandidate, slot candidateSlot) *targetCandidate {
	if best == nil || isNewerCandidate(cand, *best) {
		cand.slot = slot
		copyCand := cand
		return &copyCand
	}
	return best
}

func isNewerCandidate(a, b targetCandidate) bool {
	if cmpVer := CompareSemVer(a.ver, b.ver); cmpVer != 0 {
		return cmpVer > 0
	}
	return a.target.Custom.Sequence > b.target.Custom.Sequence
}

func pickHighestSequence(candidates []targetCandidate) targetCandidate {
	best := candidates[0]
	for _, c := range candidates[1:] {
		if c.target.Custom.Sequence > best.target.Custom.Sequence {
			best = c
		}
	}
	return best
}

type rawTargetEnvelope struct {
	Path   string            `json:"path"`
	Length int64             `json:"length"`
	Hashes map[string]string `json:"hashes"`
	Custom json.RawMessage   `json:"custom"`
}

func parseTUFTarget(path string, tf *metadata.TargetFiles, runningUpdater int) (targetCandidate, error) {
	if tf.Custom == nil {
		return targetCandidate{}, refuse(ReasonInvalidManifest, fmt.Sprintf("target %q missing custom metadata", path), release.ErrInvalidTarget)
	}
	raw, err := encodeTargetEnvelope(path, tf)
	if err != nil {
		return targetCandidate{}, err
	}
	parsed, err := release.ParseTargetForUpdater(raw, runningUpdater)
	if err != nil {
		return handleTargetParseError(path, tf, raw, err)
	}
	ver, err := ParseSemVer(parsed.Custom.Version)
	if err != nil {
		return targetCandidate{}, refuse(ReasonInvalidManifest, "invalid target version", err)
	}
	return targetCandidate{path: path, target: parsed, tuf: tf, ver: ver}, nil
}

func encodeTargetEnvelope(path string, tf *metadata.TargetFiles) ([]byte, error) {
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
		return nil, refuse(ReasonInvalidManifest, "encode target envelope", err)
	}
	return raw, nil
}

func handleTargetParseError(path string, tf *metadata.TargetFiles, raw []byte, cause error) (targetCandidate, error) {
	if !errors.Is(cause, release.ErrUpdaterTooOld) {
		return targetCandidate{}, refuse(ReasonInvalidManifest, "invalid TUF target metadata", cause)
	}
	var partial release.Target
	if err := json.Unmarshal(raw, &partial); err != nil {
		return targetCandidate{}, refuse(ReasonInvalidManifest, "invalid TUF target metadata", err)
	}
	ver, err := ParseSemVer(partial.Custom.Version)
	if err != nil {
		return targetCandidate{}, refuse(ReasonInvalidManifest, "invalid target version", err)
	}
	if partial.Custom.Sequence < 1 {
		return targetCandidate{}, refuse(ReasonInvalidManifest, "invalid target sequence", release.ErrInvalidTarget)
	}
	return targetCandidate{
		path:       path,
		target:     partial,
		tuf:        tf,
		ver:        ver,
		updaterErr: refuse(ReasonUpdaterTooOld, "target requires newer updater", cause),
	}, nil
}

func checkRevocationRecoverySequence(
	candidateSeq int64,
	entry release.Revocation,
	revocations release.RevocationList,
	minSequence int64,
	state State,
) error {
	revFloor := revocations.MinSequenceFor(entry.Digest, state.LastSeenSequence)
	floor := max(minSequence, revFloor, entry.MinReplacementSequence)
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
	if isEquivocatedTarget(target, state) {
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
	if shouldSkipSecurityTransition(digest, state, installedRevoked) {
		return nil
	}
	sameMinor, err := isSameMinorTransition(manifest.Version, state.InstalledManifest.Version)
	if err != nil {
		return refuse(ReasonInvalidManifest, "invalid version in security release transition", err)
	}
	if !sameMinor {
		return nil
	}
	if err := manifest.CheckSecurityAgainst(*state.InstalledManifest); err != nil {
		return refuse(ReasonInvalidManifest, "invalid security release transition", err)
	}
	return nil
}

func shouldSkipSecurityTransition(digest release.Digest, state State, installedRevoked bool) bool {
	return state.InstalledManifest == nil || installedRevoked || digest == state.LastSeenDigest
}

func isSameMinorTransition(nextVersion, installedVersion string) (bool, error) {
	nextVer, err := ParseSemVer(nextVersion)
	if err != nil {
		return false, err
	}
	installedVer, err := ParseRunningVersion(installedVersion)
	if err != nil {
		return false, err
	}
	return SameMinor(nextVer, installedVer), nil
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
	index HoldsIndex,
	now time.Time,
) error {
	holdPath, err := HoldPath(digest)
	if err != nil {
		return refuse(ReasonInvalidManifest, "invalid manifest digest for hold lookup", err)
	}
	raw, fetchErr := repo.Fetch(ctx, holdPath, maxHoldBytes)
	if listedSum, listed := index.Holds[digest]; listed {
		return checkListedHold(digest, listedSum, raw, fetchErr, root, now)
	}
	return checkUnlistedHold(digest, raw, fetchErr, root, now)
}

func checkListedHold(
	digest release.Digest,
	listedSum release.Digest,
	raw []byte,
	fetchErr error,
	root *metadata.Metadata[metadata.RootType],
	now time.Time,
) error {
	if fetchErr != nil {
		return classifyListedHoldFetchError(digest, fetchErr)
	}
	if subtle.ConstantTimeCompare([]byte(release.DigestBytes(raw)), []byte(listedSum)) != 1 {
		return unverifiableListedHold(digest, "hold file does not match the sha256 the index lists", nil)
	}
	hold, status := verifySignedHold(raw, digest, root, now)
	switch status {
	case holdActive:
		return heldRefusal(digest, hold)
	case holdExpired:
		return nil
	default:
		return unverifiableListedHold(digest, "hold file fails signature or content verification", nil)
	}
}

func classifyListedHoldFetchError(digest release.Digest, err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errResponseTooLarge) {
		return unverifiableListedHold(digest, "hold file is missing or oversized", err)
	}
	return refuse(ReasonRepositoryUnavailable, "fetch hold status", err)
}

func unverifiableListedHold(digest release.Digest, why string, cause error) error {
	return heldWithoutVerifiedHold(digest, fmt.Sprintf("holds index lists a hold for release %s that could not be verified: %s", digest, why), cause)
}

func heldWithoutVerifiedHold(digest release.Digest, detail string, cause error) error {
	return &RefusalError{
		Reason: ReasonHeld,
		Detail: detail,
		Digest: digest,
		Cause:  cause,
	}
}

func checkUnlistedHold(
	digest release.Digest,
	raw []byte,
	fetchErr error,
	root *metadata.Metadata[metadata.RootType],
	now time.Time,
) error {
	if fetchErr != nil {
		return classifyUnlistedHoldFetchError(digest, fetchErr)
	}
	hold, status := verifySignedHold(raw, digest, root, now)
	if status == holdActive {
		return heldRefusal(digest, hold)
	}
	return nil
}

func classifyUnlistedHoldFetchError(digest release.Digest, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if errors.Is(err, errResponseTooLarge) {
		return heldWithoutVerifiedHold(digest, fmt.Sprintf("hold file for release %s exceeds the size limit and cannot be verified", digest), err)
	}
	return refuse(ReasonRepositoryUnavailable, "fetch hold status", err)
}

func heldRefusal(digest release.Digest, hold Hold) error {
	return &RefusalError{
		Reason: ReasonHeld,
		Detail: fmt.Sprintf("release %s is held until %s: %s", digest, hold.Expires, hold.Reason),
		Hold:   &hold,
		Digest: digest,
	}
}

func buildResult(
	verified []verifiedCandidate,
	refusals []CandidateRefusal,
	tc trustContext,
	installedRevoked bool,
) Result {
	state := tc.state
	state.LastSeenSequence, state.LastSeenDigest = nextLastSeen(verified, tc.state, installedRevoked)
	res := Result{
		Refusals:    refusals,
		Revocations: tc.revocations,
		RootVersion: tc.root.Signed.Version,
		SigsumMode:  tc.sigsum.rootMode,
		State:       state,
		Versions:    tc.versions,
	}
	populateResultCandidates(&res, verified)
	return res
}

func nextLastSeen(verified []verifiedCandidate, prev State, installedRevoked bool) (int64, release.Digest) {
	if len(verified) == 0 {
		return prev.LastSeenSequence, prev.LastSeenDigest
	}
	best := highestSequenceCandidate(verified)
	if installedRevoked || best.Manifest.Sequence > prev.LastSeenSequence {
		return best.Manifest.Sequence, best.Digest
	}
	return prev.LastSeenSequence, prev.LastSeenDigest
}

func highestSequenceCandidate(verified []verifiedCandidate) Candidate {
	best := verified[0].candidate
	for _, vc := range verified[1:] {
		if vc.candidate.Manifest.Sequence > best.Manifest.Sequence {
			best = vc.candidate
		}
	}
	return best
}

func populateResultCandidates(res *Result, verified []verifiedCandidate) {
	if len(verified) == 0 {
		return
	}
	res.Candidates = make([]Candidate, 0, len(verified))
	for _, vc := range verified {
		cand := vc.candidate
		res.Candidates = append(res.Candidates, cand)
		if vc.slot == slotSameMinor {
			copyCand := cand
			res.SameMinor = &copyCand
		}
		if vc.slot == slotNextMinor {
			copyCand := cand
			res.NextMinor = &copyCand
		}
	}
	primary := res.Candidates[0]
	res.Manifest = primary.Manifest
	res.Target = primary.Target
	res.Digest = primary.Digest
	res.RawManifest = primary.RawManifest
	res.Warnings = primary.Warnings
}
