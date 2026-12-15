package releaseverifier

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
)

const (
	DefaultSecuritySoak = 72 * time.Hour
	DefaultFeatureSoak  = 7 * 24 * time.Hour
	DefaultRing         = release.RingStandard
	DefaultMaxClockSkew = 5 * time.Minute

	WaitReasonSoak          = "soak"
	WaitReasonApproval      = "approval"
	WaitReasonCosign        = "cosign"
	WaitReasonClockSkew     = "clock_skew"
	WaitReasonManualVersion = "manual_version"
	WaitReasonRequirements  = "requirements"
)

type ReleaseApprovalReader interface {
	List(ctx context.Context) ([]ReleaseApproval, error)
}

type ServerClock interface {
	ServerTime(ctx context.Context) (time.Time, error)
}

type K8sServerClock struct {
	client    *k8sclient.Client
	namespace string
}

func NewK8sServerClock(client *k8sclient.Client, namespace string) *K8sServerClock {
	return &K8sServerClock{
		client:    client,
		namespace: namespace,
	}
}

func (c *K8sServerClock) ServerTime(ctx context.Context) (time.Time, error) {
	if c == nil || c.client == nil {
		return time.Time{}, errors.New("k8s client is required")
	}
	path := "/apis/" + APIVersion + "/namespaces/" + url.PathEscape(c.namespace) + "/" + ReleaseResource
	return c.client.GetResponseDate(ctx, path)
}

func CosignPayload(digest release.Digest, sequence int64) []byte {
	return []byte(fmt.Sprintf("%s\n%d\n", digest, sequence))
}

func ParseCosignPublicKeysPEM(pems []string) ([]crypto.PublicKey, error) {
	var keys []crypto.PublicKey
	for _, raw := range pems {
		parsed, err := parseCosignPEMBlocks(raw)
		if err != nil {
			return nil, err
		}
		keys = append(keys, parsed...)
	}
	return keys, nil
}

func parseCosignPEMBlocks(raw string) ([]crypto.PublicKey, error) {
	rest := bytes.TrimSpace([]byte(raw))
	if len(rest) == 0 {
		return nil, errors.New("empty cosign public key PEM")
	}
	var keys []crypto.PublicKey
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("cosign public key contains non-PEM data")
		}
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("malformed cosign public key PEM")
		}
		pub, err := parseCosignPEMBlock(block)
		if err != nil {
			return nil, err
		}
		keys = append(keys, pub)
		rest = bytes.TrimSpace(next)
	}
	return keys, nil
}

func parseCosignPEMBlock(block *pem.Block) (crypto.PublicKey, error) {
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("unsupported cosign PEM block type %q", block.Type)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse cosign public key: %w", err)
	}
	if err := validateCosignPublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

func validateCosignPublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return fmt.Errorf("unsupported ECDSA curve %s", k.Curve.Params().Name)
		}
		return nil
	case ed25519.PublicKey:
		return nil
	default:
		return fmt.Errorf("unsupported cosign public key type %T", pub)
	}
}

func VerifyCosignature(digest release.Digest, sequence int64, b64Sig string, keys []crypto.PublicKey) bool {
	sig, ok := decodeBase64Signature(b64Sig)
	if !ok || len(keys) == 0 {
		return false
	}
	payload := CosignPayload(digest, sequence)
	for _, key := range keys {
		if verifyCosignWithKey(payload, sig, key) {
			return true
		}
	}
	return false
}

func decodeBase64Signature(b64Sig string) ([]byte, bool) {
	trimmed := strings.TrimSpace(b64Sig)
	if trimmed == "" {
		return nil, false
	}
	sig, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(sig) == 0 {
		return nil, false
	}
	return sig, true
}

func verifyCosignWithKey(payload, sig []byte, key crypto.PublicKey) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return verifyECDSACosign(payload, sig, k)
	case ed25519.PublicKey:
		return ed25519.Verify(k, payload, sig)
	default:
		return false
	}
}

func verifyECDSACosign(payload, sig []byte, key *ecdsa.PublicKey) bool {
	switch key.Curve {
	case elliptic.P256():
		sum := sha256.Sum256(payload)
		return ecdsa.VerifyASN1(key, sum[:], sig)
	case elliptic.P384():
		sum := sha512.Sum384(payload)
		return ecdsa.VerifyASN1(key, sum[:], sig)
	default:
		return false
	}
}

func SignCosignPayload(digest release.Digest, sequence int64, signer crypto.Signer) (string, error) {
	if signer == nil {
		return "", errors.New("cosign signer is required")
	}
	payload := CosignPayload(digest, sequence)
	sig, err := signCosignBytes(payload, signer)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

func signCosignBytes(payload []byte, signer crypto.Signer) ([]byte, error) {
	switch pub := signer.Public().(type) {
	case *ecdsa.PublicKey:
		return signECDSACosign(payload, pub, signer)
	case ed25519.PublicKey:
		return signer.Sign(rand.Reader, payload, crypto.Hash(0))
	default:
		return nil, fmt.Errorf("unsupported cosign signer key type %T", pub)
	}
}

func signECDSACosign(payload []byte, pub *ecdsa.PublicKey, signer crypto.Signer) ([]byte, error) {
	switch pub.Curve {
	case elliptic.P256():
		sum := sha256.Sum256(payload)
		return signer.Sign(rand.Reader, sum[:], crypto.SHA256)
	case elliptic.P384():
		sum := sha512.Sum384(payload)
		return signer.Sign(rand.Reader, sum[:], crypto.SHA384)
	default:
		return nil, fmt.Errorf("unsupported ECDSA curve %s", pub.Curve.Params().Name)
	}
}

type U2PolicyGateConfig struct {
	PinnedRootFingerprint string

	Approvals         ReleaseApprovalReader
	ServerClock       ServerClock
	Ring              release.Ring
	ReleaseVersion    string
	RunningVersion    string
	InstalledManifest *release.Manifest
	SecuritySoak      *time.Duration
	FeatureSoak       *time.Duration
	ApprovalSoak      *time.Duration
	MaxClockSkew      time.Duration
	CosignPublicKeys  []string
}

type U2PolicyGate struct {
	pinnedFingerprint string

	approvals         ReleaseApprovalReader
	serverClock       ServerClock
	ring              release.Ring
	releaseVersion    string
	runningVersion    string
	installedManifest *release.Manifest
	securitySoak      time.Duration
	featureSoak       time.Duration
	approvalSoak      time.Duration
	maxClockSkew      time.Duration
	cosignKeys        []crypto.PublicKey
}

type soakDurations struct {
	security time.Duration
	feature  time.Duration
	approval time.Duration
}

func NewU2PolicyGate(cfg U2PolicyGateConfig) (*U2PolicyGate, error) {
	ring, err := resolveRing(cfg.Ring)
	if err != nil {
		return nil, err
	}
	soaks, err := resolveSoakDurations(cfg)
	if err != nil {
		return nil, err
	}
	maxSkew, err := resolveMaxClockSkew(cfg.MaxClockSkew)
	if err != nil {
		return nil, err
	}
	keys, err := ParseCosignPublicKeysPEM(cfg.CosignPublicKeys)
	if err != nil {
		return nil, err
	}
	return &U2PolicyGate{
		pinnedFingerprint: cfg.PinnedRootFingerprint,
		approvals:         cfg.Approvals,
		serverClock:       cfg.ServerClock,
		ring:              ring,
		releaseVersion:    strings.TrimSpace(cfg.ReleaseVersion),
		runningVersion:    strings.TrimSpace(cfg.RunningVersion),
		installedManifest: cfg.InstalledManifest,
		securitySoak:      soaks.security,
		featureSoak:       soaks.feature,
		approvalSoak:      soaks.approval,
		maxClockSkew:      maxSkew,
		cosignKeys:        keys,
	}, nil
}

func resolveRing(ring release.Ring) (release.Ring, error) {
	if ring == "" {
		return DefaultRing, nil
	}
	if !ring.Valid() {
		return "", fmt.Errorf("invalid rollout ring %q", ring)
	}
	return ring, nil
}

func resolveSoakDurations(cfg U2PolicyGateConfig) (soakDurations, error) {
	sec, err := resolveSoakOverride("security", cfg.SecuritySoak, DefaultSecuritySoak)
	if err != nil {
		return soakDurations{}, err
	}
	feat, err := resolveSoakOverride("feature", cfg.FeatureSoak, DefaultFeatureSoak)
	if err != nil {
		return soakDurations{}, err
	}
	app, err := resolveSoakOverride("approval", cfg.ApprovalSoak, DefaultApprovalSoak)
	if err != nil {
		return soakDurations{}, err
	}
	return soakDurations{security: sec, feature: feat, approval: app}, nil
}

func resolveSoakOverride(name string, override *time.Duration, fallback time.Duration) (time.Duration, error) {
	if override == nil {
		return fallback, nil
	}
	if *override < 0 {
		return 0, fmt.Errorf("%s soak must be non-negative", name)
	}
	return *override, nil
}

func resolveMaxClockSkew(skew time.Duration) (time.Duration, error) {
	if skew < 0 {
		return 0, errors.New("max clock skew must be non-negative")
	}
	if skew == 0 {
		return DefaultMaxClockSkew, nil
	}
	return skew, nil
}

type approvalLookup struct {
	approvals []ReleaseApproval
	matched   ReleaseApproval
	found     bool
	loadErr   bool
}

func (g *U2PolicyGate) Evaluate(
	ctx context.Context,
	policy UpdatePolicy,
	manifest release.Manifest,
	manifestDigest release.Digest,
	firstVerifiedAt, now time.Time,
) PolicyGateDecision {
	lookup := g.lookupApprovals(ctx, manifestDigest)
	evalNow, clockSkewed := g.checkServerClock(ctx, now)
	decision := PolicyGateDecision{
		Ring:         g.ring,
		Cosigned:     g.isCosigned(lookup, manifestDigest, manifest.Sequence),
		ClockSkewed:  clockSkewed,
		ApprovalName: matchedApprovalName(lookup),
	}
	if policy == UpdatePolicyManual {
		return g.evaluateManual(decision, manifest, lookup)
	}
	return g.evaluateAutomatic(decision, policy, manifest, lookup, firstVerifiedAt, evalNow)
}

func (g *U2PolicyGate) evaluateManual(
	decision PolicyGateDecision,
	manifest release.Manifest,
	lookup approvalLookup,
) PolicyGateDecision {
	if g.releaseVersion == "" || manifest.Version != g.releaseVersion {
		decision.WaitingFor = appendCommonWaitReasons([]string{WaitReasonManualVersion}, decision)
		return decision
	}
	decision.SoakSatisfied = true
	needsApproval := hasIrreversibleMigration(manifest.Migrations)
	decision.Approved = approvalSatisfied(needsApproval, lookup)
	decision.WaitingFor = buildWaitingFor(decision)
	return decision
}

func (g *U2PolicyGate) evaluateAutomatic(
	decision PolicyGateDecision,
	policy UpdatePolicy,
	manifest release.Manifest,
	lookup approvalLookup,
	firstVerifiedAt, now time.Time,
) PolicyGateDecision {
	effKind := effectiveReleaseKind(manifest, g.installedManifest, g.runningVersion)
	needsApproval, known := policyNeedsApproval(policy, effKind, hasIrreversibleMigration(manifest.Migrations))
	if !known {
		decision.WaitingFor = buildWaitingFor(decision)
		return decision
	}
	decision.Approved = approvalSatisfied(needsApproval, lookup)
	g.applySoak(&decision, manifest, effKind, needsApproval, lookup, firstVerifiedAt, now)
	decision.WaitingFor = buildWaitingFor(decision)
	return decision
}

type InstalledRelease struct {
	Version  string         `json:"version"`
	Sequence int64          `json:"sequence"`
	Digest   release.Digest `json:"digest"`
}

func ReleaseNeedsApproval(policy UpdatePolicy, _ *InstalledRelease, candidate release.Manifest) bool {
	switch policy {
	case UpdatePolicyManual, UpdatePolicySecurityAuto, UpdatePolicyAuto:
		return hasIrreversibleMigration(candidate.Migrations)
	default:
		return true
	}
}

func EvaluateRequirements(req release.Requirements, running Config) RequirementsStatus {
	return evaluateRequirements(req, running)
}

func policyNeedsApproval(policy UpdatePolicy, effKind release.Kind, hasIrreversible bool) (bool, bool) {
	switch policy {
	case UpdatePolicyApprove:
		return true, true
	case UpdatePolicySecurityAuto:
		return hasIrreversible || effKind != release.KindSecurity, true
	case UpdatePolicyAuto:
		return hasIrreversible, true
	default:
		return false, false
	}
}

func (g *U2PolicyGate) applySoak(
	decision *PolicyGateDecision,
	manifest release.Manifest,
	effKind release.Kind,
	needsApproval bool,
	lookup approvalLookup,
	firstVerifiedAt, now time.Time,
) {
	if g.isFreshInstall() {
		decision.SoakSatisfied = true
		return
	}
	baseSoak := g.baseSoakDuration(effKind, needsApproval)
	ringDelayHours := resolveRingDelayHours(manifest.Rollout, g.ring, effKind)
	decision.RingDelayHours = ringDelayHours
	if firstVerifiedAt.IsZero() {
		if approvalSkipsSoak(lookup) {
			decision.SoakSatisfied = true
			decision.SkipSoak = true
		}
		return
	}
	soakEndsAt := firstVerifiedAt.UTC().Add(totalSoakDuration(baseSoak, ringDelayHours))
	decision.SoakEndsAt = soakEndsAt
	if approvalSkipsSoak(lookup) {
		decision.SoakSatisfied = true
		decision.SkipSoak = true
		return
	}
	decision.SoakSatisfied = !now.UTC().Before(soakEndsAt)
}

func totalSoakDuration(base time.Duration, ringDelayHours int) time.Duration {
	if ringDelayHours <= 0 {
		return base
	}
	maxHours := int64(math.MaxInt64-base) / int64(time.Hour)
	if int64(ringDelayHours) >= maxHours {
		return time.Duration(math.MaxInt64)
	}
	return base + time.Duration(ringDelayHours)*time.Hour
}

func (g *U2PolicyGate) isFreshInstall() bool {
	return g.runningVersion == "" && g.installedManifest == nil
}

func (g *U2PolicyGate) baseSoakDuration(effKind release.Kind, needsApproval bool) time.Duration {
	if needsApproval {
		return g.approvalSoak
	}
	if effKind == release.KindSecurity {
		return g.securitySoak
	}
	return g.featureSoak
}

func resolveRingDelayHours(rollout *release.Rollout, ring release.Ring, effKind release.Kind) int {
	if effKind == release.KindSecurity || rollout == nil || rollout.RingDelayHours == nil {
		return 0
	}
	hours := rollout.RingDelayHours[ring]
	if hours <= 0 {
		return 0
	}
	return hours
}

func (g *U2PolicyGate) lookupApprovals(ctx context.Context, digest release.Digest) approvalLookup {
	if g.approvals == nil {
		return approvalLookup{}
	}
	list, err := g.approvals.List(ctx)
	if err != nil {
		return approvalLookup{loadErr: true}
	}
	list = ApprovalsUnderPinnedRoot(list, g.pinnedFingerprint)
	matched, found := FindMatchingApproval(list, digest)
	return approvalLookup{
		approvals: list,
		matched:   matched,
		found:     found,
	}
}

func (g *U2PolicyGate) isCosigned(lookup approvalLookup, digest release.Digest, sequence int64) bool {
	if len(g.cosignKeys) == 0 {
		return true
	}
	if lookup.loadErr {
		return false
	}
	return HasValidCosignature(lookup.approvals, digest, sequence, g.cosignKeys)
}

func HasValidCosignature(approvals []ReleaseApproval, digest release.Digest, sequence int64, keys []crypto.PublicKey) bool {
	if digest == "" {
		return false
	}
	want := string(digest)
	for _, a := range approvals {
		if a.Spec.Digest != want || strings.TrimSpace(a.Spec.Cosignature) == "" {
			continue
		}
		if VerifyCosignature(digest, sequence, a.Spec.Cosignature, keys) {
			return true
		}
	}
	return false
}

func (g *U2PolicyGate) checkServerClock(ctx context.Context, now time.Time) (time.Time, bool) {
	if g.serverClock == nil {
		return now.UTC(), false
	}
	serverTime, err := g.serverClock.ServerTime(ctx)
	if err != nil {
		return now.UTC(), true
	}
	serverUTC := serverTime.UTC()
	if absDuration(now.UTC().Sub(serverUTC)) > g.maxClockSkew {
		return serverUTC, true
	}
	return serverUTC, false
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func hasIrreversibleMigration(migrations []release.Migration) bool {
	for _, m := range migrations {
		if m.Class == release.MigrationIrreversible {
			return true
		}
	}
	return false
}

func approvalSatisfied(needsApproval bool, lookup approvalLookup) bool {
	return !needsApproval || (!lookup.loadErr && lookup.found)
}

func approvalSkipsSoak(lookup approvalLookup) bool {
	return !lookup.loadErr && lookup.found && lookup.matched.Spec.SkipSoak
}

func matchedApprovalName(lookup approvalLookup) string {
	if lookup.loadErr || !lookup.found {
		return ""
	}
	return lookup.matched.Metadata.Name
}

func buildWaitingFor(d PolicyGateDecision) []string {
	var waiting []string
	if !d.SoakSatisfied {
		waiting = append(waiting, WaitReasonSoak)
	}
	if !d.Approved {
		waiting = append(waiting, WaitReasonApproval)
	}
	return appendCommonWaitReasons(waiting, d)
}

func appendCommonWaitReasons(waiting []string, d PolicyGateDecision) []string {
	if !d.Cosigned {
		waiting = append(waiting, WaitReasonCosign)
	}
	if d.ClockSkewed {
		waiting = append(waiting, WaitReasonClockSkew)
	}
	return waiting
}
