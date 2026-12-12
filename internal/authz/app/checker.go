// Package app holds the auth gateway's use case: deciding whether Envoy may
// forward a browser request to a warehouse or the catalog, or a machine
// client's to a warehouse. It composes the pure checks in
// internal/authz/domain with what they cannot do themselves, reading the
// issuer's key set, remembering used proofs, syncing the catalog's
// principals and checking and minting machine credentials, behind the ports
// declared here. No framework imports.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

// KeySource supplies the issuer's current signing keys. Fetching and
// caching are the implementation's concern; the checker asks once per
// request, plus at most one KeyRefresher call when the token's kid is
// unknown.
type KeySource interface {
	KeySet(ctx context.Context) (jose.JSONWebKeySet, error)
}

// KeyRefresher is an optional KeySource capability, found by type
// assertion so a pinned set need not implement it. When a token's kid is in
// no key of the current set, the issuer has most likely rotated in a key
// published after the set was fetched; the checker calls RefreshKeySet once
// and verifies again with what it returns.
//
// Any client can send a token with a made-up kid, so an implementation must
// rate-limit the fetches this causes, shared across callers, and return its
// current set when it declines to fetch. It errors only when it holds no
// usable set, which the checker treats like a KeySet error.
type KeyRefresher interface {
	RefreshKeySet(ctx context.Context) (jose.JSONWebKeySet, error)
}

// ReplayStore remembers DPoP proofs that have been used.
type ReplayStore interface {
	// Claim records the proof key for ttl unless it is already recorded,
	// and counts each first use against owner, a token's SubjectHash, which
	// may spend limit proofs per ttl; a replay is not counted. It must be
	// atomic across replicas, so two racing on one proof cannot both see a
	// first use. A store that has lost what it recorded within the last ttl
	// must answer ClaimWarming until that is over, never ClaimFirstUse.
	Claim(ctx context.Context, key, owner string, ttl time.Duration, limit int) (domain.ProofClaim, error)
}

// Checker decides requests for one data plane.
type Checker struct {
	cfg    domain.Config
	keys   KeySource
	replay ReplayStore
	now    func() time.Time
	// log records why a port failed; the Decision carries only the reason.
	// logs keeps an outage, or a flood of quota denials, from writing a
	// line per request to it.
	log  *slog.Logger
	logs logLimiter
	// identity, when set, syncs the catalog principal for every request
	// to catalogHost (lower case, no port) and every statement submitted to
	// a warehouse; see reachesCatalog.
	identity    *IdentitySync
	catalogHost string
	// tools, when set, decides tool host requests; toolRandom makes their
	// sign-in codes and session IDs. See EnableToolSessions.
	tools      ToolSessionStore
	toolRandom io.Reader
	// activity records the requests the tool path admits; see
	// recordToolActivity.
	activity *ActivityRecorder
	// ruleTables, when set, names the tables with access rules, which the
	// rename guard keeps from being renamed. See EnableRenameGuard.
	ruleTables RuleTables
	// machine, when set, decides Basic requests from machine clients. See
	// EnableMachineAccess.
	machine       *machineAccess
	machineVerify machineVerifyMetrics
}

type machineVerifyMetrics struct {
	ok          atomic.Uint64
	refused     atomic.Uint64
	unavailable atomic.Uint64
}

func (c *Checker) WriteMetrics(w io.Writer) {
	_, _ = fmt.Fprintf(w,
		"# HELP gateway_machine_verify_total Total number of gateway machine credential verifications by outcome.\n"+
			"# TYPE gateway_machine_verify_total counter\n"+
			"gateway_machine_verify_total{outcome=\"ok\"} %d\n"+
			"gateway_machine_verify_total{outcome=\"refused\"} %d\n"+
			"gateway_machine_verify_total{outcome=\"unavailable\"} %d\n",
		c.machineVerify.ok.Load(),
		c.machineVerify.refused.Load(),
		c.machineVerify.unavailable.Load(),
	)
}

// RuleTables names the tables that have access rules.
type RuleTables interface {
	// RuleTables returns every table of catalog that has at least one access
	// rule, as the rule store names it. Its errors are logged, so they must
	// not carry a credential, a table name or a rule.
	RuleTables(ctx context.Context, catalog string) ([]domain.TableName, error)
}

// NewChecker returns a Checker for cfg, with defaults applied. It refuses an
// invalid policy or a missing port, so a misconfigured gateway fails at
// start-up instead of denying (or allowing) every request. now defaults to
// time.Now.
func NewChecker(cfg domain.Config, keys KeySource, replay ReplayStore, now func() time.Time) (*Checker, error) {
	cfg = cfg.WithDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("authz checker: %w", err)
	}
	if keys == nil || replay == nil {
		return nil, errors.New("authz checker: a key source and a replay store are required")
	}
	if now == nil {
		now = time.Now
	}
	return &Checker{
		cfg: cfg, keys: keys, replay: replay, now: now, log: slog.Default(),
		activity: NewActivityRecorder(ToolActivityRetention, toolActivityMaxEntries),
	}, nil
}

// Check decides req. It never returns an error: every failure, including an
// unavailable dependency, is a deny.
//
// A tool host request is decided on the tool path and never reaches the
// DPoP allow: it forwards the user's token, and a tool host is a pod that
// runs user code. The tool path verifies DPoP credentials on the kernel
// status route alone, and forwards none.
//
// A Basic request, once machine access is enabled, is decided on the
// machine path, which swaps the client's credential for a token it mints;
// see checkMachine. Without it, Basic is just another scheme the DPoP path
// refuses.
//
// Once the credentials verify, the request must pass admit.
func (c *Checker) Check(ctx context.Context, req domain.Request) domain.Decision {
	if domain.IsToolRequest(req) {
		return c.checkTool(ctx, req)
	}
	if c.machine != nil && domain.IsBasic(req.Authorization) {
		return c.checkMachine(ctx, req)
	}
	token, err := c.verify(ctx, req)
	if err == nil {
		err = c.admit(ctx, req, token)
	}
	if err != nil {
		return domain.DenyError(err, c.cfg)
	}
	return domain.Allow(token)
}

// admit runs the checks on a browser request whose credentials verified. A
// request to a warehouse host must carry a compute role; a catalog write
// must pass the catalog write guard and, when it is a table rename, the
// rename guard. All of them run after the credentials verify, so they say
// nothing to a caller who has none, and before the identity sync, so a
// refused request never touches Polaris.
func (c *Checker) admit(ctx context.Context, req domain.Request, token domain.AccessToken) error {
	if err := domain.CheckComputeRole(req, token); err != nil {
		return err
	}
	if err := c.guardCatalogWrite(req); err != nil {
		return err
	}
	if err := c.guardRename(ctx, req); err != nil {
		return err
	}
	return c.syncIdentity(ctx, req, token)
}

func (c *Checker) guardCatalogWrite(req domain.Request) error {
	if !c.boundForCatalog(req) {
		return nil
	}
	return domain.CheckCatalogWrite(req)
}

// boundForCatalog reports whether req is for the catalog: its route carries
// the catalog guard mark, or it is to the catalog host whatever its route.
// Either is enough, so a catalog route that lost its mark is still guarded,
// and so is the catalog host before identity sync is enabled on a route that
// has the mark.
func (c *Checker) boundForCatalog(req domain.Request) bool {
	onCatalogHost := c.catalogHost != "" && requestHost(req.Host) == c.catalogHost
	return req.CatalogGuard || onCatalogHost
}

// EnableRenameGuard makes the checker refuse a table rename bound for the
// catalog whose source or destination has access rules, as tables reports
// them. Without it every rename the catalog write guard passes is allowed,
// which is right only where no rule store is configured, so no table can
// have rules. Call it before the checker serves requests; it is not safe to
// call concurrently with Check.
func (c *Checker) EnableRenameGuard(tables RuleTables) error {
	if tables == nil {
		return errors.New("authz checker: rule tables are nil")
	}
	c.ruleTables = tables
	return nil
}

// guardRename runs after guardCatalogWrite has passed req, and reads the
// rule store for a table rename alone. A store error denies: a rename that
// may strip a table of its rules is never assumed fine (fail closed). The
// log names neither the tables nor the catalog.
func (c *Checker) guardRename(ctx context.Context, req domain.Request) error {
	if c.ruleTables == nil || !c.boundForCatalog(req) {
		return nil
	}
	rename, ok, err := domain.CatalogRename(req)
	if !ok || err != nil {
		return err
	}
	protected, err := c.ruleTables.RuleTables(ctx, rename.Catalog)
	if err != nil {
		return c.portFailed(ctx, domain.ReasonRuleStoreUnavailable, "rule store is unavailable", err)
	}
	return domain.CheckRename(rename, protected)
}

// EnableIdentitySync makes the checker sync the token's principal into the
// catalog before it allows a request that will reach Polaris with that token:
// every request to catalogHost, and every statement submitted to a warehouse.
// catalogHost is the bare host, lower case and without a port, e.g.
// catalog.acme.example.com. Call it before the checker serves requests; it is
// not safe to call concurrently with Check.
func (c *Checker) EnableIdentitySync(catalogHost string, sync *IdentitySync) error {
	if sync == nil {
		return errors.New("authz checker: identity sync is nil")
	}
	if !isDNSName(catalogHost) {
		return fmt.Errorf("authz checker: catalog host %q must be a lower-case DNS name without a port", catalogHost)
	}
	c.identity, c.catalogHost = sync, catalogHost
	return nil
}

// syncIdentity runs after verify, and so after the replay claim: a request
// that fails any check, a replayed proof included, never writes to the
// catalog. A sync error denies: an assignment that may be stale is never
// assumed fine (fail closed).
func (c *Checker) syncIdentity(ctx context.Context, req domain.Request, token domain.AccessToken) error {
	if c.identity == nil || !c.reachesCatalog(req) {
		return nil
	}
	if token.Subject == "" {
		return domain.NewError(domain.ReasonTokenMalformed, "access token has no sub to name the catalog principal")
	}
	if err := c.identity.Sync(ctx, token.Subject, Identity{
		Groups: token.Groups, CatalogAdmin: token.CatalogAdmin(), WorkspaceSession: token.HasAnyRole(string(tokenclaims.RoleWorkspaceViewer)) && !token.Kernel,
	}); err != nil {
		return c.portFailed(ctx, domain.ReasonIdentitySyncUnavailable, "catalog identity sync is unavailable", err)
	}
	return nil
}

// reachesCatalog reports whether Polaris will act on req's token, so the
// principal's role assignments must match the token first. Polaris refuses a
// token that requests a role not assigned to the principal, so a group the
// user newly joined needs its role assigned before the request reaches
// Polaris; and a user the IdP has removed from a group must lose that
// group's role, which the sync revokes.
//
// A catalog request carries the token to Polaris itself. A warehouse passes
// it on as the extra credential Allow sets, and Trino binds that credential
// to a query when the statement is submitted: a POST. The GETs that page
// through results and the DELETE that cancels reuse the query's session and
// call Polaris with nothing new, so syncing them would only add a Polaris
// round trip per page.
//
// The gateway forwards to the catalog host or to a warehouse host and to
// nothing else, so every host other than the catalog's is treated as a
// warehouse rather than matched by name. Matching generously is the safe
// direction: a needless match costs only an idempotent sync, while a missed
// one would let a stale assignment through to Polaris.
func (c *Checker) reachesCatalog(req domain.Request) bool {
	return requestHost(req.Host) == c.catalogHost || strings.EqualFold(req.Method, "POST")
}

// requestHost reduces a Host header to the bare host compared with the
// catalog host: lower case, with any port and trailing dot removed.
// Normalising generously is the safe direction: a needless match costs only
// an idempotent sync, while a missed one would let a stale assignment
// through to the catalog.
func requestHost(h string) string {
	h = strings.ToLower(h)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

// isDNSName reports whether name is a lower-case DNS name: dot-separated
// labels of a-z, 0-9 and '-', none empty, longer than 63 bytes, or starting
// or ending with '-', and 253 bytes at most in all.
func isDNSName(name string) bool {
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !isDNSLabel(label) {
			return false
		}
	}
	return true
}

func isDNSLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	return strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
}

// verify runs the checks cheapest and most structural first. The replay
// store is touched last, so a request that fails any other check never
// writes a key to it.
func (c *Checker) verify(ctx context.Context, req domain.Request) (domain.AccessToken, error) {
	creds, err := domain.Precheck(req, c.cfg)
	if err != nil {
		return domain.AccessToken{}, err
	}
	now := c.now()
	token, err := c.verifyToken(ctx, c.keys, func(keys jose.JSONWebKeySet) (domain.AccessToken, error) {
		return domain.VerifyAccessToken(creds.Token, keys, c.cfg, now)
	})
	if err != nil {
		return domain.AccessToken{}, err
	}
	proof, err := domain.VerifyProof(creds.Proof, req, token, c.cfg, now)
	if err != nil {
		return domain.AccessToken{}, err
	}
	if err := c.claimProof(ctx, proof, token); err != nil {
		return domain.AccessToken{}, err
	}
	return token, nil
}

// tokenVerifier verifies one token against a key set, failing with an error
// wrapping domain.ErrUnknownKeyID when the token's kid is in none of its keys.
type tokenVerifier func(keys jose.JSONWebKeySet) (domain.AccessToken, error)

func (c *Checker) verifyToken(ctx context.Context, src KeySource, verify tokenVerifier) (domain.AccessToken, error) {
	keys, err := src.KeySet(ctx)
	if err != nil {
		return domain.AccessToken{}, c.keySourceUnavailable(ctx, err)
	}
	token, err := verify(keys)
	if !errors.Is(err, domain.ErrUnknownKeyID) {
		return token, err
	}
	return c.verifyWithRefreshedKeys(ctx, src, verify, err)
}

// verifyWithRefreshedKeys retries a token whose kid was unknown, once, with
// a refreshed set. Without a refresher the original denial stands.
func (c *Checker) verifyWithRefreshedKeys(ctx context.Context, src KeySource, verify tokenVerifier, unknownKid error) (domain.AccessToken, error) {
	r, ok := src.(KeyRefresher)
	if !ok {
		return domain.AccessToken{}, unknownKid
	}
	keys, err := r.RefreshKeySet(ctx)
	if err != nil {
		return domain.AccessToken{}, c.keySourceUnavailable(ctx, err)
	}
	return verify(keys)
}

func (c *Checker) keySourceUnavailable(ctx context.Context, err error) error {
	return c.portFailed(ctx, domain.ReasonKeySourceUnavailable, "issuer key set is unavailable", err)
}

// portFailed logs why a port failed and returns the denial for it. The
// Decision carries only the reason code, so without this log an operator
// sees a 503 and nothing about its cause. Port errors come from the key set
// fetch, whose inputs are the jwks_uri and public keys; the replay store,
// whose inputs are hashes of the proof's jkt and jti and of the token's sub;
// the machine credential verifier, whose errors its contract keeps free of
// the secret; the identity store, whose errors IdentitySync wraps without
// the token's sub or groups; and the rule tables, whose errors RuleTables
// keeps free of names and rules. So err never carries a credential. An outage fails
// every request, so the log is rate-limited per reason.
func (c *Checker) portFailed(ctx context.Context, reason domain.Reason, detail string, err error) error {
	c.logLimited(ctx, slog.LevelError, reason, "authz: dependency failed", "err", err)
	return domain.NewError(reason, detail)
}

// claimProof records the proof as used, against the token's subject. A
// store error denies: without it a captured proof could be replayed for its
// whole lifetime (fail closed).
func (c *Checker) claimProof(ctx context.Context, proof domain.Proof, token domain.AccessToken) error {
	owner := token.SubjectHash()
	claim, err := c.replay.Claim(ctx, proof.ReplayKey(), owner, domain.ReplayTTL(c.cfg), c.cfg.ProofsPerSubject)
	if err != nil {
		return c.portFailed(ctx, domain.ReasonReplayStoreUnavailable, "replay store is unavailable", err)
	}
	return c.claimDenial(ctx, claim, owner)
}

// claimDenial is the denial for a claim's outcome, nil for a first use. The
// quota and warming denials are logged, rate-limited, since the response
// alone does not tell an operator which subject is flooding or that Valkey
// came back empty; the subject is named by its hash, never its sub. An
// outcome the checker does not know denies like a store failure.
func (c *Checker) claimDenial(ctx context.Context, claim domain.ProofClaim, owner string) error {
	switch claim.Outcome {
	case domain.ClaimFirstUse:
		return nil
	case domain.ClaimReplayed:
		return domain.NewError(domain.ReasonProofReplayed, "proof has been used before")
	case domain.ClaimOverQuota:
		c.logLimited(ctx, slog.LevelWarn, domain.ReasonReplayQuotaExceeded, "authz: subject is over its proof quota",
			"subject_hash", owner, "retry_after", claim.RetryAfter)
		return domain.NewRetryError(domain.ReasonReplayQuotaExceeded, "subject has spent its proofs for this window", claim.RetryAfter)
	case domain.ClaimWarming:
		c.logLimited(ctx, slog.LevelWarn, domain.ReasonReplayStoreWarming, "authz: replay store is warming after losing its data",
			"retry_after", claim.RetryAfter)
		return domain.NewRetryError(domain.ReasonReplayStoreWarming, "replay store is warming", claim.RetryAfter)
	default:
		return c.portFailed(ctx, domain.ReasonReplayStoreUnavailable, "replay store is unavailable",
			fmt.Errorf("replay store returned unknown outcome %d", claim.Outcome))
	}
}

// logEvery is how often an event that repeats per request is logged: the
// first, then at most one line per reason per logEvery.
const logEvery = 30 * time.Second

// logLimited logs msg at level with reason and attrs, unless a line for
// reason was logged less than logEvery ago. A line carries suppressed, the
// number of events dropped since the line before it.
func (c *Checker) logLimited(ctx context.Context, level slog.Level, reason domain.Reason, msg string, attrs ...any) {
	ok, suppressed := c.logs.allow(reason, c.now())
	if !ok {
		return
	}
	attrs = append([]any{"reason", string(reason)}, attrs...)
	c.log.Log(ctx, level, msg, append(attrs, "suppressed", suppressed)...)
}

// logLimiter decides which events logLimited writes. Its zero value is ready
// to use. It holds one entry per reason, so it stays small.
type logLimiter struct {
	mu   sync.Mutex
	last map[domain.Reason]*logWindow
}

// logWindow is when reason was last logged and how many events have been
// dropped since.
type logWindow struct {
	at         time.Time
	suppressed int
}

// allow reports whether an event for reason at now is logged and, if so,
// how many were dropped since the last line.
func (l *logLimiter) allow(reason domain.Reason, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, seen := l.last[reason]
	if seen && now.Sub(w.at) < logEvery {
		w.suppressed++
		return false, 0
	}
	if !seen {
		if l.last == nil {
			l.last = map[domain.Reason]*logWindow{}
		}
		w = &logWindow{}
		l.last[reason] = w
	}
	suppressed := w.suppressed
	w.at, w.suppressed = now, 0
	return true, suppressed
}
