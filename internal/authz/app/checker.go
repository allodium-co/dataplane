// Package app holds the auth gateway's use case: deciding whether Envoy may
// forward a browser request to a warehouse or the catalog. It composes the
// pure checks in internal/authz/domain with what they cannot do themselves,
// reading the issuer's key set, remembering used proofs and syncing the
// catalog's principals, behind the ports declared here. No framework
// imports.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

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
	// FirstUse records key and reports whether this is its first use within ttl. Implementations must be atomic across replicas (SET NX EX).
	FirstUse(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

// Checker decides requests for one data plane.
type Checker struct {
	cfg    domain.Config
	keys   KeySource
	replay ReplayStore
	now    func() time.Time
	// log records why a port failed; the Decision carries only the reason.
	log *slog.Logger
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
// A catalog write must also pass the catalog write guard. It runs after the
// credentials verify, so it says nothing to a caller who has none, and
// before the identity sync, so a refused write never touches Polaris.
func (c *Checker) Check(ctx context.Context, req domain.Request) domain.Decision {
	if domain.IsToolRequest(req) {
		return c.checkTool(ctx, req)
	}
	token, err := c.verify(ctx, req)
	if err == nil {
		err = c.guardCatalogWrite(req)
	}
	if err == nil {
		err = c.syncIdentity(ctx, req, token)
	}
	if err != nil {
		return domain.DenyError(err, c.cfg)
	}
	return domain.Allow(token)
}

// guardCatalogWrite applies domain.CheckCatalogWrite to a request bound for
// the catalog: one whose route carries the catalog guard mark, or one to the
// catalog host whatever its route. Either is enough, so a catalog route that
// lost its mark is still guarded, and so is the catalog host before identity
// sync is enabled on a route that has the mark.
func (c *Checker) guardCatalogWrite(req domain.Request) error {
	onCatalogHost := c.catalogHost != "" && requestHost(req.Host) == c.catalogHost
	if !req.CatalogGuard && !onCatalogHost {
		return nil
	}
	return domain.CheckCatalogWrite(req)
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
	if err := c.identity.Sync(ctx, token.Subject, token.Groups); err != nil {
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
	token, err := c.verifyToken(ctx, creds.Token, now)
	if err != nil {
		return domain.AccessToken{}, err
	}
	proof, err := domain.VerifyProof(creds.Proof, req, token, c.cfg, now)
	if err != nil {
		return domain.AccessToken{}, err
	}
	if err := c.claimProof(ctx, proof); err != nil {
		return domain.AccessToken{}, err
	}
	return token, nil
}

func (c *Checker) verifyToken(ctx context.Context, raw string, now time.Time) (domain.AccessToken, error) {
	keys, err := c.keys.KeySet(ctx)
	if err != nil {
		return domain.AccessToken{}, c.keySourceUnavailable(ctx, err)
	}
	token, err := domain.VerifyAccessToken(raw, keys, c.cfg, now)
	if !errors.Is(err, domain.ErrUnknownKeyID) {
		return token, err
	}
	return c.verifyWithRefreshedKeys(ctx, raw, now, err)
}

// verifyWithRefreshedKeys retries a token whose kid was unknown, once, with
// a refreshed set. Without a refresher the original denial stands.
func (c *Checker) verifyWithRefreshedKeys(ctx context.Context, raw string, now time.Time, unknownKid error) (domain.AccessToken, error) {
	r, ok := c.keys.(KeyRefresher)
	if !ok {
		return domain.AccessToken{}, unknownKid
	}
	keys, err := r.RefreshKeySet(ctx)
	if err != nil {
		return domain.AccessToken{}, c.keySourceUnavailable(ctx, err)
	}
	return domain.VerifyAccessToken(raw, keys, c.cfg, now)
}

func (c *Checker) keySourceUnavailable(ctx context.Context, err error) error {
	return c.portFailed(ctx, domain.ReasonKeySourceUnavailable, "issuer key set is unavailable", err)
}

// portFailed logs why a port failed and returns the denial for it. The
// Decision carries only the reason code, so without this log an operator
// sees a 503 and nothing about its cause. Port errors come from the key set
// fetch, whose inputs are the jwks_uri and public keys; the replay store,
// whose input is a hash of the proof's jkt and jti; and the identity store,
// whose errors IdentitySync wraps without the token's sub or groups. So err
// never carries a credential.
func (c *Checker) portFailed(ctx context.Context, reason domain.Reason, detail string, err error) error {
	c.log.ErrorContext(ctx, "authz: dependency failed", "reason", string(reason), "err", err)
	return domain.NewError(reason, detail)
}

// claimProof records the proof as used. A store error denies: without it a
// captured proof could be replayed for its whole lifetime (fail closed).
func (c *Checker) claimProof(ctx context.Context, proof domain.Proof) error {
	first, err := c.replay.FirstUse(ctx, proof.ReplayKey(), domain.ReplayTTL(c.cfg))
	if err != nil {
		return c.portFailed(ctx, domain.ReasonReplayStoreUnavailable, "replay store is unavailable", err)
	}
	if !first {
		return domain.NewError(domain.ReasonProofReplayed, "proof has been used before")
	}
	return nil
}
