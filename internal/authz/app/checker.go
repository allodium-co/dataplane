// Package app holds the auth gateway's use case: deciding whether Envoy may
// forward a browser request to a warehouse. It composes the pure checks in
// internal/authz/domain with the two things they cannot do themselves,
// reading the issuer's key set and remembering used proofs, behind the
// ports declared here. No framework imports.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	return &Checker{cfg: cfg, keys: keys, replay: replay, now: now, log: slog.Default()}, nil
}

// Check decides req. It never returns an error: every failure, including an
// unavailable dependency, is a deny.
func (c *Checker) Check(ctx context.Context, req domain.Request) domain.Decision {
	token, err := c.verify(ctx, req)
	if err != nil {
		return domain.Deny(domain.ReasonOf(err), c.cfg)
	}
	return domain.Allow(token)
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
// fetch and the replay store, whose inputs are the jwks_uri, public keys and
// a hash of the proof's jkt and jti, so err never carries a credential.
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
