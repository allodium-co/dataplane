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
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

// KeySource supplies the issuer's current signing keys. Fetching, caching
// and refreshing on rotation are the implementation's concern; the checker
// asks once per request and never retries.
type KeySource interface {
	KeySet(ctx context.Context) (jose.JSONWebKeySet, error)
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
	return &Checker{cfg: cfg, keys: keys, replay: replay, now: now}, nil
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
		return domain.AccessToken{}, domain.NewError(domain.ReasonKeySourceUnavailable, "issuer key set is unavailable")
	}
	return domain.VerifyAccessToken(raw, keys, c.cfg, now)
}

// claimProof records the proof as used. A store error denies: without it a
// captured proof could be replayed for its whole lifetime (fail closed).
func (c *Checker) claimProof(ctx context.Context, proof domain.Proof) error {
	first, err := c.replay.FirstUse(ctx, proof.ReplayKey(), domain.ReplayTTL(c.cfg))
	if err != nil {
		return domain.NewError(domain.ReasonReplayStoreUnavailable, "replay store is unavailable")
	}
	if !first {
		return domain.NewError(domain.ReasonProofReplayed, "proof has been used before")
	}
	return nil
}
