package app

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

const (
	// machineMintTimeout bounds one mint, its verification included. It is
	// under the ext_authz filter's 6 s timeout, so a hung issuer answers the
	// client with the gateway's 503 rather than Envoy's.
	machineMintTimeout = 5 * time.Second
	// mintBreakerThreshold is how many outages in a row open the breaker.
	mintBreakerThreshold = 5
	// mintBreakerCooldown is how long an open breaker sends no mint to the
	// issuer before it lets one trial through.
	mintBreakerCooldown = 30 * time.Second
	// mintBreakerTrialWait is the Retry-After of a request refused while the
	// breaker's trial mint is in flight: it is over within a mint timeout.
	mintBreakerTrialWait = time.Second
)

// Keys of the machine path's rate-limited log lines. They name log events,
// not denials, and never reach a Decision. Each has its own, so an issuer
// outage logging every request does not hide a credential verifier outage.
const (
	logMachineStale       domain.Reason = "machine_token_stale"
	logMachinePolicy      domain.Reason = "machine_token_policy"
	logMachineShortLived  domain.Reason = "machine_token_short_lived"
	logMachineMintRefused domain.Reason = "machine_mint_refused"
	logMachineMintFailed  domain.Reason = "machine_mint_failed"
)

// machineCache holds the tokens minted for machine clients, keyed by
// domain.MachineCacheKey, so a client's requests do not each cost a mint.
// It holds only tokens that verified, and only until they expire.
type machineCache struct {
	mu      sync.Mutex
	entries map[string]machineEntry
	// revocations counts RevokeMachineClient calls. A mint that sees it
	// change while in flight does not cache its token, which may predate
	// the revocation.
	revocations uint64
	// flight lets one mint per key be in flight.
	flight  singleflight.Group
	breaker mintBreaker
}

// machineEntry is a verified token and when it was minted.
type machineEntry struct {
	token    domain.AccessToken
	mintedAt time.Time
	clientID string
}

func newMachineCache() *machineCache {
	return &machineCache{entries: map[string]machineEntry{}}
}

// fresh reports whether e may be served while the issuer is answering:
// minted less than domain.MachineTokenMaxAge ago and not expired.
func (e machineEntry) fresh(now time.Time) bool {
	return now.Sub(e.mintedAt) < domain.MachineTokenMaxAge && e.live(now)
}

// live reports whether e's token has not expired, the only limit on serving
// it while the issuer is down.
func (e machineEntry) live(now time.Time) bool {
	return now.Before(e.token.Expiry)
}

func (mc *machineCache) get(key string) (machineEntry, bool) {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	e, ok := mc.entries[key]
	return e, ok
}

// fresh returns the entry for key if it is fresh at now.
func (mc *machineCache) fresh(key string, now time.Time) (machineEntry, bool) {
	e, ok := mc.get(key)
	return e, ok && e.fresh(now)
}

// epoch is the revocation count a mint starts under.
func (mc *machineCache) epoch() uint64 {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	return mc.revocations
}

// put caches e under key unless a revocation has happened since epoch, and
// drops every expired entry, so the map holds live tokens only.
func (mc *machineCache) put(key string, e machineEntry, epoch uint64, now time.Time) {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	for k, old := range mc.entries {
		if !old.live(now) {
			delete(mc.entries, k)
		}
	}
	if epoch == mc.revocations && e.live(now) {
		mc.entries[key] = e
	}
}

func (mc *machineCache) evict(key string) {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	delete(mc.entries, key)
}

func (mc *machineCache) revokeClient(clientID string) {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	mc.revocations++
	for k, e := range mc.entries {
		if e.clientID == clientID {
			delete(mc.entries, k)
		}
	}
}

// mintShared returns the token a mint for key produces, starting the mint
// unless one is already in flight. The mint runs on a context detached from
// the request's, so the client that started it hanging up does not fail the
// others waiting on it; each caller stops waiting when its own context ends.
func (c *Checker) mintShared(ctx context.Context, key string, id MachineIdentity) (domain.AccessToken, error) {
	ch := c.machine.cache.flight.DoChan(key, func() (any, error) {
		mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), machineMintTimeout)
		defer cancel()
		token, err := c.mint(mctx, key, id)
		return token, err
	})
	select {
	case r := <-ch:
		token, _ := r.Val.(domain.AccessToken)
		return token, r.Err
	case <-ctx.Done():
		return domain.AccessToken{}, domain.NewError(domain.ReasonMachineBackendUnavailable, "request ended while waiting for a token mint")
	}
}

// mint is the one mint in flight for key. It looks at the cache again
// first, since a mint that finished between the caller's look and this one
// has left a fresh token there.
func (c *Checker) mint(ctx context.Context, key string, id MachineIdentity) (domain.AccessToken, error) {
	cache := c.machine.cache
	if e, ok := cache.fresh(key, c.now()); ok {
		return e.token, nil
	}
	if wait, ok := cache.breaker.allow(c.now()); !ok {
		return c.serveStale(ctx, key, wait)
	}
	epoch := cache.epoch()
	raw, err := c.machine.tokens.Mint(ctx, id)
	if err != nil {
		return c.mintFailed(ctx, key, id, err)
	}
	cache.breaker.success()
	minted := c.now()
	token, err := c.verifyMinted(ctx, raw, id, minted)
	if domain.ReasonOf(err) == domain.ReasonMachineAccessDenied {
		cache.evict(key)
	}
	if err != nil {
		return domain.AccessToken{}, err
	}
	cache.put(key, machineEntry{token: token, mintedAt: minted, clientID: id.ClientID}, epoch, minted)
	return token, nil
}

// mintFailed is the outcome of a mint that failed. A refusal is the issuer
// answering, so it closes the breaker rather than counting toward it, and
// it evicts every token cached for the client, under any of its secrets:
// the issuer no longer stands behind the client. An
// outage counts toward the breaker and falls back on the cached token.
func (c *Checker) mintFailed(ctx context.Context, key string, id MachineIdentity, err error) (domain.AccessToken, error) {
	cache := c.machine.cache
	if errors.Is(err, ErrTokenRefused) {
		cache.breaker.success()
		cache.revokeClient(id.ClientID)
		c.logLimited(ctx, slog.LevelWarn, logMachineMintRefused, "authz: token issuer refused a machine client the credential verifier accepted",
			"client_id", id.ClientID, "err", err)
		return domain.AccessToken{}, domain.MachineDenied(domain.ReasonTokenRefused, "token issuer refused the machine identity")
	}
	cache.breaker.failure(c.now())
	c.logLimited(ctx, slog.LevelError, logMachineMintFailed, "authz: machine token mint failed", "err", err)
	return c.serveStale(ctx, key, 0)
}

// serveStale returns the token cached under key while it has not expired,
// however old, when no fresh one can be minted: the credential was just
// verified, so only the issuer is missing. Without one the request is a 503,
// with retryAfter as its Retry-After when it is set.
func (c *Checker) serveStale(ctx context.Context, key string, retryAfter time.Duration) (domain.AccessToken, error) {
	if e, ok := c.machine.cache.get(key); ok && e.live(c.now()) {
		c.logLimited(ctx, slog.LevelWarn, logMachineStale, "authz: serving a cached machine token while the token issuer is unavailable")
		return e.token, nil
	}
	if retryAfter > 0 {
		return domain.AccessToken{}, domain.NewRetryError(domain.ReasonMachineBackendUnavailable, "token issuer is unavailable", retryAfter)
	}
	return domain.AccessToken{}, domain.NewError(domain.ReasonMachineBackendUnavailable, "token issuer is unavailable")
}

// verifyMinted checks a freshly minted token against the machine policy,
// with the same one-shot key refresh for an unknown kid as a browser token.
// A token that fails is a misprovisioned client or issuer, so it is logged
// at error level, and never cached; mint evicts the token cached before it
// too, since the issuer no longer mints one the policy accepts. One that
// expires sooner than expected is served, with a warning.
func (c *Checker) verifyMinted(ctx context.Context, raw string, id MachineIdentity, minted time.Time) (domain.AccessToken, error) {
	m := c.machine
	token, err := c.verifyToken(ctx, m.keys, func(keys jose.JSONWebKeySet) (domain.AccessToken, error) {
		return domain.VerifyMachineToken(raw, keys, m.policy, id.ClientID, minted)
	})
	if domain.ReasonOf(err) == domain.ReasonMachineAccessDenied {
		c.logLimited(ctx, slog.LevelError, logMachinePolicy, "authz: minted machine token fails the machine policy",
			"client_id", id.ClientID, "cause", string(domain.CauseOf(err)))
	}
	if err != nil {
		return domain.AccessToken{}, err
	}
	if lifetime := token.Expiry.Sub(minted); lifetime < domain.MachineTokenMinLifetime {
		c.logLimited(ctx, slog.LevelWarn, logMachineShortLived, "authz: minted machine token expires sooner than expected",
			"client_id", id.ClientID, "lifetime", lifetime)
	}
	return token, nil
}

// mintBreaker stops minting for a while once the issuer has failed
// mintBreakerThreshold times in a row, so an issuer outage is not met with
// a mint per request. Only outages count: a refusal is the issuer answering.
type mintBreaker struct {
	mu       sync.Mutex
	failures int
	// openUntil is when an open breaker lets a trial mint through.
	openUntil time.Time
	// trial is set while the one mint an expired open breaker lets through
	// is in flight.
	trial bool
}

// allow reports whether a mint may go to the issuer at now, and when it may
// not, how long until one may.
func (b *mintBreaker) allow(now time.Time) (time.Duration, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.failures < mintBreakerThreshold:
		return 0, true
	case now.Before(b.openUntil):
		return b.openUntil.Sub(now), false
	case b.trial:
		return mintBreakerTrialWait, false
	}
	b.trial = true
	return 0, true
}

// success closes the breaker.
func (b *mintBreaker) success() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures, b.trial = 0, false
}

// failure counts an outage at now, opening the breaker, or reopening it
// after a failed trial, once there have been enough in a row.
func (b *mintBreaker) failure(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures++
	b.trial = false
	if b.failures >= mintBreakerThreshold {
		b.openUntil = now.Add(mintBreakerCooldown)
	}
}
