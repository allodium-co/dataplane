// Package replay is the auth gateway's replay store on Valkey: it remembers
// which DPoP proofs have been used so a captured proof cannot be sent twice.
// It implements app.ReplayStore. Valkey is shared by every gateway replica,
// so a proof used at one replica is rejected at all of them.
//
// Valkey runs without persistence, so a restart (or a FLUSHALL) comes back
// empty, and every proof used in the last replay window would pass as unused
// once more. The store fails closed instead: a warm marker, a key with no
// TTL, is written once; when it is missing the store has lost what it knew,
// and it refuses every claim as warming for a replay window, by when each
// proof it forgot is too old to verify anyway. That relies on the marker
// being lost with the proof keys: with RDB or AOF on, a restart could bring
// the marker back without the proof keys written after the last save, and
// replay would reopen silently.
//
// Valkey also refuses writes when full (noeviction), which turns into a 503
// for everyone, so each subject may spend only so many proofs per window.
package replay

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls"
)

// opTimeout bounds every Valkey call. The store sits on the path of every
// request, so a slow Valkey must turn into a fast 503, not a hung request.
const opTimeout = 250 * time.Millisecond

// The connection pool. Every DPoP request costs one call, so a burst of
// requests meets the pool as the tool session store's bursts do, and it is
// shaped the same way. A call holds a connection for one round trip, so a
// burst is served by far fewer connections than it has requests; poolSize
// bounds how many it opens, and a call beyond it waits for one rather than
// opening more. minIdleConns are dialled in the background as soon as the
// store is made, and again after every burst; go-redis still sends each its
// handshake on first use. Dials, TLS handshake included, run in the
// background whether or not a call is waiting, bounded by dialTimeout alone:
// it is longer than a call's budget so that a dial slower than one call
// still completes and serves the next.
const (
	poolSize     = 64
	minIdleConns = 16
	dialTimeout  = time.Second
)

// Keys under the store's prefix besides the proof keys, which are the
// proof's 64 hex ReplayKey and so never collide with these.
const (
	// warmKey is the warm marker. It has no TTL: its absence alone says
	// Valkey lost its data.
	warmKey = "warm"
	// warmingKey exists, with a TTL, while the store refuses claims after
	// finding the marker missing.
	warmingKey = "warming"
	// quotaNamespace prefixes a subject's proof counter, keyed by its
	// SubjectHash, never the sub itself.
	quotaNamespace = "q:"
)

// warmingMargin lengthens the warming window past the replay window, so a
// gateway clock stepped forward by a few seconds meanwhile cannot end it
// while a forgotten proof still verifies.
const warmingMargin = 5 * time.Second

// armLua arms the store: when the warm marker is missing it opens the
// warming window and writes the marker, and either way it returns how many
// milliseconds of warming are left, 0 once warm. It is a function so the
// claim script runs the very same steps.
//
// KEYS[1] warm marker, KEYS[2] warming key; ARGV[1] warming window in ms.
const armLua = `
local function arm()
  if redis.call('EXISTS', KEYS[1]) == 0 then
    redis.call('SET', KEYS[2], '1', 'PX', ARGV[1])
    redis.call('SET', KEYS[1], '1')
    return tonumber(ARGV[1])
  end
  local left = redis.call('PTTL', KEYS[2])
  if left > 0 then
    return left
  end
  return 0
end
`

// claimLua is one claim, atomic in Valkey: arm, then the quota, then the
// proof's SET NX EX, then the count. A replay returns before the count, so
// it never spends its owner's quota; an over-quota or warming claim records
// nothing. A counter left without a TTL, which no claim writes, would lock
// its subject out for good, so the quota check gives it one.
//
// KEYS[3] proof key, KEYS[4] quota counter; ARGV[2] proof TTL in seconds,
// ARGV[3] quota, ARGV[4] quota window in seconds. Returns {outcome, ms}.
const claimLua = armLua + `
local left = arm()
if left > 0 then
  return {3, left}
end
local used = tonumber(redis.call('GET', KEYS[4]) or '0')
if used >= tonumber(ARGV[3]) then
  local reset = redis.call('PTTL', KEYS[4])
  if reset < 0 then
    redis.call('EXPIRE', KEYS[4], ARGV[4])
    reset = tonumber(ARGV[4]) * 1000
  end
  return {2, reset}
end
if not redis.call('SET', KEYS[3], '1', 'NX', 'EX', ARGV[2]) then
  return {1, 0}
end
if redis.call('INCR', KEYS[4]) == 1 then
  redis.call('EXPIRE', KEYS[4], ARGV[4])
end
return {0, 0}
`

// The scripts run by EVALSHA, falling back to EVAL when Valkey does not
// have them cached, as after a restart. NOSCRIPT means nothing ran, so the
// fallback cannot record a proof twice.
var (
	armScript   = redis.NewScript(armLua + "return arm()")
	claimScript = redis.NewScript(claimLua)
)

// claimOutcomes maps claimLua's outcome codes to the domain's.
var claimOutcomes = map[int64]domain.ClaimOutcome{
	0: domain.ClaimFirstUse,
	1: domain.ClaimReplayed,
	2: domain.ClaimOverQuota,
	3: domain.ClaimWarming,
}

// Store records used proof keys in Valkey.
type Store struct {
	client *redis.Client
	prefix string
}

// New returns a Store on the Valkey at addr (host:port), authenticating with
// password. Every key is written under prefix, so the gateway can share a
// Valkey without colliding with anything else in it. It starts dialling
// Valkey in the background and never waits for it.
//
// dial opens each connection. The gateway passes valkeytls.NewDialer's, so
// every connection is TLS verified against the mounted CA; tests whose
// subject is not the transport may pass a plaintext one. A nil dial
// connects nowhere, so leaving it out cannot fall back to plaintext.
func New(addr, password, prefix string, dial valkeytls.Dial) *Store {
	client := redis.NewClient(&redis.Options{
		Addr:     addr,
		Password: password,
		Dialer:   valkeytls.OrRefuse(dial),
		// Without this go-redis ignores the per-call deadline and waits out
		// its own socket timeouts.
		ContextTimeoutEnabled: true,
		DialTimeout:           dialTimeout,
		PoolSize:              poolSize,
		MinIdleConns:          minIdleConns,
		// No retries: if a claim reached Valkey but its reply was lost, a
		// retry would see the key and report a legitimate first use as a
		// replay. An error is a 503 and the browser retries with a new proof.
		MaxRetries: -1,
	})
	return &Store{client: client, prefix: prefix}
}

// Claim records the proof key for ttl and counts it against owner's quota
// of limit proofs per ttl, in one script, so two replicas racing on the same
// proof cannot both see a first use. owner is the token's SubjectHash. ttl
// is rounded up to whole seconds so the key never expires before the proof
// does, and the quota window with it. A warming or over-quota outcome
// carries how long until it ends.
func (s *Store) Claim(ctx context.Context, key, owner string, ttl time.Duration, limit int) (domain.ProofClaim, error) {
	if ttl <= 0 || limit < 1 {
		return domain.ProofClaim{}, errors.New("replay: ttl and limit must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	window := roundUpToSecond(ttl)
	keys := []string{s.prefix + warmKey, s.prefix + warmingKey, s.prefix + key, s.prefix + quotaNamespace + owner}
	res, err := claimScript.Run(ctx, s.client, keys,
		warmingWindow(window).Milliseconds(), int64(window/time.Second), limit, int64(window/time.Second)).Int64Slice()
	if err != nil {
		return domain.ProofClaim{}, fmt.Errorf("replay: claim: %w", err)
	}
	return toClaim(res)
}

// toClaim reads claimLua's {outcome, ms} reply.
func toClaim(res []int64) (domain.ProofClaim, error) {
	if len(res) != 2 {
		return domain.ProofClaim{}, fmt.Errorf("replay: claim: reply has %d values, want 2", len(res))
	}
	outcome, ok := claimOutcomes[res[0]]
	if !ok {
		return domain.ProofClaim{}, fmt.Errorf("replay: claim: unknown outcome %d", res[0])
	}
	return domain.ProofClaim{Outcome: outcome, RetryAfter: time.Duration(res[1]) * time.Millisecond}, nil
}

// Arm runs the arming half of a claim alone and returns how much of the
// warming window is left, 0 once warm. Every claim arms too, so correctness
// never depends on Arm; calling it every few seconds starts the window
// within seconds of a Valkey restart, not at the first request after it,
// which would otherwise refuse requests for a whole window from then. ttl is
// the replay TTL the claims use.
func (s *Store) Arm(ctx context.Context, ttl time.Duration) (time.Duration, error) {
	if ttl <= 0 {
		return 0, errors.New("replay: ttl must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	keys := []string{s.prefix + warmKey, s.prefix + warmingKey}
	left, err := armScript.Run(ctx, s.client, keys, warmingWindow(roundUpToSecond(ttl)).Milliseconds()).Int64()
	if err != nil {
		return 0, fmt.Errorf("replay: arm: %w", err)
	}
	return time.Duration(left) * time.Millisecond, nil
}

// warmingWindow is how long the store refuses claims after finding the warm
// marker missing: the replay window, by when a forgotten proof can no
// longer verify, plus warmingMargin.
func warmingWindow(window time.Duration) time.Duration {
	return window + warmingMargin
}

// Ping checks Valkey is reachable and accepts the credentials, for the
// readiness probe. It says nothing about warming: a warming window is every
// replica's state at once, and taking them all out of service would only
// trade the gateway's 503 for the load balancer's.
func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	if err := s.client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("replay: ping: %w", err)
	}
	return nil
}

// Close releases the connection pool.
func (s *Store) Close() error {
	return s.client.Close()
}

// roundUpToSecond returns d rounded up to a whole number of seconds, which
// go-redis sends as EX rather than PX.
func roundUpToSecond(d time.Duration) time.Duration {
	return (d + time.Second - 1).Truncate(time.Second)
}
