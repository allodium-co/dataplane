// Package replay is the auth gateway's replay store on Valkey: it remembers
// which DPoP proofs have been used so a captured proof cannot be sent twice.
// It implements app.ReplayStore. Valkey is shared by every gateway replica,
// so a proof used at one replica is rejected at all of them.
package replay

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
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
// handshake on first use. Dials run in the background whether or not a call
// is waiting, bounded by dialTimeout alone: it is longer than a call's
// budget so that a dial slower than one call still completes and serves the
// next.
const (
	poolSize     = 64
	minIdleConns = 16
	dialTimeout  = time.Second
)

// Store records used proof keys in Valkey.
type Store struct {
	client *redis.Client
	prefix string
}

// New returns a Store on the Valkey at addr (host:port), authenticating with
// password. Every key is written under prefix, so the gateway can share a
// Valkey without colliding with anything else in it. It starts dialling
// Valkey in the background and never waits for it.
func New(addr, password, prefix string) *Store {
	client := redis.NewClient(&redis.Options{
		Addr:     addr,
		Password: password,
		// Without this go-redis ignores the per-call deadline and waits out
		// its own socket timeouts.
		ContextTimeoutEnabled: true,
		DialTimeout:           dialTimeout,
		PoolSize:              poolSize,
		MinIdleConns:          minIdleConns,
		// No retries: if a SET NX reached Valkey but its reply was lost, a
		// retry would see the key and report a legitimate first use as a
		// replay. An error is a 503 and the browser retries with a new proof.
		MaxRetries: -1,
	})
	return &Store{client: client, prefix: prefix}
}

// FirstUse records key for ttl and reports whether it was unused. It is a
// single SET NX EX, so two replicas racing on the same proof cannot both
// see a first use. ttl is rounded up to whole seconds so the key never
// expires before the proof does.
func (s *Store) FirstUse(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		return false, errors.New("replay: ttl must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	first, err := s.client.SetNX(ctx, s.prefix+key, 1, roundUpToSecond(ttl)).Result()
	if err != nil {
		return false, fmt.Errorf("replay: set: %w", err)
	}
	return first, nil
}

// Ping checks Valkey is reachable and accepts the credentials, for the
// readiness probe.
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
