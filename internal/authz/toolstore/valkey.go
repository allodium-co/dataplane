// Package toolstore is the auth gateway's tool session store on Valkey: the
// single-use sign-in codes that open a tool host and the sessions they start.
// It implements app.ToolSessionStore. Valkey is shared by every gateway
// replica, so a code spent at one replica is gone at all of them, and a
// session started at one is honoured by all.
//
// Codes and session IDs are bearer secrets. Keys are their SHA-256, so
// neither a dump of Valkey nor an error from this package yields one a
// browser could present.
package toolstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls"
)

// opTimeout bounds every Valkey call but a session read. The store sits on
// the path of every tool host request, so a slow Valkey must turn into a
// fast 503, not a hung request.
const opTimeout = 250 * time.Millisecond

// A session read is what every asset request of a tool page costs, and a
// page load sends a burst of them at once, so it is the call that meets a
// cold pool. It gets two tries of sessionReadTimeout each: a try that timed
// out waiting for a connection gets a second chance at a pool its own
// background dial has filled meanwhile. A session read is a plain GET, so a
// second try changes nothing in Valkey. Both tries together stay well inside
// the time Envoy gives the verifier for a decision.
const (
	sessionReadTimeout = 500 * time.Millisecond
	sessionReadTries   = 2
)

// The connection pool. A call holds a connection for one round trip, so a
// page load's burst is served by far fewer connections than it has
// requests; poolSize bounds how many it opens, and a call beyond it waits
// for one rather than opening more. minIdleConns are dialled in the
// background as soon as the store is made, and again after every burst, so
// the first burst on a new gateway finds connections open; go-redis still
// sends each its handshake on first use. Dials, TLS handshake included, run
// in the background whether or not a call is waiting, bounded by dialTimeout
// alone: it is longer than a call's budget so that a dial slower than one
// call still completes and serves the next.
const (
	poolSize     = 64
	minIdleConns = 16
	dialTimeout  = time.Second
)

// Key namespaces under the store's prefix.
const (
	codeNamespace    = "code:"
	sessionNamespace = "session:"
)

// Store keeps sign-in codes and sessions in Valkey.
type Store struct {
	client *redis.Client
	prefix string
}

// New returns a Store on the Valkey at addr (host:port), authenticating with
// password. Codes are written under prefix+"code:" and sessions under
// prefix+"session:", so the gateway can share a Valkey without colliding
// with anything else in it. It starts dialling Valkey in the background and
// never waits for it.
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
		// The client never retries: if a GETDEL reached Valkey but its reply
		// was lost, a retry would find the code gone and refuse a legitimate
		// sign-in, and a retried SET NX would report its own write as a
		// collision. An error is a 503 and the browser asks again. Only
		// LoadSession, a plain GET, tries again, on its own.
		MaxRetries: -1,
	})
	return &Store{client: client, prefix: prefix}
}

// grantJSON and sessionJSON are the stored values. They are the store's
// format, kept apart from the domain types so a domain rename cannot change
// what is already in Valkey.
//
// framed is omitted when false, so a code that is not framed is stored
// exactly as a replica that predates the flag writes and reads it, and the
// replicas of a rolling upgrade share codes.
type grantJSON struct {
	SessionID string `json:"sid"`
	Subject   string `json:"sub"`
	Framed    bool   `json:"framed,omitempty"`
}

type sessionJSON struct {
	SessionID  string    `json:"sid"`
	Subject    string    `json:"sub"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// PutCode stores a sign-in code's grant for ttl with SET NX: a code is
// random, so one that exists already means something is wrong, and it is
// never overwritten.
func (s *Store) PutCode(ctx context.Context, code string, g domain.ToolGrant, ttl time.Duration) error {
	return s.create(ctx, s.codeKey(code), grantJSON(g), ttl, "code")
}

// SpendCode reads and deletes a code's grant in one GETDEL, so two replicas
// racing on the same code cannot both redeem it. It is tried once.
func (s *Store) SpendCode(ctx context.Context, code string) (domain.ToolGrant, bool, error) {
	var g grantJSON
	b, err := fetch(ctx, s.client.GetDel, s.codeKey(code), opTimeout)
	ok, err := decode(b, err, &g, "code")
	return domain.ToolGrant(g), ok, err
}

// CreateSession stores a new session for ttl with SET NX.
func (s *Store) CreateSession(ctx context.Context, id string, sess domain.ToolSession, ttl time.Duration) error {
	return s.create(ctx, s.sessionKey(id), sessionJSON(sess), ttl, "session")
}

// LoadSession returns the session id names, if it has not expired. It tries
// a second time when the first try fails, but not when the session is
// missing or the caller has given up.
func (s *Store) LoadSession(ctx context.Context, id string) (domain.ToolSession, bool, error) {
	var sess sessionJSON
	b, err := s.getSession(ctx, s.sessionKey(id))
	ok, err := decode(b, err, &sess, "session")
	return domain.ToolSession(sess), ok, err
}

// getSession GETs key in up to sessionReadTries tries.
func (s *Store) getSession(ctx context.Context, key string) (b []byte, err error) {
	for range sessionReadTries {
		b, err = fetch(ctx, s.client.Get, key, sessionReadTimeout)
		if err == nil || errors.Is(err, redis.Nil) || ctx.Err() != nil {
			return b, err
		}
	}
	return b, err
}

// TouchSession replaces a session's state and resets its ttl with SET XX,
// so a session that expired or was removed since it was loaded is not
// brought back.
func (s *Store) TouchSession(ctx context.Context, id string, sess domain.ToolSession, ttl time.Duration) (bool, error) {
	ttl, err := positive(ttl)
	if err != nil {
		return false, err
	}
	v, err := json.Marshal(sessionJSON(sess))
	if err != nil {
		return false, fmt.Errorf("toolstore: encode session: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	ok, err := s.client.SetXX(ctx, s.sessionKey(id), v, ttl).Result()
	if err != nil {
		return false, fmt.Errorf("toolstore: touch session: %w", err)
	}
	return ok, nil
}

// create writes v under key for ttl if the key is free.
func (s *Store) create(ctx context.Context, key string, v any, ttl time.Duration, what string) error {
	ttl, err := positive(ttl)
	if err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("toolstore: encode %s: %w", what, err)
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	created, err := s.client.SetNX(ctx, key, b, ttl).Result()
	if err != nil {
		return fmt.Errorf("toolstore: put %s: %w", what, err)
	}
	if !created {
		return fmt.Errorf("toolstore: put %s: key exists", what)
	}
	return nil
}

// fetch runs get (GET or GETDEL) on key within timeout. The error is
// redis.Nil when the key does not exist.
func fetch(ctx context.Context, get func(context.Context, string) *redis.StringCmd, key string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return get(ctx, key).Bytes()
}

// decode turns fetch's result into v. ok is false when the key does not
// exist.
func decode(b []byte, err error, v any, what string) (bool, error) {
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("toolstore: get %s: %w", what, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("toolstore: decode %s: %w", what, err)
	}
	return true, nil
}

// Ping checks Valkey is reachable and accepts the credentials, for the
// readiness probe.
func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	if err := s.client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("toolstore: ping: %w", err)
	}
	return nil
}

// Close releases the connection pool.
func (s *Store) Close() error {
	return s.client.Close()
}

func (s *Store) codeKey(code string) string { return s.prefix + codeNamespace + hashKey(code) }

func (s *Store) sessionKey(id string) string { return s.prefix + sessionNamespace + hashKey(id) }

// hashKey is the hex SHA-256 of a secret. The secrets are 32 random bytes,
// so an unsalted hash cannot be reversed by guessing.
func hashKey(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// positive refuses a ttl that is not positive, which would store a key that
// never expires, and rounds it up to whole seconds, which go-redis sends as
// EX rather than PX. Rounding up cannot extend a session past its absolute
// age: the checker enforces that from the stored times.
func positive(ttl time.Duration) (time.Duration, error) {
	if ttl <= 0 {
		return 0, errors.New("toolstore: ttl must be positive")
	}
	return (ttl + time.Second - 1).Truncate(time.Second), nil
}
