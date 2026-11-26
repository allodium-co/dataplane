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
)

// opTimeout bounds every Valkey call. The store sits on the path of every
// tool host request, so a slow Valkey must turn into a fast 503, not a hung
// request.
const opTimeout = 250 * time.Millisecond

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
// with anything else in it. No connection is made until the first call.
func New(addr, password, prefix string) *Store {
	client := redis.NewClient(&redis.Options{
		Addr:     addr,
		Password: password,
		// Without this go-redis ignores the per-call deadline and waits out
		// its own socket timeouts.
		ContextTimeoutEnabled: true,
		DialTimeout:           opTimeout,
		// No retries: if a GETDEL reached Valkey but its reply was lost, a
		// retry would find the code gone and refuse a legitimate sign-in, and
		// a retried SET NX would report its own write as a collision. An
		// error is a 503 and the browser asks again.
		MaxRetries: -1,
	})
	return &Store{client: client, prefix: prefix}
}

// grantJSON and sessionJSON are the stored values. They are the store's
// format, kept apart from the domain types so a domain rename cannot change
// what is already in Valkey.
type grantJSON struct {
	SessionID string `json:"sid"`
	Subject   string `json:"sub"`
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
// racing on the same code cannot both redeem it.
func (s *Store) SpendCode(ctx context.Context, code string) (domain.ToolGrant, bool, error) {
	var g grantJSON
	ok, err := s.read(ctx, s.client.GetDel, s.codeKey(code), &g, "code")
	return domain.ToolGrant(g), ok, err
}

// CreateSession stores a new session for ttl with SET NX.
func (s *Store) CreateSession(ctx context.Context, id string, sess domain.ToolSession, ttl time.Duration) error {
	return s.create(ctx, s.sessionKey(id), sessionJSON(sess), ttl, "session")
}

// LoadSession returns the session id names, if it has not expired.
func (s *Store) LoadSession(ctx context.Context, id string) (domain.ToolSession, bool, error) {
	var sess sessionJSON
	ok, err := s.read(ctx, s.client.Get, s.sessionKey(id), &sess, "session")
	return domain.ToolSession(sess), ok, err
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

// read fetches key with get (GET or GETDEL) and decodes it into v. ok is
// false when the key does not exist.
func (s *Store) read(ctx context.Context, get func(context.Context, string) *redis.StringCmd, key string, v any, what string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	b, err := get(ctx, key).Bytes()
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
