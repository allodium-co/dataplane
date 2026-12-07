package rulebundle

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// The authenticator's defaults: an accepted token is trusted again without
// a review for at most DefaultAcceptTTL, and at most DefaultAcceptMax
// accepted tokens and logged pods are remembered. A warehouse's sidecar
// presents one token for minutes, so a review per pod per minute is all the
// API server sees; a deleted pod's token is refused within the TTL.
const (
	DefaultAcceptTTL = 60 * time.Second
	DefaultAcceptMax = 1024
)

// Errors an Authenticator returns: ErrUnauthenticated is 401,
// ErrAuthUnavailable is 503.
var (
	ErrUnauthenticated = errors.New("rulebundle: unauthenticated")
	ErrAuthUnavailable = errors.New("rulebundle: authentication unavailable")
)

// TokenReviewer decides whether a bearer token is a warehouse's, returning
// the pod it is bound to, ErrRefused, or another error when it cannot tell.
// *Reviewer satisfies it.
type TokenReviewer interface {
	Review(ctx context.Context, token string) (pod string, err error)
}

// accepted is a remembered acceptance.
type accepted struct {
	pod   string
	until time.Time
}

// Authenticator checks a bundle request's bearer token by review,
// remembering acceptances, never refusals, for a while: a refused token
// that becomes valid, a pod that just started, is accepted on its next
// poll. Tokens are kept only as SHA-256 digests and never logged.
type Authenticator struct {
	reviewer TokenReviewer
	now      func() time.Time
	ttl      time.Duration
	max      int
	log      *slog.Logger

	mu     sync.Mutex
	tokens map[[sha256.Size]byte]accepted
	pods   map[string]struct{}
}

// AuthenticatorConfig configures an Authenticator. Zero values take the
// defaults.
type AuthenticatorConfig struct {
	TTL time.Duration
	Max int
	Now func() time.Time
	Log *slog.Logger
}

// NewAuthenticator returns an Authenticator asking reviewer.
func NewAuthenticator(reviewer TokenReviewer, cfg AuthenticatorConfig) *Authenticator {
	a := &Authenticator{
		reviewer: reviewer,
		now:      cfg.Now,
		ttl:      orDefault(cfg.TTL, DefaultAcceptTTL),
		max:      cfg.Max,
		log:      cfg.Log,
		tokens:   map[[sha256.Size]byte]accepted{},
		pods:     map[string]struct{}{},
	}
	if a.now == nil {
		a.now = time.Now
	}
	if a.max <= 0 {
		a.max = DefaultAcceptMax
	}
	if a.log == nil {
		a.log = slog.Default()
	}
	return a
}

// Authenticate checks an Authorization header: nil for a warehouse's
// bearer token, ErrUnauthenticated for anything else, and
// ErrAuthUnavailable when the review could not be done.
func (a *Authenticator) Authenticate(ctx context.Context, authorization string) error {
	token, ok := bearer(authorization)
	if !ok {
		return ErrUnauthenticated
	}
	key := sha256.Sum256([]byte(token))
	if a.remembered(key) {
		return nil
	}
	pod, err := a.reviewer.Review(ctx, token)
	switch {
	case errors.Is(err, ErrRefused):
		a.log.Warn("authz: rule bundle refused a token", "reason", err)
		return ErrUnauthenticated
	case err != nil:
		a.log.Warn("authz: rule bundle cannot check a token", "err", err)
		return ErrAuthUnavailable
	}
	a.remember(key, pod)
	return nil
}

// bearer is the credential of a Bearer Authorization header.
func bearer(header string) (string, bool) {
	scheme, cred, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || cred == "" {
		return "", false
	}
	return cred, true
}

// remembered reports whether key was accepted less than the TTL ago.
func (a *Authenticator) remembered(key [sha256.Size]byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.tokens[key]
	return ok && a.now().Before(e.until)
}

// remember records key's acceptance for pod, and logs pod the first time
// it is accepted.
func (a *Authenticator) remember(key [sha256.Size]byte, pod string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if len(a.tokens) >= a.max {
		a.evict(now)
	}
	a.tokens[key] = accepted{pod: pod, until: now.Add(a.ttl)}
	if _, seen := a.pods[pod]; seen {
		return
	}
	if len(a.pods) >= a.max {
		clear(a.pods)
	}
	a.pods[pod] = struct{}{}
	a.log.Info("authz: rule bundle accepted a warehouse", "pod", pod)
}

// evict drops expired acceptances and, when that frees nothing, all of
// them: each costs one more review, never a refusal.
func (a *Authenticator) evict(now time.Time) {
	for k, e := range a.tokens {
		if !now.Before(e.until) {
			delete(a.tokens, k)
		}
	}
	if len(a.tokens) >= a.max {
		clear(a.tokens)
	}
}
