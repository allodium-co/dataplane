package catalogapi

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
)

// ErrInvalidToken marks a bearer token that does not verify.
var ErrInvalidToken = errors.New("catalogapi: the bearer token does not verify")

// Verifier reads the claims of the token Envoy forwards: the groups claim
// and the catalog admin role for the groups endpoint, the subject for a tool
// sign-in code, and the subject and user name a rule change is recorded
// under. It verifies the token again, with ext_authz's key source and
// policy, rather than decode claims it has not checked. The DPoP proof is
// not checked again: ext_authz has already spent it.
type Verifier struct {
	keys   app.KeySource
	policy domain.Config
	now    func() time.Time
}

// NewVerifier returns a Verifier over keys and policy, the ones the
// checker uses. now defaults to time.Now.
func NewVerifier(keys app.KeySource, policy domain.Config, now func() time.Time) (*Verifier, error) {
	if keys == nil {
		return nil, errors.New("catalogapi: a key source is required")
	}
	if now == nil {
		now = time.Now
	}
	return &Verifier{keys: keys, policy: policy.WithDefaults(), now: now}, nil
}

// AdminClaims returns bearer's groups claim and whether its allodium_roles
// claim holds the platform's catalog admin role. A token that does not
// verify is ErrInvalidToken; any other error means the key set is
// unavailable.
func (v *Verifier) AdminClaims(ctx context.Context, bearer string) (AdminClaims, error) {
	token, err := v.verify(ctx, bearer)
	if err != nil {
		return AdminClaims{}, err
	}
	return AdminClaims{Groups: token.Groups, CatalogAdmin: token.CatalogAdmin()}, nil
}

// Subject returns bearer's sub. A token that does not verify, or that names
// no subject and so no one a sign-in code could be bound to, is
// ErrInvalidToken; any other error means the key set is unavailable.
func (v *Verifier) Subject(ctx context.Context, bearer string) (string, error) {
	token, err := v.verify(ctx, bearer)
	if err != nil {
		return "", err
	}
	if token.Subject == "" {
		return "", fmt.Errorf("%w: no subject", ErrInvalidToken)
	}
	return token.Subject, nil
}

// Identity returns bearer's sub and the name to show for it: the
// preferred_username claim, which is what Trino's current_user shows, so
// the rule history names a user as SQL does; the sub when the token has
// none. A token that does not verify, or that names no subject, is
// ErrInvalidToken; any other error means the key set is unavailable.
func (v *Verifier) Identity(ctx context.Context, bearer string) (subject, username string, err error) {
	token, err := v.verify(ctx, bearer)
	if err != nil {
		return "", "", err
	}
	if token.Subject == "" {
		return "", "", fmt.Errorf("%w: no subject", ErrInvalidToken)
	}
	if token.PreferredUsername == "" {
		return token.Subject, token.Subject, nil
	}
	return token.Subject, token.PreferredUsername, nil
}

// verify checks bearer against the current key set and the policy.
func (v *Verifier) verify(ctx context.Context, bearer string) (domain.AccessToken, error) {
	keys, err := v.keys.KeySet(ctx)
	if err != nil {
		return domain.AccessToken{}, fmt.Errorf("catalogapi: key set: %w", err)
	}
	token, err := domain.VerifyAccessToken(bearer, keys, v.policy, v.now())
	if err != nil {
		return domain.AccessToken{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return token, nil
}
