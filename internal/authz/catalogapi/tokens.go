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

// Verifier reads the groups claim of the token Envoy forwards. It verifies
// the token again, with ext_authz's key source and policy, rather than
// decode claims it has not checked. The DPoP proof is not checked again:
// ext_authz has already spent it.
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

// Groups returns bearer's groups claim. A token that does not verify is
// ErrInvalidToken; any other error means the key set is unavailable.
func (v *Verifier) Groups(ctx context.Context, bearer string) ([]string, error) {
	keys, err := v.keys.KeySet(ctx)
	if err != nil {
		return nil, fmt.Errorf("catalogapi: key set: %w", err)
	}
	token, err := domain.VerifyAccessToken(bearer, keys, v.policy, v.now())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return token.Groups, nil
}
