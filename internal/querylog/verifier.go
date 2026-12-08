package querylog

import (
	"context"
	"errors"
	"fmt"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

// KeySource is the issuer's key set, as jwks.Source serves it.
type KeySource interface {
	KeySet(ctx context.Context) (jose.JSONWebKeySet, error)
	RefreshKeySet(ctx context.Context) (jose.JSONWebKeySet, error)
}

// TokenVerifier is the Authenticator the read API runs with. The gateway
// has already checked the token, its DPoP proof and the origin; the reader
// verifies the token again, with the gateway's verification rules, rather
// than decode claims it has not checked. The proof is not checked again:
// the gateway has already spent it.
type TokenVerifier struct {
	keys   KeySource
	policy domain.Config
	now    func() time.Time
}

// NewTokenVerifier returns a TokenVerifier for tokens from issuer for
// audience, verified against keys. now defaults to time.Now.
func NewTokenVerifier(keys KeySource, issuer, audience string, now func() time.Time) (*TokenVerifier, error) {
	if keys == nil {
		return nil, errors.New("querylog: a key source is required")
	}
	if issuer == "" || audience == "" {
		return nil, errors.New("querylog: the token issuer and audience are required")
	}
	if now == nil {
		now = time.Now
	}
	return &TokenVerifier{keys: keys, policy: domain.Config{Issuer: issuer, Audience: audience}.WithDefaults(), now: now}, nil
}

// Authenticate verifies bearer and returns its caller: the token's sub,
// and whether its allodium_roles claim lets them read every user's queries
// (domain.AccessToken.MonitorsQueries). A token that does not verify, or
// names no subject, is ErrUnauthenticated; any other error means the key
// set is unavailable.
func (v *TokenVerifier) Authenticate(ctx context.Context, bearer string) (Caller, error) {
	token, err := v.verify(ctx, bearer)
	if err != nil {
		return Caller{}, err
	}
	if token.Subject == "" {
		return Caller{}, fmt.Errorf("%w: no subject", ErrUnauthenticated)
	}
	return Caller{Subject: token.Subject, SeesAll: token.MonitorsQueries()}, nil
}

// verify checks bearer against the current key set, and once more against
// a refreshed one when its kid is unknown: the issuer may have rotated in a
// key since the set was fetched. The key source rate-limits the refresh.
func (v *TokenVerifier) verify(ctx context.Context, bearer string) (domain.AccessToken, error) {
	keys, err := v.keys.KeySet(ctx)
	if err != nil {
		return domain.AccessToken{}, fmt.Errorf("querylog: key set: %w", err)
	}
	token, err := domain.VerifyAccessToken(bearer, keys, v.policy, v.now())
	if errors.Is(err, domain.ErrUnknownKeyID) {
		if keys, err = v.keys.RefreshKeySet(ctx); err != nil {
			return domain.AccessToken{}, fmt.Errorf("querylog: key set: %w", err)
		}
		token, err = domain.VerifyAccessToken(bearer, keys, v.policy, v.now())
	}
	if err != nil {
		return domain.AccessToken{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}
	return token, nil
}
