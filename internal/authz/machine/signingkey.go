package machine

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/signing"
)

type SigningKey struct {
	inner *signing.P256Key
}

func LoadSigningKey(path string) (*SigningKey, error) {
	key, err := signing.LoadP256PrivateKey(path)
	if err != nil {
		return nil, fmt.Errorf("machine signing key: %w", err)
	}
	return &SigningKey{inner: key}, nil
}

func (k *SigningKey) KeyID() string { return k.inner.KeyID() }

func (k *SigningKey) SignJWT(ctx context.Context, claims any) (string, error) {
	return k.inner.SignJWT(ctx, claims)
}

func (k *SigningKey) JWKS() clusterspec.JWKS {
	x, y := k.inner.PublicCoordinates()
	return clusterspec.JWKS{Keys: []clusterspec.JWK{{
		Kty: "EC",
		Crv: "P-256",
		X:   x,
		Y:   y,
		Kid: k.inner.KeyID(),
		Use: "sig",
		Alg: signing.AlgES256,
	}}}
}

func (k SigningKey) String() string { return "machine.SigningKey{kid:" + k.kid() + "}" }

func (k SigningKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, k.String()) }

func (k SigningKey) LogValue() slog.Value { return slog.GroupValue(slog.String("kid", k.kid())) }

func (k SigningKey) kid() string {
	if k.inner == nil {
		return ""
	}
	return k.inner.KeyID()
}
