package signing

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	AlgES256            = "ES256"
	p256CoordinateBytes = 32
)

type Signer interface {
	SignJWT(ctx context.Context, claims any) (string, error)
	KeyID() string
	PublicJWK() jose.JSONWebKey
	Alg() string
}

type P256Key struct {
	priv       *ecdsa.PrivateKey
	kid        string
	x, y       string
	jwk        jose.JSONWebKey
	joseSigner jose.Signer
}

var _ Signer = (*P256Key)(nil)

func LoadP256PrivateKey(path string) (*P256Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := ParseP256PrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

func ParseP256PrivateKey(data []byte) (*P256Key, error) {
	block, err := singlePEMBlock(data, "private key")
	if err != nil {
		return nil, err
	}
	priv, err := parseECPrivateKey(block)
	if err != nil {
		return nil, err
	}
	return NewP256Key(priv)
}

func LoadP256PublicKey(path string) (jose.JSONWebKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	jwk, err := ParseP256PublicKey(data)
	if err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("%s: %w", path, err)
	}
	return jwk, nil
}

func ParseP256PublicKey(data []byte) (jose.JSONWebKey, error) {
	block, err := singlePEMBlock(data, "public key")
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	if block.Type != "PUBLIC KEY" {
		return jose.JSONWebKey{}, errors.New(`PEM block is not a "PUBLIC KEY"`)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("parse %q block: %w", block.Type, err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return jose.JSONWebKey{}, fmt.Errorf("%T is not an EC key; want EC P-256", parsed)
	}
	jwk, _, _, err := p256PublicJWK(pub)
	return jwk, err
}

func GenerateP256Key() (*P256Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate P-256 key: %w", err)
	}
	return NewP256Key(priv)
}

func NewP256Key(priv *ecdsa.PrivateKey) (*P256Key, error) {
	if priv == nil {
		return nil, errors.New("nil EC private key")
	}
	jwk, x, y, err := p256PublicJWK(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{
			Algorithm: jose.ES256,
			Key:       jose.JSONWebKey{Key: priv, KeyID: jwk.KeyID, Algorithm: AlgES256},
		},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return nil, fmt.Errorf("build ES256 signer: %w", err)
	}
	return &P256Key{
		priv:       priv,
		kid:        jwk.KeyID,
		x:          x,
		y:          y,
		jwk:        jwk,
		joseSigner: signer,
	}, nil
}

func singlePEMBlock(data []byte, kind string) (*pem.Block, error) {
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	switch {
	case block == nil:
		return nil, errors.New("no PEM block found")
	case !bytes.HasPrefix(data, []byte("-----BEGIN ")):
		return nil, fmt.Errorf("content before the PEM block; the file must hold exactly one %s block", kind)
	case len(bytes.TrimSpace(rest)) > 0:
		return nil, fmt.Errorf("content after the PEM block; the file must hold exactly one %s block", kind)
	}
	return block, nil
}

func parseECPrivateKey(block *pem.Block) (*ecdsa.PrivateKey, error) {
	var parsed any
	var err error
	switch block.Type {
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return nil, errors.New(`PEM block is not an "EC PRIVATE KEY" or an unencrypted "PRIVATE KEY"`)
	}
	if err != nil {
		return nil, fmt.Errorf("parse %q block: %w", block.Type, err)
	}
	priv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%T is not an EC key; want EC P-256", parsed)
	}
	return priv, nil
}

func p256PublicJWK(pub *ecdsa.PublicKey) (jose.JSONWebKey, string, string, error) {
	if pub == nil {
		return jose.JSONWebKey{}, "", "", errors.New("nil EC public key")
	}
	if pub.Curve != elliptic.P256() {
		return jose.JSONWebKey{}, "", "", fmt.Errorf("curve %s, want P-256", pub.Curve.Params().Name)
	}
	point, err := pub.Bytes()
	if err != nil {
		return jose.JSONWebKey{}, "", "", fmt.Errorf("public key: %w", err)
	}
	x := base64.RawURLEncoding.EncodeToString(point[1 : 1+p256CoordinateBytes])
	y := base64.RawURLEncoding.EncodeToString(point[1+p256CoordinateBytes:])
	kid := p256Thumbprint(x, y)
	jwk := jose.JSONWebKey{
		Key:       pub,
		KeyID:     kid,
		Algorithm: AlgES256,
		Use:       "sig",
	}
	return jwk, x, y, nil
}

func p256Thumbprint(x, y string) string {
	canonical := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (k *P256Key) KeyID() string { return k.kid }

func (k *P256Key) Alg() string { return AlgES256 }

func (k *P256Key) PublicJWK() jose.JSONWebKey { return k.jwk.Public() }

func (k *P256Key) PublicCoordinates() (x, y string) { return k.x, k.y }

func (k *P256Key) SignJWT(ctx context.Context, claims any) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return jwt.Signed(k.joseSigner).Claims(claims).Serialize()
}

func (k *P256Key) MarshalPrivatePEM() ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(k.priv)
	if err != nil {
		return nil, fmt.Errorf("marshal EC private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func (k *P256Key) MarshalPublicPEM() ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(&k.priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal PKIX public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func (k P256Key) String() string { return "signing.P256Key{kid:" + k.kid + "}" }

func (k P256Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, k.String()) }

func (k P256Key) LogValue() slog.Value { return slog.GroupValue(slog.String("kid", k.kid)) }
