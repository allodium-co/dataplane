package machine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/allodium-co/contract/clusterspec"
)

// p256CoordinateBytes is the size of a P-256 coordinate, which a JWK carries
// left-padded to exactly this length (RFC 7518 §6.2.1.2).
const p256CoordinateBytes = 32

// SigningKey is the gateway's EC P-256 key for the private_key_jwt client
// assertions it authenticates to Keycloak with as each service account's
// client. Keycloak holds only the public half, registered by the control
// plane from JWKS. The private key never leaves this type: every way of
// printing a SigningKey shows only its kid.
type SigningKey struct {
	priv *ecdsa.PrivateKey
	kid  string
	// x and y are the public key's coordinates, unpadded base64url, as the
	// JWK and its thumbprint carry them.
	x, y string
}

// LoadSigningKey reads the key from the PEM file at path. The file must hold
// exactly one PEM block, with nothing but whitespace around it: a SEC 1 "EC
// PRIVATE KEY" (what the chart's genPrivateKey "ecdsa" writes) or an
// unencrypted PKCS#8 "PRIVATE KEY", on curve P-256, the only one ES256
// signs with. A second block of any kind is refused rather than skipped, so
// a file holding two keys, or an "EC PARAMETERS" block from openssl ecparam,
// can never load a key other than the one meant. Errors name the path and
// the reason, never the file's contents.
func LoadSigningKey(path string) (*SigningKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: operator-configured path of the mounted key Secret
	if err != nil {
		// The *PathError already names the path.
		return nil, fmt.Errorf("machine signing key: %w", err)
	}
	key, err := parseSigningKey(data)
	if err != nil {
		return nil, fmt.Errorf("machine signing key %s: %w", path, err)
	}
	return key, nil
}

func parseSigningKey(data []byte) (*SigningKey, error) {
	block, err := singlePEMBlock(data)
	if err != nil {
		return nil, err
	}
	priv, err := parseECKey(block)
	if err != nil {
		return nil, err
	}
	return newSigningKey(priv)
}

// singlePEMBlock returns the one PEM block data holds. pem.Decode skips any
// text before a block, so leading content is checked for separately.
func singlePEMBlock(data []byte) (*pem.Block, error) {
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	switch {
	case block == nil:
		return nil, errors.New("no PEM block found")
	case !bytes.HasPrefix(data, []byte("-----BEGIN ")):
		return nil, errors.New("content before the PEM block; the file must hold exactly one private key block")
	case len(bytes.TrimSpace(rest)) > 0:
		return nil, errors.New("content after the PEM block; the file must hold exactly one private key block")
	}
	return block, nil
}

// parseECKey parses block as an EC private key. Only the block types the
// file is expected to hold are named in an error; any other type is
// reported without echoing what the file says.
func parseECKey(block *pem.Block) (*ecdsa.PrivateKey, error) {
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

func newSigningKey(priv *ecdsa.PrivateKey) (*SigningKey, error) {
	if priv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("curve %s, want P-256", priv.Curve.Params().Name)
	}
	point, err := priv.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	// point is the uncompressed encoding 0x04 || X || Y, each coordinate
	// already left-padded to its full length.
	k := &SigningKey{
		priv: priv,
		x:    base64.RawURLEncoding.EncodeToString(point[1 : 1+p256CoordinateBytes]),
		y:    base64.RawURLEncoding.EncodeToString(point[1+p256CoordinateBytes:]),
	}
	k.kid = k.thumbprint()
	return k, nil
}

// thumbprint is the public key's RFC 7638 JWK thumbprint: SHA-256 of the
// required members in lexicographic order with no whitespace, unpadded
// base64url. Being derived from the key, the kid is the same on every
// replica and after every restart that loads the same Secret, and changes
// exactly when the key does, so Keycloak always picks the right key from
// the registered set by the assertion's kid.
func (k *SigningKey) thumbprint() string {
	canonical := `{"crv":"P-256","kty":"EC","x":"` + k.x + `","y":"` + k.y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// KeyID is the kid of both the client assertions and the public JWKS.
func (k *SigningKey) KeyID() string { return k.kid }

// JWKS is the one-key public set the control plane registers on every
// service account's client in the realm.
func (k *SigningKey) JWKS() clusterspec.JWKS {
	return clusterspec.JWKS{Keys: []clusterspec.JWK{{
		Kty: "EC",
		Crv: "P-256",
		X:   k.x,
		Y:   k.y,
		Kid: k.kid,
		Use: "sig",
		Alg: "ES256",
	}}}
}

// String identifies the key by kid only. The methods below have value
// receivers so that a dereferenced SigningKey prints as safely as a pointer.
func (k SigningKey) String() string { return "machine.SigningKey{kid:" + k.kid + "}" }

// Format makes every fmt verb, %#v and %d included, print String instead of
// walking the struct into the private key.
func (k SigningKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, k.String()) }

// LogValue keeps slog from reflecting into the struct.
func (k SigningKey) LogValue() slog.Value { return slog.GroupValue(slog.String("kid", k.kid)) }
