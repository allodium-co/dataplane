package machine_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/dataplane/internal/authz/machine"
)

// skPEM encodes der as one PEM block of type typ.
func skPEM(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

// skSEC1 is key as the chart's genPrivateKey "ecdsa" writes it: a SEC 1
// "EC PRIVATE KEY" block.
func skSEC1(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal SEC 1: %v", err)
	}
	return skPEM("EC PRIVATE KEY", der)
}

func skPKCS8(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8: %v", err)
	}
	return skPEM("PRIVATE KEY", der)
}

func skGenerate(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

// skWrite writes data to a fresh file, as the Secret is mounted, and
// returns its path.
func skWrite(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	return path
}

func skLoad(t *testing.T, path string) *machine.SigningKey {
	t.Helper()
	k, err := machine.LoadSigningKey(path)
	if err != nil {
		t.Fatalf("LoadSigningKey: %v", err)
	}
	return k
}

// skUncompressed is key's public point as 0x04 || X || Y.
func skUncompressed(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("public key bytes: %v", err)
	}
	return point
}

// The key Secret is generated once and mounted into every replica; each
// restart loads it again. The kid and the JWKS the control plane registers
// must come out the same every time, or Keycloak would refuse the
// assertions of a replica whose kid it has never seen.
func TestSigningKeyIsStableAcrossRestartsAndEncodings(t *testing.T) {
	key := skGenerate(t, elliptic.P256())
	sec1 := skWrite(t, skSEC1(t, key))

	first := skLoad(t, sec1)
	second := skLoad(t, sec1)
	if first.KeyID() != second.KeyID() {
		t.Fatalf("kid changed across restarts: %q then %q", first.KeyID(), second.KeyID())
	}
	if !reflect.DeepEqual(first.JWKS(), second.JWKS()) {
		t.Fatalf("JWKS changed across restarts:\n%+v\n%+v", first.JWKS(), second.JWKS())
	}

	pkcs8 := skLoad(t, skWrite(t, skPKCS8(t, key)))
	if pkcs8.KeyID() != first.KeyID() {
		t.Fatalf("PKCS#8 encoding of the same key has kid %q, SEC 1 has %q", pkcs8.KeyID(), first.KeyID())
	}

	other := skLoad(t, skWrite(t, skSEC1(t, skGenerate(t, elliptic.P256()))))
	if other.KeyID() == first.KeyID() {
		t.Fatal("two different keys have the same kid")
	}
}

func TestSigningKeyKidIsTheRFC7638Thumbprint(t *testing.T) {
	key := skGenerate(t, elliptic.P256())
	k := skLoad(t, skWrite(t, skSEC1(t, key)))

	tp, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatalf("jose thumbprint: %v", err)
	}
	if want := base64.RawURLEncoding.EncodeToString(tp); k.KeyID() != want {
		t.Fatalf("kid = %q, want the JWK thumbprint %q", k.KeyID(), want)
	}
}

func TestSigningKeyJWKSIsTheValidPublicKey(t *testing.T) {
	key := skGenerate(t, elliptic.P256())
	k := skLoad(t, skWrite(t, skSEC1(t, key)))
	set := k.JWKS()

	if err := set.Validate(); err != nil {
		t.Fatalf("JWKS fails the contract's validation: %v", err)
	}
	if len(set.Keys) != 1 {
		t.Fatalf("JWKS has %d keys, want 1", len(set.Keys))
	}
	jwk := set.Keys[0]
	if jwk.Kty != "EC" || jwk.Crv != "P-256" || jwk.Use != "sig" || jwk.Alg != "ES256" || jwk.Kid != k.KeyID() {
		t.Fatalf("JWK = %+v, want EC P-256 sig ES256 with kid %q", jwk, k.KeyID())
	}
	point := skUncompressed(t, key)
	if jwk.X != base64.RawURLEncoding.EncodeToString(point[1:33]) || jwk.Y != base64.RawURLEncoding.EncodeToString(point[33:]) {
		t.Fatalf("JWK coordinates do not match the key: %+v", jwk)
	}
}

// A coordinate with a leading zero byte must still be carried as 32 bytes;
// a minimal-length encoding fails the contract and Keycloak alike.
func TestSigningKeyJWKSLeftPadsCoordinates(t *testing.T) {
	var key *ecdsa.PrivateKey
	for range 1 << 14 {
		candidate := skGenerate(t, elliptic.P256())
		point := skUncompressed(t, candidate)
		if point[1] == 0 || point[33] == 0 {
			key = candidate
			break
		}
	}
	if key == nil {
		t.Skip("no key with a short coordinate found")
	}
	k := skLoad(t, skWrite(t, skSEC1(t, key)))
	set := k.JWKS()
	if err := set.Validate(); err != nil {
		t.Fatalf("JWKS of a key with a short coordinate fails validation: %v", err)
	}
}

func TestLoadSigningKeyRefuses(t *testing.T) {
	p256 := skGenerate(t, elliptic.P256())
	p384 := skGenerate(t, elliptic.P384())
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&p256.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	good := skSEC1(t, p256)
	const marker = "SECRET-MARKER-7f3a"

	cases := []struct {
		name string
		data []byte
	}{
		{"P-384 key", skSEC1(t, p384)},
		{"P-384 PKCS#8 key", skPKCS8(t, p384)},
		{"RSA PKCS#8 key", skPKCS8(t, rsaKey)},
		{"RSA PKCS#1 key", skPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey))},
		{"Ed25519 key", skPKCS8(t, edKey)},
		{"X25519 key", skPKCS8(t, x25519)},
		{"public key", skPEM("PUBLIC KEY", pubDER)},
		{"encrypted key", skPEM("ENCRYPTED PRIVATE KEY", []byte(marker))},
		{"empty file", nil},
		{"whitespace only", []byte(" \n\t\n")},
		{"garbled text", []byte("not a key " + marker)},
		{"garbled DER", skPEM("EC PRIVATE KEY", []byte(marker))},
		{"two key blocks", append(append([]byte{}, good...), skSEC1(t, skGenerate(t, elliptic.P256()))...)},
		{"EC PARAMETERS before the key", append(skPEM("EC PARAMETERS", []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}), good...)},
		{"public key after the key", append(append([]byte{}, good...), skPEM("PUBLIC KEY", pubDER)...)},
		{"text after the key", append(append([]byte{}, good...), marker...)},
		{"text before the key", append([]byte(marker+"\n"), good...)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := skWrite(t, tc.data)
			k, err := machine.LoadSigningKey(path)
			if err == nil {
				t.Fatalf("LoadSigningKey accepted it, kid %q", k.KeyID())
			}
			msg := err.Error()
			if !strings.Contains(msg, path) {
				t.Errorf("error %q does not name the path", msg)
			}
			skAssertNoKeyMaterial(t, msg, tc.data, marker)
		})
	}
}

func TestLoadSigningKeyRefusesAMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.pem")
	_, err := machine.LoadSigningKey(path)
	if err == nil {
		t.Fatal("LoadSigningKey accepted a missing file")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error %q does not say the file is missing", err)
	}
	if !strings.Contains(err.Error(), path) {
		t.Fatalf("error %q does not name the path", err)
	}
}

// skAssertNoKeyMaterial fails if msg carries the marker or any 16-byte run
// of the PEM bodies in data, the base64 of the key.
func skAssertNoKeyMaterial(t *testing.T, msg string, data []byte, marker string) {
	t.Helper()
	if strings.Contains(msg, marker) {
		t.Errorf("error %q carries the file's contents", msg)
	}
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return
		}
		body := base64.StdEncoding.EncodeToString(block.Bytes)
		for i := 0; i+16 <= len(body); i += 8 {
			if strings.Contains(msg, body[i:i+16]) {
				t.Errorf("error %q carries key material", msg)
				return
			}
		}
	}
}

// Whatever the verb, printing or logging a key shows its kid and nothing of
// the private scalar.
func TestSigningKeyPrintsOnlyItsKid(t *testing.T) {
	key := skGenerate(t, elliptic.P256())
	k := skLoad(t, skWrite(t, skSEC1(t, key)))
	scalar, err := key.Bytes()
	if err != nil {
		t.Fatalf("private key bytes: %v", err)
	}
	d := new(bytesAsInt).set(scalar)

	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("key", "key", k, "deref", *k)
	printed := fmt.Sprintf("%v %+v %#v %s %d %x", k, k, k, *k, *k, *k) + logged.String()

	for _, secret := range []string{d.dec, d.hex, base64.RawURLEncoding.EncodeToString(scalar), base64.StdEncoding.EncodeToString(scalar)} {
		if strings.Contains(printed, secret) {
			t.Fatalf("printed key carries the private scalar: %s", printed)
		}
	}
	if !strings.Contains(printed, k.KeyID()) {
		t.Fatalf("printed key does not name its kid: %s", printed)
	}
}

// bytesAsInt renders a big-endian scalar the ways fmt would print a
// *big.Int field.
type bytesAsInt struct{ dec, hex string }

func (b *bytesAsInt) set(scalar []byte) *bytesAsInt {
	n := new(big.Int).SetBytes(scalar)
	b.dec, b.hex = n.String(), n.Text(16)
	return b
}
