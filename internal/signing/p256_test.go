package signing_test

import (
	"bytes"
	"context"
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
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/dataplane/internal/signing"
)

func encodePEM(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func marshalSEC1(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal SEC 1: %v", err)
	}
	return encodePEM("EC PRIVATE KEY", der)
}

func marshalPKCS8(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8: %v", err)
	}
	return encodePEM("PRIVATE KEY", der)
}

func marshalPublic(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal PKIX public key: %v", err)
	}
	return encodePEM("PUBLIC KEY", der)
}

func generateEC(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func TestP256PrivateKeyLoadSignAndVerify(t *testing.T) {
	raw := generateEC(t, elliptic.P256())
	dir := t.TempDir()
	sec1, err := signing.LoadP256PrivateKey(writeFile(t, dir, "sec1.pem", marshalSEC1(t, raw)))
	if err != nil {
		t.Fatalf("LoadP256PrivateKey SEC1: %v", err)
	}
	pkcs8, err := signing.LoadP256PrivateKey(writeFile(t, dir, "pkcs8.pem", marshalPKCS8(t, raw)))
	if err != nil {
		t.Fatalf("LoadP256PrivateKey PKCS8: %v", err)
	}
	if sec1.KeyID() != pkcs8.KeyID() {
		t.Fatalf("kid mismatch: SEC1 %q != PKCS8 %q", sec1.KeyID(), pkcs8.KeyID())
	}
	if sec1.Alg() != signing.AlgES256 {
		t.Fatalf("Alg() = %q, want %q", sec1.Alg(), signing.AlgES256)
	}

	tp, err := (&jose.JSONWebKey{Key: &raw.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	if want := base64.RawURLEncoding.EncodeToString(tp); sec1.KeyID() != want {
		t.Fatalf("KeyID() = %q, want RFC 7638 thumbprint %q", sec1.KeyID(), want)
	}

	pub := sec1.PublicJWK()
	if !pub.IsPublic() || !pub.Valid() || pub.KeyID != sec1.KeyID() || pub.Algorithm != signing.AlgES256 || pub.Use != "sig" {
		t.Fatalf("unexpected PublicJWK: %+v", pub)
	}

	tok, err := sec1.SignJWT(t.Context(), map[string]any{"sub": "alice"})
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}
	parsed, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("ParseSignedCompact: %v", err)
	}
	if parsed.Signatures[0].Header.KeyID != sec1.KeyID() {
		t.Fatalf("header kid = %q, want %q", parsed.Signatures[0].Header.KeyID, sec1.KeyID())
	}
	if _, err := parsed.Verify(pub); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := sec1.SignJWT(cancelled, map[string]any{"sub": "alice"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("SignJWT with canceled ctx = %v, want context.Canceled", err)
	}
}

func TestNewP256KeyNilRefused(t *testing.T) {
	if _, err := signing.NewP256Key(nil); err == nil {
		t.Fatal("NewP256Key(nil) succeeded")
	}
}

func TestLoadP256PrivateKeyRefusesInvalidInputs(t *testing.T) {
	p256 := generateEC(t, elliptic.P256())
	p384 := generateEC(t, elliptic.P384())
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519: %v", err)
	}
	x25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519: %v", err)
	}
	good := marshalSEC1(t, p256)
	const marker = "SECRET-MARKER-9a1b"

	cases := []struct {
		name string
		data []byte
	}{
		{"P-384 SEC1", marshalSEC1(t, p384)},
		{"P-384 PKCS8", marshalPKCS8(t, p384)},
		{"RSA PKCS8", marshalPKCS8(t, rsaKey)},
		{"RSA PKCS1", encodePEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey))},
		{"Ed25519", marshalPKCS8(t, edKey)},
		{"X25519", marshalPKCS8(t, x25519Key)},
		{"public key", marshalPublic(t, &p256.PublicKey)},
		{"encrypted", encodePEM("ENCRYPTED PRIVATE KEY", []byte(marker))},
		{"empty", nil},
		{"garbled text", []byte("bad " + marker)},
		{"garbled DER", encodePEM("EC PRIVATE KEY", []byte(marker))},
		{"two blocks", append(append([]byte{}, good...), marshalSEC1(t, generateEC(t, elliptic.P256()))...)},
		{"leading text", append([]byte(marker+"\n"), good...)},
		{"trailing text", append(append([]byte{}, good...), marker...)},
	}

	dir := t.TempDir()
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, dir, fmt.Sprintf("case-%d.pem", i), tc.data)
			_, err := signing.LoadP256PrivateKey(path)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("error %q does not name path %q", err.Error(), path)
			}
			if strings.Contains(err.Error(), marker) {
				t.Errorf("error %q leaked file contents", err.Error())
			}
		})
	}

	missing := filepath.Join(dir, "missing.pem")
	if _, err := signing.LoadP256PrivateKey(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file error = %v, want fs.ErrNotExist", err)
	}
}

func TestLoadP256PublicKey(t *testing.T) {
	p256 := generateEC(t, elliptic.P256())
	p384 := generateEC(t, elliptic.P384())
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA: %v", err)
	}
	dir := t.TempDir()

	privKey, err := signing.NewP256Key(p256)
	if err != nil {
		t.Fatalf("NewP256Key: %v", err)
	}
	pubPath := writeFile(t, dir, "good.pub.pem", marshalPublic(t, &p256.PublicKey))
	pubJWK, err := signing.LoadP256PublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadP256PublicKey: %v", err)
	}
	if pubJWK.KeyID != privKey.KeyID() || !pubJWK.IsPublic() {
		t.Fatalf("loaded pub JWK kid=%q, want %q", pubJWK.KeyID, privKey.KeyID())
	}

	badCases := []struct {
		name string
		data []byte
	}{
		{"private key block", marshalSEC1(t, p256)},
		{"P-384 public key", marshalPublic(t, &p384.PublicKey)},
		{"RSA public key", marshalPublic(t, &rsaKey.PublicKey)},
		{"garbled DER", encodePEM("PUBLIC KEY", []byte("garbage"))},
		{"empty", nil},
	}
	for i, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, dir, fmt.Sprintf("bad-pub-%d.pem", i), tc.data)
			if _, err := signing.LoadP256PublicKey(path); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}

	if _, err := signing.LoadP256PublicKey(filepath.Join(dir, "nope.pub.pem")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing public key error = %v, want fs.ErrNotExist", err)
	}
}

func TestP256KeyRedactsPrivateMaterial(t *testing.T) {
	raw := generateEC(t, elliptic.P256())
	k, err := signing.NewP256Key(raw)
	if err != nil {
		t.Fatalf("NewP256Key: %v", err)
	}
	scalar, err := raw.Bytes()
	if err != nil {
		t.Fatalf("private bytes: %v", err)
	}
	n := new(big.Int).SetBytes(scalar)

	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("key", "k", k, "v", *k)
	printed := fmt.Sprintf("%v %+v %#v %s %d %x", k, k, k, *k, *k, *k) + logged.String()

	for _, secret := range []string{n.String(), n.Text(16), base64.RawURLEncoding.EncodeToString(scalar), base64.StdEncoding.EncodeToString(scalar)} {
		if strings.Contains(printed, secret) {
			t.Fatalf("formatted key leaked private scalar: %s", printed)
		}
	}
	if !strings.Contains(printed, k.KeyID()) {
		t.Fatalf("formatted key missing kid %q: %s", k.KeyID(), printed)
	}
}

func TestGenerateAndMarshalP256Key(t *testing.T) {
	k, err := signing.GenerateP256Key()
	if err != nil {
		t.Fatalf("GenerateP256Key: %v", err)
	}
	privPEM, err := k.MarshalPrivatePEM()
	if err != nil {
		t.Fatalf("MarshalPrivatePEM: %v", err)
	}
	pubPEM, err := k.MarshalPublicPEM()
	if err != nil {
		t.Fatalf("MarshalPublicPEM: %v", err)
	}
	roundTrip, err := signing.ParseP256PrivateKey(privPEM)
	if err != nil {
		t.Fatalf("ParseP256PrivateKey: %v", err)
	}
	if roundTrip.KeyID() != k.KeyID() {
		t.Fatalf("round-trip kid = %q, want %q", roundTrip.KeyID(), k.KeyID())
	}
	pubJWK, err := signing.ParseP256PublicKey(pubPEM)
	if err != nil {
		t.Fatalf("ParseP256PublicKey: %v", err)
	}
	if pubJWK.KeyID != k.KeyID() {
		t.Fatalf("public kid = %q, want %q", pubJWK.KeyID, k.KeyID())
	}
}
