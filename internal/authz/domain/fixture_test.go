package domain

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Test fixtures: an issuer RSA key published in a JWKS, a browser P-256 key
// the token is bound to, and builders for real signed tokens and proofs.

const (
	testIssuer   = "https://idp.example.com/realms/acme"
	testAudience = "allodium-data-plane"
	testOrigin   = "https://acme.app.allodium.io"
	testKID      = "issuer-1"
	testHost     = "wh-abc123.dp.example.com"
	testPath     = "/v1/statement"
)

var testNow = time.Unix(1_800_000_000, 0)

type testKeys struct {
	issuer  *rsa.PrivateKey
	browser *ecdsa.PrivateKey
	other   *ecdsa.PrivateKey
}

// RSA generation is slow, so the keys are made once per test binary.
var loadKeys = sync.OnceValue(func() testKeys {
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return testKeys{issuer: issuer, browser: newP256(), other: newP256()}
})

func newP256() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func newP384(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testConfig() Config {
	return Config{Issuer: testIssuer, Audience: testAudience, AllowedOrigin: testOrigin}.WithDefaults()
}

func testKeySet() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &loadKeys().issuer.PublicKey, KeyID: testKID, Algorithm: "RS256", Use: "sig",
	}}}
}

func jktOf(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	jwk := jose.JSONWebKey{Key: &k.PublicKey}
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(tp)
}

func sign(t *testing.T, key jose.SigningKey, opts *jose.SignerOptions, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(key, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func tokenClaimsMap(t *testing.T) map[string]any {
	return map[string]any{
		"iss": testIssuer,
		"sub": "user-42",
		"aud": testAudience,
		"exp": testNow.Add(5 * time.Minute).Unix(),
		"iat": testNow.Unix(),
		"typ": "DPoP",
		"cnf": map[string]any{"jkt": jktOf(t, loadKeys().browser)},
	}
}

// signToken signs claims with the issuer key under kid.
func signToken(t *testing.T, kid string, claims map[string]any) string {
	t.Helper()
	key := jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: loadKeys().issuer, KeyID: kid}}
	return sign(t, key, &jose.SignerOptions{}, claims)
}

// newToken is a valid access token, after mutate edits its claims.
func newToken(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	claims := tokenClaimsMap(t)
	if mutate != nil {
		mutate(claims)
	}
	return signToken(t, testKID, claims)
}

func proofClaimsMap(token string) map[string]any {
	return map[string]any{
		"jti": "proof-1",
		"htm": "POST",
		"htu": "https://" + testHost + testPath,
		"iat": testNow.Unix(),
		"ath": accessTokenHash(token),
	}
}

// signProof signs claims with key, embedding its public jwk and typ
// dpop+jwt; extra headers override those.
func signProof(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any, extra map[jose.HeaderKey]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{EmbedJWK: true}).WithType(proofType)
	for k, v := range extra {
		opts = opts.WithHeader(k, v)
	}
	return sign(t, jose.SigningKey{Algorithm: jose.ES256, Key: key}, opts, claims)
}

// newProof is a valid proof for token by the browser key, after mutate edits
// its claims.
func newProof(t *testing.T, token string, mutate func(map[string]any)) string {
	t.Helper()
	claims := proofClaimsMap(token)
	if mutate != nil {
		mutate(claims)
	}
	return signProof(t, loadKeys().browser, claims, nil)
}

// unsignedJWS assembles a compact JWS with an empty signature, for headers
// go-jose refuses to produce (alg none).
func unsignedJWS(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c) + "."
}

func testRequest(token, proof string) Request {
	return Request{
		Method:        "POST",
		Host:          testHost,
		Path:          testPath,
		Authorization: "DPoP " + token,
		DPoP:          proof,
		Origin:        testOrigin,
	}
}

func wantReason(t *testing.T, err error, want Reason) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("expected %s, got no error", want)
	}
	if got := ReasonOf(err); got != want {
		t.Fatalf("reason = %s, want %s (err: %v)", got, want, err)
	}
}
