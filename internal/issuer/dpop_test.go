package issuer_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/allodium-co/dataplane/internal/issuer"
)

func newDPoPBrowserKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate DPoP key: %v", err)
	}
	jwk := jose.JSONWebKey{Key: &key.PublicKey, Algorithm: string(jose.ES256)}
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	return key, base64.RawURLEncoding.EncodeToString(tp)
}

func makeDPoPProof(t *testing.T, key *ecdsa.PrivateKey, typ, htm, htu, jti string, iat time.Time) string {
	t.Helper()
	pubJWK := &jose.JSONWebKey{Key: &key.PublicKey}
	opts := (&jose.SignerOptions{}).WithHeader("jwk", pubJWK)
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, opts)
	if err != nil {
		t.Fatalf("new DPoP signer: %v", err)
	}
	claims := map[string]any{
		"jti": jti,
		"htm": htm,
		"htu": htu,
	}
	if !iat.IsZero() {
		claims["iat"] = jwt.NewNumericDate(iat)
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatalf("sign DPoP proof: %v", err)
	}
	return tok
}

func TestExtractSingleDPoPHeader(t *testing.T) {
	if _, err := issuer.ExtractSingleDPoPHeader(http.Header{}); !errors.Is(err, issuer.ErrDPoPMissing) {
		t.Fatalf("missing header err = %v, want ErrDPoPMissing", err)
	}
	dup := http.Header{}
	dup.Add("DPoP", "a.b.c")
	dup.Add("DPoP", "d.e.f")
	if _, err := issuer.ExtractSingleDPoPHeader(dup); !errors.Is(err, issuer.ErrDPoPInvalid) {
		t.Fatalf("duplicate header err = %v, want ErrDPoPInvalid", err)
	}
	comma := http.Header{"Dpop": []string{"a.b.c, d.e.f"}}
	if _, err := issuer.ExtractSingleDPoPHeader(comma); !errors.Is(err, issuer.ErrDPoPInvalid) {
		t.Fatalf("comma header err = %v, want ErrDPoPInvalid", err)
	}
	valid := http.Header{"Dpop": []string{" a.b.c "}}
	got, err := issuer.ExtractSingleDPoPHeader(valid)
	if err != nil || got != "a.b.c" {
		t.Fatalf("valid header = (%q, %v), want (a.b.c, nil)", got, err)
	}
}

func TestVerifyTokenDPoPProof(t *testing.T) {
	const tokenURL = "https://login.lakehouse.example.com/oauth/token"
	now := time.Unix(1700000000, 0)
	key, wantJKT := newDPoPBrowserKey(t)

	good := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, "https://LOGIN.LAKEHOUSE.EXAMPLE.COM:443/oauth/token?ignored=1#frag", "jti-1", now)
	proof, err := issuer.VerifyTokenDPoPProof(good, http.MethodPost, tokenURL, issuer.DefaultProofMaxAge, issuer.DefaultProofMaxSkew, now)
	if err != nil {
		t.Fatalf("VerifyTokenDPoPProof valid: %v", err)
	}
	if proof.JKT != wantJKT || proof.JTI != "jti-1" || proof.ReplayKey() == "" || proof.OwnerHash() == "" {
		t.Fatalf("unexpected proof: %+v", proof)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: rsaKey},
		(&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", &jose.JSONWebKey{Key: &rsaKey.PublicKey}),
	)
	if err != nil {
		t.Fatal(err)
	}
	rsaProof, err := jwt.Signed(rsaSigner).Claims(map[string]any{"jti": "j", "htm": "POST", "htu": tokenURL, "iat": now.Unix()}).Serialize()
	if err != nil {
		t.Fatal(err)
	}

	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"malformed", "not-a-jwt"},
		{"wrong typ", makeDPoPProof(t, key, "JWT", http.MethodPost, tokenURL, "j1", now)},
		{"wrong alg RS256", rsaProof},
		{"wrong htm", makeDPoPProof(t, key, "dpop+jwt", http.MethodGet, tokenURL, "j2", now)},
		{"wrong htu host", makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, "https://evil.example.com/oauth/token", "j3", now)},
		{"wrong htu scheme", makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, "http://login.lakehouse.example.com/oauth/token", "j4", now)},
		{"wrong htu path", makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, "https://login.lakehouse.example.com/other", "j5", now)},
		{"missing jti", makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, tokenURL, "", now)},
		{"missing iat", makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, tokenURL, "j6", time.Time{})},
		{"expired iat", makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, tokenURL, "j7", now.Add(-2*time.Minute))},
		{"future iat", makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, tokenURL, "j8", now.Add(2*time.Minute))},
		{"tampered signature", good[:len(good)-4] + "AAAA"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := issuer.VerifyTokenDPoPProof(tc.raw, http.MethodPost, tokenURL, issuer.DefaultProofMaxAge, issuer.DefaultProofMaxSkew, now); !errors.Is(err, issuer.ErrDPoPInvalid) {
				t.Fatalf("err = %v, want ErrDPoPInvalid", err)
			}
		})
	}
}
