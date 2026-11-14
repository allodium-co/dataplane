package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestVerifyProof(t *testing.T) {
	k := loadKeys()
	token := newToken(t, nil)
	at, err := VerifyAccessToken(token, testKeySet(), testConfig(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	set := func(key string, v any) func(map[string]any) {
		return func(c map[string]any) { c[key] = v }
	}

	cases := []struct {
		name  string
		proof func(t *testing.T) string
		req   func(r *Request)
		want  Reason
	}{
		{name: "valid", proof: func(t *testing.T) string { return newProof(t, token, nil) }},
		{name: "htu with a query string", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "https://"+testHost+testPath+"?x=1"))
		}},
		{name: "request path with a query string", proof: func(t *testing.T) string {
			return newProof(t, token, nil)
		}, req: func(r *Request) { r.Path = testPath + "?slug=abc" }},
		{name: "htu with a fragment", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "https://"+testHost+testPath+"#frag"))
		}},
		{name: "htu with :443", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "https://"+testHost+":443"+testPath))
		}},
		{name: "request host with :443", proof: func(t *testing.T) string {
			return newProof(t, token, nil)
		}, req: func(r *Request) { r.Host = testHost + ":443" }},
		{name: "htu host in upper case", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "https://"+strings.ToUpper(testHost)+testPath))
		}},
		{name: "htu without a path matches /", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "https://"+testHost))
		}, req: func(r *Request) { r.Path = "/?a=b" }},
		{name: "iat at the edge of max age", proof: func(t *testing.T) string {
			return newProof(t, token, set("iat", testNow.Add(-DefaultProofMaxAge).Unix()))
		}},
		{name: "iat at the edge of max future", proof: func(t *testing.T) string {
			return newProof(t, token, set("iat", testNow.Add(DefaultProofMaxFuture).Unix()))
		}},
		{name: "empty", proof: func(*testing.T) string { return "" }, want: ReasonProofMalformed},
		{name: "too large", proof: func(*testing.T) string { return strings.Repeat("a", maxProofBytes+1) }, want: ReasonProofMalformed},
		{name: "header not base64", proof: func(*testing.T) string { return "!!!.e30." }, want: ReasonProofMalformed},
		{name: "header not JSON", proof: func(*testing.T) string { return "bm90LWpzb24.e30." }, want: ReasonProofMalformed},
		{name: "typ wrong", proof: func(t *testing.T) string {
			return signProof(t, k.browser, proofClaimsMap(token), map[jose.HeaderKey]any{"typ": "JWT"})
		}, want: ReasonProofTyp},
		{name: "typ missing", proof: func(t *testing.T) string {
			return unsignedJWS(t, map[string]any{"alg": "ES256"}, proofClaimsMap(token))
		}, want: ReasonProofTyp},
		{name: "alg none", proof: func(t *testing.T) string {
			return unsignedJWS(t, map[string]any{"alg": "none", "typ": proofType}, proofClaimsMap(token))
		}, want: ReasonProofAlg},
		{name: "alg HS256", proof: func(t *testing.T) string {
			key := jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")}
			opts := (&jose.SignerOptions{}).WithType(proofType).WithHeader("jwk", jose.JSONWebKey{Key: &k.browser.PublicKey})
			return sign(t, key, opts, proofClaimsMap(token))
		}, want: ReasonProofAlg},
		{name: "private jwk in header", proof: func(t *testing.T) string {
			return signProof(t, k.browser, proofClaimsMap(token), map[jose.HeaderKey]any{"jwk": jose.JSONWebKey{Key: k.browser}})
		}, want: ReasonProofMalformed},
		{name: "symmetric jwk in header", proof: func(t *testing.T) string {
			oct := map[string]any{"kty": "oct", "k": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}
			return signProof(t, k.browser, proofClaimsMap(token), map[jose.HeaderKey]any{"jwk": oct})
		}, want: ReasonProofMalformed},
		{name: "no jwk in header", proof: func(t *testing.T) string {
			opts := (&jose.SignerOptions{}).WithType(proofType)
			return sign(t, jose.SigningKey{Algorithm: jose.ES256, Key: k.browser}, opts, proofClaimsMap(token))
		}, want: ReasonProofMalformed},
		{name: "jwk is not the signing key", proof: func(t *testing.T) string {
			return signProof(t, k.other, proofClaimsMap(token), map[jose.HeaderKey]any{"jwk": jose.JSONWebKey{Key: &k.browser.PublicKey}})
		}, want: ReasonProofSignature},
		{name: "wrong key: signed by a key other than cnf.jkt", proof: func(t *testing.T) string {
			return signProof(t, k.other, proofClaimsMap(token), nil)
		}, want: ReasonProofKeyMismatch},
		{name: "claims not JSON object", proof: func(t *testing.T) string {
			opts := (&jose.SignerOptions{EmbedJWK: true}).WithType(proofType)
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.browser}, opts)
			if err != nil {
				t.Fatal(err)
			}
			obj, err := signer.Sign([]byte(`[]`))
			if err != nil {
				t.Fatal(err)
			}
			s, err := obj.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			return s
		}, want: ReasonProofMalformed},
		{name: "jti missing", proof: func(t *testing.T) string {
			return newProof(t, token, func(c map[string]any) { delete(c, "jti") })
		}, want: ReasonProofMalformed},
		{name: "jti too long", proof: func(t *testing.T) string {
			return newProof(t, token, set("jti", strings.Repeat("j", maxJTILength+1)))
		}, want: ReasonProofMalformed},
		{name: "htm mismatch", proof: func(t *testing.T) string {
			return newProof(t, token, set("htm", "GET"))
		}, want: ReasonProofHTM},
		{name: "htm case differs", proof: func(t *testing.T) string {
			return newProof(t, token, set("htm", "post"))
		}, want: ReasonProofHTM},
		{name: "wrong htu host", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "https://wh-other.dp.example.com"+testPath))
		}, want: ReasonProofHTU},
		{name: "wrong htu path", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "https://"+testHost+"/v1/statement/executing"))
		}, want: ReasonProofHTU},
		{name: "wrong htu port", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "https://"+testHost+":8443"+testPath))
		}, want: ReasonProofHTU},
		{name: "http scheme in htu", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "http://"+testHost+testPath))
		}, want: ReasonProofHTU},
		{name: "htu with userinfo", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "https://user@"+testHost+testPath))
		}, want: ReasonProofHTU},
		{name: "htu unparseable", proof: func(t *testing.T) string {
			return newProof(t, token, set("htu", "https://"+testHost+"/%zz"))
		}, want: ReasonProofHTU},
		{name: "htu missing", proof: func(t *testing.T) string {
			return newProof(t, token, func(c map[string]any) { delete(c, "htu") })
		}, want: ReasonProofHTU},
		{name: "request host smuggles a path", proof: func(t *testing.T) string {
			return newProof(t, token, nil)
		}, req: func(r *Request) { r.Host = testHost + "/v1"; r.Path = "/statement" }, want: ReasonProofHTU},
		{name: "request host with userinfo", proof: func(t *testing.T) string {
			return newProof(t, token, nil)
		}, req: func(r *Request) { r.Host = "evil@" + testHost }, want: ReasonProofHTU},
		{name: "request path without leading slash", proof: func(t *testing.T) string {
			return newProof(t, token, nil)
		}, req: func(r *Request) { r.Path = "v1/statement" }, want: ReasonProofHTU},
		{name: "iat missing", proof: func(t *testing.T) string {
			return newProof(t, token, func(c map[string]any) { delete(c, "iat") })
		}, want: ReasonProofIAT},
		{name: "iat too old", proof: func(t *testing.T) string {
			return newProof(t, token, set("iat", testNow.Add(-DefaultProofMaxAge-time.Second).Unix()))
		}, want: ReasonProofIAT},
		{name: "iat too far in the future", proof: func(t *testing.T) string {
			return newProof(t, token, set("iat", testNow.Add(DefaultProofMaxFuture+time.Second).Unix()))
		}, want: ReasonProofIAT},
		{name: "ath mismatch", proof: func(t *testing.T) string {
			return newProof(t, token, set("ath", accessTokenHash(token+"x")))
		}, want: ReasonProofATH},
		{name: "ath missing", proof: func(t *testing.T) string {
			return newProof(t, token, func(c map[string]any) { delete(c, "ath") })
		}, want: ReasonProofATH},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := testRequest(token, "")
			if tc.req != nil {
				tc.req(&req)
			}
			got, err := VerifyProof(tc.proof(t), req, at, testConfig(), testNow)
			wantReason(t, err, tc.want)
			if tc.want != "" {
				return
			}
			if got.JTI != "proof-1" || got.JKT != at.JKT {
				t.Fatalf("unexpected proof %+v", got)
			}
		})
	}
}

func TestProofReplayKey(t *testing.T) {
	p := Proof{JTI: "j", JKT: "k"}
	sum := sha256.Sum256([]byte("k\x00j"))
	if got, want := p.ReplayKey(), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("ReplayKey = %s, want %s", got, want)
	}
	// The separator keeps (jkt, jti) pairs that concatenate alike apart.
	if (Proof{JTI: "bc", JKT: "a"}).ReplayKey() == (Proof{JTI: "c", JKT: "ab"}).ReplayKey() {
		t.Fatal("replay keys collide across the jkt/jti boundary")
	}
	if n := len(Proof{JTI: strings.Repeat("x", maxJTILength), JKT: "k"}.ReplayKey()); n != 64 {
		t.Fatalf("replay key length = %d, want 64", n)
	}
}

func TestVerifyProofErrorHidesProof(t *testing.T) {
	token := newToken(t, nil)
	at, err := VerifyAccessToken(token, testKeySet(), testConfig(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	proof := newProof(t, token, func(c map[string]any) { c["htm"] = "SECRET-METHOD" })
	_, err = VerifyProof(proof, testRequest(token, proof), at, testConfig(), testNow)
	if err == nil || strings.Contains(err.Error(), proof) || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error leaks proof contents: %v", err)
	}
}
