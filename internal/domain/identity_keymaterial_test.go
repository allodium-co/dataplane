package domain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"strings"
	"testing"
)

// The tests in this file hold the line that a tenant's key set is public
// verification input only: symmetric keys and private key members are refused
// by validation on both engines, and whatever reaches Envoy's config carries
// the public members of the signing keys and nothing else.

// rsaPrivateJWK is a real RSA key pair encoded with every RFC 7518 private
// member alongside the public ones, the shape a key-management export or a
// copy-paste mistake produces. It returns the JWK and the secret values, so a
// test can prove none of them reach rendered output.
func rsaPrivateJWK(t *testing.T, kid string) (string, []string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	k.Precompute()
	secrets := map[string]string{
		"d":  b64url(k.D.Bytes()),
		"p":  b64url(k.Primes[0].Bytes()),
		"q":  b64url(k.Primes[1].Bytes()),
		"dp": b64url(k.Precomputed.Dp.Bytes()),
		"dq": b64url(k.Precomputed.Dq.Bytes()),
		"qi": b64url(k.Precomputed.Qinv.Bytes()),
	}
	m := map[string]any{
		"kty": "RSA", "use": "sig", "kid": kid, "alg": "RS256",
		"n": b64url(k.N.Bytes()), "e": b64url([]byte{1, 0, 1}),
	}
	values := make([]string, 0, len(secrets))
	for name, v := range secrets {
		m[name] = v
		values = append(values, v)
	}
	return mustJSON(t, m), values
}

// ecPrivateJWK is a real P-256 key pair encoded with its private scalar d.
func ecPrivateJWK(t *testing.T, kid string) (string, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	d := b64url(priv)
	return mustJSON(t, map[string]any{
		"kty": "EC", "use": "sig", "kid": kid, "crv": "P-256",
		"x": b64url(pub[1:33]), "y": b64url(pub[33:]), "d": d,
	}), d
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// withMember returns the JWK object raw with one extra member set.
func withMember(t *testing.T, raw, name string, value any) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	m[name] = value
	return mustJSON(t, m)
}

// canary is a distinctive symmetric key value: if it appears anywhere in an
// error or rendered config, secret material leaked.
var canary = b64url([]byte("canary-key-material-that-must-never-be-rendered"))

// secretKeySets are key sets that each carry secret material in some form,
// alongside a well-formed public signing key so the set is otherwise usable.
func secretKeySets(t *testing.T) []struct {
	name    string
	keys    []string
	secrets []string
	wantErr string
} {
	t.Helper()
	pub := rsaJWK(t, newRSAKey(t), "good", "sig")
	rsaPriv, rsaSecrets := rsaPrivateJWK(t, "rsa-priv")
	ecPriv, ecD := ecPrivateJWK(t, "ec-priv")
	return []struct {
		name    string
		keys    []string
		secrets []string
		wantErr string
	}{
		{"oct signing key", []string{pub, `{"kty":"oct","use":"sig","kid":"h","alg":"HS256","k":"` + canary + `"}`}, []string{canary}, "symmetric (oct) key"},
		{"oct key without k", []string{pub, `{"kty":"oct","kid":"h"}`}, nil, "symmetric (oct) key"},
		{"oct encryption key", []string{pub, `{"kty":"oct","use":"enc","kid":"h","k":"` + canary + `"}`}, []string{canary}, "symmetric (oct) key"},
		{"RSA private key", []string{pub, rsaPriv}, rsaSecrets, "private key member"},
		{"EC private key", []string{pub, ecPriv}, []string{ecD}, "private key member \"d\""},
		{"private key marked enc", []string{pub, withMember(t, ecPriv, "use", "enc")}, []string{ecD}, "private key member \"d\""},
		{"k on an RSA key", []string{withMember(t, pub, "k", canary)}, []string{canary}, "private key member \"k\""},
		{"multi-prime oth", []string{withMember(t, pub, "oth", []map[string]string{{"r": canary, "d": canary, "t": canary}})}, []string{canary}, "private key member \"oth\""},
		{"null d still refused", []string{withMember(t, pub, "d", nil)}, nil, "private key member \"d\""},
		{"empty dp still refused", []string{withMember(t, pub, "dp", "")}, nil, "private key member \"dp\""},
	}
}

// TestValidate_RejectsSecretKeyMaterial proves validation refuses every key
// set carrying secret material, and that the error never echoes it.
func TestValidate_RejectsSecretKeyMaterial(t *testing.T) {
	for _, tc := range secretKeySets(t) {
		t.Run(tc.name, func(t *testing.T) {
			err := identity("https://kc/realms/t1", "aud", tc.keys...).Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			for _, s := range tc.secrets {
				if strings.Contains(err.Error(), s) {
					t.Fatalf("error leaks secret material: %v", err)
				}
			}
		})
	}
}

// TestValidate_RejectsNonObjectKey covers a key that is valid JSON but not a
// JWK object, which the member check cannot inspect.
func TestValidate_RejectsNonObjectKey(t *testing.T) {
	for _, raw := range []string{`[1]`, `"RSA"`, `null`} {
		err := identity("https://kc/realms/t1", "aud", raw).Validate()
		if err == nil || !strings.Contains(err.Error(), "not a JSON object") {
			t.Errorf("key %s: expected a not-a-JSON-object error, got %v", raw, err)
		}
	}
}

// TestDeriveSparkConnectAuth_SecretKeyMaterialNeverRendered proves no Envoy
// config is rendered from a key set carrying secret material, in static mode
// and when a jwks_uri would otherwise take over, and that Trino refuses the
// same inputs.
func TestDeriveSparkConnectAuth_SecretKeyMaterialNeverRendered(t *testing.T) {
	for _, tc := range secretKeySets(t) {
		t.Run(tc.name, func(t *testing.T) {
			static := identity("https://kc/realms/t1", "spark", tc.keys...)
			withURI := static
			withURI.JWKSURI = "https://kc.example.com/certs"
			for mode, ti := range map[string]TenantIdentity{"static": static, "uri": withURI} {
				auth, err := DeriveSparkConnectAuth(ti, 15002, 15003, "/etc/envoy/envoy.json", "")
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("%s: expected error containing %q, got %v", mode, tc.wantErr, err)
				}
				if auth.EnvoyConfig != "" {
					t.Fatalf("%s: rendered an Envoy config despite the error:\n%s", mode, auth.EnvoyConfig)
				}
				if _, err := DeriveTrinoJWTAuth(ti, "/etc/trino/jwt", ""); err == nil {
					t.Fatalf("%s: Trino accepted a key set Spark refuses", mode)
				}
			}
		})
	}
}

// TestJWKSDocument_PublicMembersOnly proves the document is rebuilt from an
// allowlist of public members: unknown, certificate and private members are
// dropped even when validation was skipped, and non-signing keys are left out.
func TestJWKSDocument_PublicMembersOnly(t *testing.T) {
	rsaPriv, rsaSecrets := rsaPrivateJWK(t, "rsa-1")
	rsaPriv = withMember(t, rsaPriv, "x-vendor-secret", canary)
	ecPriv, ecD := ecPrivateJWK(t, "ec-1")
	enc := rsaJWK(t, newRSAKey(t), "enc-1", "enc")

	doc, err := jwksDocumentOf(rsaPriv, ecPriv, enc)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range append(rsaSecrets, ecD, canary, "MIIBfake") {
		if strings.Contains(doc, s) {
			t.Fatalf("JWKS document carries a non-public member value %q:\n%s", s, doc)
		}
	}

	var parsed struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(doc), &parsed); err != nil {
		t.Fatalf("rendered JWKS is not valid JSON: %v", err)
	}
	if len(parsed.Keys) != 2 {
		t.Fatalf("want the two signing keys (enc key dropped), got %d:\n%s", len(parsed.Keys), doc)
	}
	allowed := map[string]map[string]bool{
		"RSA": {"kty": true, "use": true, "kid": true, "alg": true, "n": true, "e": true},
		"EC":  {"kty": true, "use": true, "kid": true, "crv": true, "x": true, "y": true},
	}
	for _, k := range parsed.Keys {
		kty, _ := k["kty"].(string)
		for member := range k {
			if !allowed[kty][member] {
				t.Errorf("%s key %v carries member %q outside the public allowlist", kty, k["kid"], member)
			}
		}
	}
}

// jwksDocumentOf renders keys without validating them first, so the test sees
// the document's own filtering rather than validation's.
func jwksDocumentOf(keys ...string) (string, error) {
	return TenantIdentity{JWKS: jwksOf(keys...)}.JWKSDocument()
}

// TestJWKSDocument_Rejects proves the document refuses key sets Envoy could
// not verify a token with, the same way the Trino path does.
func TestJWKSDocument_Rejects(t *testing.T) {
	cases := []struct {
		name    string
		keys    []string
		wantErr string
	}{
		{"only enc keys", []string{rsaJWK(t, newRSAKey(t), "e1", "enc")}, "no signing keys"},
		{"oct signing key", []string{`{"kty":"oct","kid":"h","k":"` + canary + `"}`}, "unsupported key type"},
		{"OKP key", []string{`{"kty":"OKP","kid":"o","crv":"Ed25519","x":"AQ"}`}, "unsupported key type"},
		{"RSA missing n", []string{`{"kty":"RSA","kid":"r","e":"AQAB"}`}, `missing "n"`},
		{"EC off curve", []string{`{"kty":"EC","kid":"c","crv":"P-256","x":"AQ","y":"AQ"}`}, "invalid EC point"},
		{"not an object", []string{`[1]`}, "jwks key 0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := jwksDocumentOf(tc.keys...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			if doc != "" || strings.Contains(err.Error(), canary) {
				t.Fatalf("rejected key set leaked into output: doc=%q err=%v", doc, err)
			}
		})
	}
}

// TestDeriveSparkConnectAuth_StaticKeysFiltered proves the rendered Envoy
// config inlines a valid key's public members and drops the rest.
func TestDeriveSparkConnectAuth_StaticKeysFiltered(t *testing.T) {
	key := withMember(t, rsaJWK(t, newRSAKey(t), "sig-1", "sig"), "x-vendor", canary)
	auth, err := DeriveSparkConnectAuth(identity("https://kc/realms/t1", "spark", key), 15002, 15003, "/etc/envoy/envoy.json", "")
	if err != nil {
		t.Fatal(err)
	}
	var boot map[string]any
	if err := json.Unmarshal([]byte(auth.EnvoyConfig), &boot); err != nil {
		t.Fatalf("Envoy config is not valid JSON: %v", err)
	}
	inline, _ := jwtProvider(t, boot)["local_jwks"].(map[string]any)["inline_string"].(string)
	if !strings.Contains(inline, `"kid": "sig-1"`) {
		t.Fatalf("inline JWKS lacks the signing key:\n%s", inline)
	}
	for _, leaked := range []string{canary, "x-vendor", "x5c"} {
		if strings.Contains(auth.EnvoyConfig, leaked) {
			t.Errorf("Envoy config carries non-public member %q", leaked)
		}
	}
}
