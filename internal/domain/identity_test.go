package domain

import (
	"encoding/json"
	"strings"
	"testing"
)

// A minimal but structurally valid RSA JWK for tests. The values are not a real
// key — the domain layer only re-serialises them verbatim, it does not verify.
const testJWK = `{"kty":"RSA","use":"sig","kid":"test-key-1","alg":"RS256","n":"abc","e":"AQAB"}`

func identity(issuer, audience string, keys ...string) TenantIdentity {
	raw := make([]json.RawMessage, len(keys))
	for i, k := range keys {
		raw[i] = json.RawMessage(k)
	}
	return TenantIdentity{Issuer: issuer, Audience: audience, JWKS: JWKS{Keys: raw}}
}

func TestConfigured(t *testing.T) {
	if identity("", "").Configured() {
		t.Error("empty identity must not be Configured")
	}
	if !identity("https://kc/realms/t1", "trino").Configured() {
		t.Error("identity with an issuer must be Configured")
	}
	if !identity("", "", testJWK).Configured() {
		t.Error("identity with a key must be Configured")
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name    string
		id      TenantIdentity
		wantErr string
	}{
		{"unconfigured is valid", identity("", ""), ""},
		{"complete is valid", identity("https://kc/realms/t1", "trino", testJWK), ""},
		{"missing audience", identity("https://kc/realms/t1", "", testJWK), "audience is required"},
		{"missing keys", identity("https://kc/realms/t1", "trino"), "at least one key"},
		{"missing issuer but keys present", identity("", "trino", testJWK), "issuer is required"},
		{"invalid jwk json", identity("https://kc/realms/t1", "trino", `{not json}`), "not valid JSON"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.id.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected no error, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestJWKSDocument(t *testing.T) {
	doc, err := identity("https://kc/realms/t1", "trino", testJWK).JWKSDocument()
	if err != nil {
		t.Fatal(err)
	}
	// Must be a valid JWKS document with a top-level "keys" array Trino can read.
	var parsed struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(doc), &parsed); err != nil {
		t.Fatalf("rendered JWKS is not valid JSON: %v\n%s", err, doc)
	}
	if len(parsed.Keys) != 1 || parsed.Keys[0]["kid"] != "test-key-1" {
		t.Fatalf("JWKS document did not carry the key verbatim: %s", doc)
	}
}

func TestDeriveTrinoJWTAuth_Configured(t *testing.T) {
	auth, err := DeriveTrinoJWTAuth(identity("https://kc/realms/t1", "trino-t1", testJWK), "/etc/trino/jwt/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"http-server.authentication.type":                  "JWT",
		"http-server.authentication.jwt.key-file":          "/etc/trino/jwt/jwks.json",
		"http-server.authentication.jwt.required-issuer":   "https://kc/realms/t1",
		"http-server.authentication.jwt.required-audience": "trino-t1",
		"http-server.authentication.jwt.principal-field":   "sub",
	}
	for k, v := range want {
		if auth.Properties[k] != v {
			t.Errorf("property %q = %q, want %q", k, auth.Properties[k], v)
		}
	}
	if auth.JWKSFile == "" {
		t.Error("expected a rendered JWKS file")
	}
	// Lines() must be deterministic and contain the type=JWT line.
	if l1, l2 := auth.Lines(), auth.Lines(); l1 != l2 {
		t.Error("Lines() is not deterministic")
	}
	if !strings.Contains(auth.Lines(), "http-server.authentication.type=JWT") {
		t.Errorf("Lines() missing type property:\n%s", auth.Lines())
	}
}

// TestDeriveTrinoJWTAuth_WrongTenantShapeRejected asserts the config that makes a
// structurally-valid token from another tenant fail: required-issuer and
// required-audience are pinned to THIS tenant's values, so a JWT carrying a
// different iss/aud is rejected by Trino even if its signature verifies.
func TestDeriveTrinoJWTAuth_WrongTenantShapeRejected(t *testing.T) {
	auth, err := DeriveTrinoJWTAuth(identity("https://kc/realms/tenant-a", "trino-a", testJWK), "/etc/trino/jwt/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Properties["http-server.authentication.jwt.required-issuer"] != "https://kc/realms/tenant-a" {
		t.Error("required-issuer must pin to this tenant's issuer")
	}
	if auth.Properties["http-server.authentication.jwt.required-audience"] != "trino-a" {
		t.Error("required-audience must pin to this tenant's audience")
	}
	// A token minted for tenant-b would carry iss=…/tenant-b, aud=trino-b, which
	// do not match these pinned required-* values, so Trino rejects it.
}

func TestDeriveTrinoJWTAuth_Unconfigured(t *testing.T) {
	auth, err := DeriveTrinoJWTAuth(identity("", ""), "/etc/trino/jwt/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(auth.Properties) != 0 || auth.JWKSFile != "" {
		t.Error("unconfigured identity must derive no auth (backward-compatible no-auth path)")
	}
}

func TestDeriveTrinoJWTAuth_PartialRejected(t *testing.T) {
	if _, err := DeriveTrinoJWTAuth(identity("https://kc/realms/t1", "", testJWK), "/x"); err == nil {
		t.Error("expected error for identity missing audience")
	}
}
