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
	if !(TenantIdentity{Issuer: "https://kc/realms/t1", Audience: "trino", JWKSURI: "https://kc/realms/t1/protocol/openid-connect/certs"}).Configured() {
		t.Error("identity with a jwks_uri must be Configured")
	}
	if !(TenantIdentity{JWKSURI: "https://example.com/jwks"}).Configured() {
		t.Error("identity with only a jwks_uri (no issuer) must be Configured")
	}
}

func TestValidate(t *testing.T) {
	const jwksURI = "https://kc/realms/t1/protocol/openid-connect/certs"
	cases := []struct {
		name    string
		id      TenantIdentity
		wantErr string
	}{
		{"unconfigured is valid", identity("", ""), ""},
		{"complete static JWKS is valid", identity("https://kc/realms/t1", "trino", testJWK), ""},
		{"complete URI is valid", TenantIdentity{Issuer: "https://kc/realms/t1", Audience: "trino", JWKSURI: jwksURI}, ""},
		{"both static JWKS and URI is valid", TenantIdentity{
			Issuer: "https://kc/realms/t1", Audience: "trino",
			JWKS:    JWKS{Keys: []json.RawMessage{json.RawMessage(testJWK)}},
			JWKSURI: jwksURI,
		}, ""},
		{"missing audience (static)", identity("https://kc/realms/t1", "", testJWK), "audience is required"},
		{"missing audience (URI)", TenantIdentity{Issuer: "https://kc/realms/t1", Audience: "", JWKSURI: jwksURI}, "audience is required"},
		{"missing both keys and URI", identity("https://kc/realms/t1", "trino"), "at least one of jwks or jwks_uri"},
		{"missing issuer but keys present", identity("", "trino", testJWK), "issuer is required"},
		{"missing issuer but URI present", TenantIdentity{Issuer: "", Audience: "trino", JWKSURI: jwksURI}, "issuer is required"},
		{"jwks_uri with http:// scheme is rejected", TenantIdentity{Issuer: "https://kc/realms/t1", Audience: "trino", JWKSURI: "http://kc/realms/t1/protocol/openid-connect/certs"}, "must use the https://"},
		{"jwks_uri with file:// scheme is rejected", TenantIdentity{Issuer: "https://kc/realms/t1", Audience: "trino", JWKSURI: "file:///etc/jwks.json"}, "must use the https://"},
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

// TestDeriveTrinoJWTAuth_JWKSURI verifies the live-JWKS-URI path: key-file is set
// to the URI (not a local path), no JWKS file is embedded, and no mount path is
// set — so callers know not to add a ConfigMap key or volume mount.
func TestDeriveTrinoJWTAuth_JWKSURI(t *testing.T) {
	const jwksURI = "https://kc/realms/t1/protocol/openid-connect/certs"
	ti := TenantIdentity{Issuer: "https://kc/realms/t1", Audience: "trino-t1", JWKSURI: jwksURI}
	auth, err := DeriveTrinoJWTAuth(ti, "/etc/trino/jwt/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Properties["http-server.authentication.jwt.key-file"] != jwksURI {
		t.Errorf("key-file = %q, want URI %q", auth.Properties["http-server.authentication.jwt.key-file"], jwksURI)
	}
	if auth.Properties["http-server.authentication.jwt.required-issuer"] != "https://kc/realms/t1" {
		t.Errorf("required-issuer not set: %q", auth.Properties["http-server.authentication.jwt.required-issuer"])
	}
	if auth.Properties["http-server.authentication.jwt.required-audience"] != "trino-t1" {
		t.Errorf("required-audience not set: %q", auth.Properties["http-server.authentication.jwt.required-audience"])
	}
	// No static file to mount — callers must not add a ConfigMap key or volume.
	if auth.JWKSFile != "" {
		t.Errorf("URI mode must not produce an embedded JWKS file, got: %q", auth.JWKSFile)
	}
	if auth.KeyFilePath != "" {
		t.Errorf("URI mode must not set a KeyFilePath (nothing to mount), got: %q", auth.KeyFilePath)
	}
	if !strings.Contains(auth.Lines(), "http-server.authentication.type=JWT") {
		t.Errorf("Lines() missing type property:\n%s", auth.Lines())
	}
}

// TestDeriveTrinoJWTAuth_URITakesPrecedenceOverStaticJWKS verifies that when both
// a JWKS URI and embedded static keys are set, the URI wins for Trino's key-file —
// so Trino fetches live keys while Spark Connect can still use the embedded keys.
func TestDeriveTrinoJWTAuth_URITakesPrecedenceOverStaticJWKS(t *testing.T) {
	const jwksURI = "https://kc/realms/t1/protocol/openid-connect/certs"
	ti := TenantIdentity{
		Issuer: "https://kc/realms/t1", Audience: "trino-t1",
		JWKS:    JWKS{Keys: []json.RawMessage{json.RawMessage(testJWK)}},
		JWKSURI: jwksURI,
	}
	auth, err := DeriveTrinoJWTAuth(ti, "/etc/trino/jwt/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Properties["http-server.authentication.jwt.key-file"] != jwksURI {
		t.Errorf("URI must take precedence over static JWKS: key-file = %q, want %q",
			auth.Properties["http-server.authentication.jwt.key-file"], jwksURI)
	}
	if auth.JWKSFile != "" {
		t.Errorf("URI-precedence mode must not produce an embedded JWKS file")
	}
}

func TestDeriveSparkConnectAuth_Unconfigured(t *testing.T) {
	auth, err := DeriveSparkConnectAuth(identity("", ""), 15002, 15003, "/etc/envoy/envoy.json")
	if err != nil {
		t.Fatal(err)
	}
	if auth.EnvoyConfig != "" || auth.ListenPort != 0 || auth.UpstreamPort != 0 {
		t.Error("unconfigured identity must derive no auth (backward-compatible no-auth path)")
	}
}

func TestDeriveSparkConnectAuth_PartialRejected(t *testing.T) {
	if _, err := DeriveSparkConnectAuth(identity("https://kc/realms/t1", "", testJWK), 15002, 15003, "/x"); err == nil {
		t.Error("expected error for identity missing audience")
	}
}

func TestDeriveSparkConnectAuth_Configured(t *testing.T) {
	auth, err := DeriveSparkConnectAuth(identity("https://kc/realms/tenant-a", "spark-a", testJWK), 15002, 15003, "/etc/envoy/envoy.json")
	if err != nil {
		t.Fatal(err)
	}
	if auth.ListenPort != 15002 || auth.UpstreamPort != 15003 {
		t.Fatalf("ports not carried through: listen=%d upstream=%d", auth.ListenPort, auth.UpstreamPort)
	}
	if auth.ConfigPath != "/etc/envoy/envoy.json" {
		t.Errorf("config path = %q", auth.ConfigPath)
	}

	// The rendered bootstrap must be valid JSON and a well-formed Envoy config.
	var boot map[string]any
	if err := json.Unmarshal([]byte(auth.EnvoyConfig), &boot); err != nil {
		t.Fatalf("Envoy config is not valid JSON: %v\n%s", err, auth.EnvoyConfig)
	}

	// Determinism: re-deriving yields byte-identical config (no churny ConfigMap).
	auth2, _ := DeriveSparkConnectAuth(identity("https://kc/realms/tenant-a", "spark-a", testJWK), 15002, 15003, "/etc/envoy/envoy.json")
	if auth.EnvoyConfig != auth2.EnvoyConfig {
		t.Error("Envoy config render is not deterministic")
	}

	// The jwt_authn provider must pin THIS tenant's issuer + audience and embed
	// the JWKS, so a token minted for another tenant/realm is rejected.
	cfg := auth.EnvoyConfig
	for _, want := range []string{
		"jwt_authn",
		"https://kc/realms/tenant-a", // required issuer
		"spark-a",                    // required audience
		"test-key-1",                 // embedded JWKS key id
		"127.0.0.1",                  // upstream bound to loopback
		"HTTP2",                      // gRPC codec
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("Envoy config missing %q:\n%s", want, cfg)
		}
	}
}

// TestDeriveSparkConnectAuth_WrongTenantRejected documents the isolation
// guarantee: the provider's issuer and audiences are pinned to this tenant, so a
// structurally-valid JWT carrying a different iss/aud fails jwt_authn even if its
// signature would verify — mirroring Trino's required-issuer/required-audience.
func TestDeriveSparkConnectAuth_WrongTenantRejected(t *testing.T) {
	auth, err := DeriveSparkConnectAuth(identity("https://kc/realms/tenant-a", "spark-a", testJWK), 15002, 15003, "/x")
	if err != nil {
		t.Fatal(err)
	}
	var boot map[string]any
	if err := json.Unmarshal([]byte(auth.EnvoyConfig), &boot); err != nil {
		t.Fatal(err)
	}
	// Walk to the jwt_authn provider and assert issuer + audiences are pinned.
	hcm := boot["static_resources"].(map[string]any)["listeners"].([]any)[0].(map[string]any)["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
	provider := hcm["http_filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)["providers"].(map[string]any)["tenant"].(map[string]any)
	if provider["issuer"] != "https://kc/realms/tenant-a" {
		t.Errorf("issuer not pinned: %v", provider["issuer"])
	}
	auds := provider["audiences"].([]any)
	if len(auds) != 1 || auds[0] != "spark-a" {
		t.Errorf("audience not pinned to this tenant: %v", auds)
	}
}

// TestDeriveSparkConnectAuth_ProvenanceClaimSurfaced covers al-d59.3: the
// idp_alias/amr login-provenance claims a control-plane-issued token may carry
// (al-d59.2) are surfaced into the sidecar's access log via Envoy's
// payload_in_metadata + DYNAMIC_METADATA access log formatter, but never
// consulted by jwt_authn's own accept/reject "requires" rule — so a token
// without the claim (e.g. any pre-al-d59.2 token) still authenticates.
func TestDeriveSparkConnectAuth_ProvenanceClaimSurfaced(t *testing.T) {
	auth, err := DeriveSparkConnectAuth(identity("https://kc/realms/tenant-a", "spark-a", testJWK), 15002, 15003, "/x")
	if err != nil {
		t.Fatal(err)
	}
	var boot map[string]any
	if err := json.Unmarshal([]byte(auth.EnvoyConfig), &boot); err != nil {
		t.Fatal(err)
	}
	hcm := boot["static_resources"].(map[string]any)["listeners"].([]any)[0].(map[string]any)["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
	httpFilters := hcm["http_filters"].([]any)
	provider := httpFilters[0].(map[string]any)["typed_config"].(map[string]any)["providers"].(map[string]any)["tenant"].(map[string]any)

	// The verified token's decoded claims are stashed in dynamic metadata...
	if provider["payload_in_metadata"] != "jwt_payload" {
		t.Errorf("provider must set payload_in_metadata so claims are available to the access log, got %v", provider["payload_in_metadata"])
	}

	// ...and the access log format reads idp_alias/amr back out of that metadata.
	accessLogs, ok := hcm["access_log"].([]any)
	if !ok || len(accessLogs) == 0 {
		t.Fatal("expected at least one access_log entry surfacing login provenance")
	}
	jsonFormat := accessLogs[0].(map[string]any)["typed_config"].(map[string]any)["log_format"].(map[string]any)["json_format"].(map[string]any)
	for claim, want := range map[string]string{
		"idp_alias": "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:jwt_payload:idp_alias)%",
		"amr":       "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:jwt_payload:amr)%",
	} {
		if got := jsonFormat[claim]; got != want {
			t.Errorf("access log field %q = %q, want %q", claim, got, want)
		}
	}

	// Non-enforcement: the "requires" rule only names the provider, never a
	// claim — a request lacking idp_alias/amr is not rejected for that reason.
	rules := hcm["http_filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)["rules"].([]any)
	requires := rules[0].(map[string]any)["requires"].(map[string]any)
	if len(requires) != 1 || requires["provider_name"] != "tenant" {
		t.Errorf("requires rule must only gate on provider_name (never idp_alias/amr): %v", requires)
	}
}
