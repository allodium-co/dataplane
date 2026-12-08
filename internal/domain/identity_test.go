package domain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"reflect"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	// Registered so protojson can resolve each typed_config the bootstrap
	// carries; an Any of an unregistered type fails to decode.
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/stream/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/network/dns_resolver/getaddrinfo/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/anypb"
)

// A minimal but structurally valid RSA JWK for tests. The values are not a real
// key: the domain layer decodes them but never verifies a signature with them.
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
	// Must be a valid JWKS document with a top-level "keys" array Envoy can read.
	var parsed struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(doc), &parsed); err != nil {
		t.Fatalf("rendered JWKS is not valid JSON: %v\n%s", err, doc)
	}
	if len(parsed.Keys) != 1 || parsed.Keys[0]["kid"] != "test-key-1" {
		t.Fatalf("JWKS document did not carry the signing key: %s", doc)
	}
}

func TestDeriveTrinoJWTAuth_Configured(t *testing.T) {
	auth, err := DeriveTrinoJWTAuth(identity("https://kc/realms/t1", "trino-t1", testJWK), "/etc/trino/jwt", "")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"http-server.authentication.type":                  "JWT",
		"http-server.authentication.jwt.key-file":          "/etc/trino/jwt/${KID}.pem",
		"http-server.authentication.jwt.required-issuer":   "https://kc/realms/t1",
		"http-server.authentication.jwt.required-audience": "trino-t1",
		"http-server.authentication.jwt.principal-field":   "preferred_username",
	}
	for k, v := range want {
		if auth.Properties[k] != v {
			t.Errorf("property %q = %q, want %q", k, auth.Properties[k], v)
		}
	}
	if len(auth.KeyFiles) != 1 || auth.KeyFiles[0].Name != "test-key-1.pem" || auth.KeyDir != "/etc/trino/jwt" {
		t.Errorf("expected one test-key-1.pem key file under /etc/trino/jwt, got dir=%q files=%v", auth.KeyDir, auth.KeyFiles)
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
	auth, err := DeriveTrinoJWTAuth(identity("https://kc/realms/tenant-a", "trino-a", testJWK), "/etc/trino/jwt", "")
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
	auth, err := DeriveTrinoJWTAuth(identity("", ""), "/etc/trino/jwt", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(auth.Properties) != 0 || len(auth.KeyFiles) != 0 {
		t.Error("unconfigured identity must derive no auth (backward-compatible no-auth path)")
	}
}

func TestDeriveTrinoJWTAuth_PartialRejected(t *testing.T) {
	if _, err := DeriveTrinoJWTAuth(identity("https://kc/realms/t1", "", testJWK), "/x", ""); err == nil {
		t.Error("expected error for identity missing audience")
	}
}

// TestDeriveTrinoJWTAuth_JWKSURI verifies the live-JWKS-URI path: key-file is set
// to the URI (not a local path), no JWKS file is embedded, and no mount path is
// set — so callers know not to add a ConfigMap key or volume mount.
func TestDeriveTrinoJWTAuth_JWKSURI(t *testing.T) {
	const jwksURI = "https://kc/realms/t1/protocol/openid-connect/certs"
	ti := TenantIdentity{Issuer: "https://kc/realms/t1", Audience: "trino-t1", JWKSURI: jwksURI}
	auth, err := DeriveTrinoJWTAuth(ti, "/etc/trino/jwt", "")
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
	if len(auth.KeyFiles) != 0 {
		t.Errorf("URI mode must not produce embedded key files, got: %v", auth.KeyFiles)
	}
	if auth.KeyDir != "" {
		t.Errorf("URI mode must not set a KeyDir (nothing to mount), got: %q", auth.KeyDir)
	}
	if !strings.Contains(auth.Lines(), "http-server.authentication.type=JWT") {
		t.Errorf("Lines() missing type property:\n%s", auth.Lines())
	}
}

// TestDeriveTrinoJWTAuth_URITakesPrecedenceOverStaticJWKS verifies that when both
// a JWKS URI and embedded static keys are set, the URI wins for Trino's key-file.
// Spark Connect applies the same precedence (TestDeriveSparkConnectAuth_KeySource).
func TestDeriveTrinoJWTAuth_URITakesPrecedenceOverStaticJWKS(t *testing.T) {
	const jwksURI = "https://kc/realms/t1/protocol/openid-connect/certs"
	ti := TenantIdentity{
		Issuer: "https://kc/realms/t1", Audience: "trino-t1",
		JWKS:    JWKS{Keys: []json.RawMessage{json.RawMessage(testJWK)}},
		JWKSURI: jwksURI,
	}
	auth, err := DeriveTrinoJWTAuth(ti, "/etc/trino/jwt", "")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Properties["http-server.authentication.jwt.key-file"] != jwksURI {
		t.Errorf("URI must take precedence over static JWKS: key-file = %q, want %q",
			auth.Properties["http-server.authentication.jwt.key-file"], jwksURI)
	}
	if len(auth.KeyFiles) != 0 || auth.KeyDir != "" {
		t.Errorf("URI-precedence mode must not produce embedded key files")
	}
}

// TestDeriveTrinoJWTAuth_JWKSTrustStore verifies the JWKS fetch trust store is
// wired only where Trino actually fetches keys: URI mode with a path sets the
// jwk.http-client property and tells the caller where to mount the bundle; URI
// mode without a path, and static mode with or without one, leave both unset.
func TestDeriveTrinoJWTAuth_JWKSTrustStore(t *testing.T) {
	const (
		jwksURI   = "https://kc/realms/t1/protocol/openid-connect/certs"
		trustPath = "/etc/trino/control-plane-ca/ca.crt"
		property  = "jwk.http-client.trust-store-path"
	)
	uri := TenantIdentity{Issuer: "https://kc/realms/t1", Audience: "trino-t1", JWKSURI: jwksURI}
	static := identity("https://kc/realms/t1", "trino-t1", testJWK)
	tests := []struct {
		name      string
		ti        TenantIdentity
		trustPath string
		wantPath  string
	}{
		{name: "uri mode with trust store", ti: uri, trustPath: trustPath, wantPath: trustPath},
		{name: "uri mode trims trust store path", ti: uri, trustPath: "  " + trustPath + " ", wantPath: trustPath},
		{name: "uri mode without trust store", ti: uri, trustPath: "", wantPath: ""},
		{name: "uri mode blank trust store", ti: uri, trustPath: "   ", wantPath: ""},
		{name: "static mode ignores trust store", ti: static, trustPath: trustPath, wantPath: ""},
		{name: "static mode without trust store", ti: static, trustPath: "", wantPath: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, err := DeriveTrinoJWTAuth(tt.ti, "/etc/trino/jwt", tt.trustPath)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := auth.Properties[property]
			if tt.wantPath == "" {
				if ok {
					t.Errorf("%s must be absent, got %q", property, got)
				}
			} else if got != tt.wantPath {
				t.Errorf("%s = %q, want %q", property, got, tt.wantPath)
			}
			if auth.JWKSTrustStorePath != tt.wantPath {
				t.Errorf("JWKSTrustStorePath = %q, want %q", auth.JWKSTrustStorePath, tt.wantPath)
			}
			if tt.wantPath != "" && !strings.Contains(auth.Lines(), property+"="+tt.wantPath+"\n") {
				t.Errorf("Lines() missing %s:\n%s", property, auth.Lines())
			}
		})
	}
}

func TestDeriveSparkConnectAuth_Unconfigured(t *testing.T) {
	auth, err := DeriveSparkConnectAuth(identity("", ""), 15002, 15003, "/etc/envoy/envoy.json", "")
	if err != nil {
		t.Fatal(err)
	}
	if auth.EnvoyConfig != "" || auth.ListenPort != 0 || auth.UpstreamPort != 0 {
		t.Error("unconfigured identity must derive no auth (backward-compatible no-auth path)")
	}
}

func TestDeriveSparkConnectAuth_PartialRejected(t *testing.T) {
	if _, err := DeriveSparkConnectAuth(identity("https://kc/realms/t1", "", testJWK), 15002, 15003, "/x", ""); err == nil {
		t.Error("expected error for identity missing audience")
	}
}

func TestDeriveSparkConnectAuth_Configured(t *testing.T) {
	auth, err := DeriveSparkConnectAuth(identity("https://kc/realms/tenant-a", "spark-a", testJWK), 15002, 15003, "/etc/envoy/envoy.json", "")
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
	auth2, _ := DeriveSparkConnectAuth(identity("https://kc/realms/tenant-a", "spark-a", testJWK), 15002, 15003, "/etc/envoy/envoy.json", "")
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
	auth, err := DeriveSparkConnectAuth(identity("https://kc/realms/tenant-a", "spark-a", testJWK), 15002, 15003, "/x", "")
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

// TestDeriveSparkConnectAuth_DriverCannotTakeTokens covers what the bootstrap
// leaves to the users' code the driver runs, which shares the sidecar's
// network namespace: the provider strips the verified token rather than
// forwarding it to Spark Connect, and there is no admin interface, through
// which that code could stop the sidecar and take over its port. Both hold
// whichever way the keys arrive.
func TestDeriveSparkConnectAuth_DriverCannotTakeTokens(t *testing.T) {
	const issuer = "https://kc/realms/tenant-a"
	for _, tt := range []struct {
		name   string
		ti     TenantIdentity
		caPath string
		keys   string // the provider field the identity renders
	}{
		{name: "local_jwks", ti: identity(issuer, "spark-a", testJWK), keys: "local_jwks"},
		{name: "remote_jwks", ti: TenantIdentity{Issuer: issuer, Audience: "spark-a", JWKSURI: "https://kc.example.com/certs"}, caPath: "/etc/envoy/control-plane-ca/ca.crt", keys: "remote_jwks"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			auth, err := DeriveSparkConnectAuth(tt.ti, 15002, 15003, "/etc/envoy/envoy.json", tt.caPath)
			if err != nil {
				t.Fatal(err)
			}
			var boot map[string]any
			if err := json.Unmarshal([]byte(auth.EnvoyConfig), &boot); err != nil {
				t.Fatalf("Envoy config is not valid JSON: %v", err)
			}
			provider := jwtProvider(t, boot)
			if _, ok := provider[tt.keys]; !ok {
				t.Fatalf("provider has no %s: %v", tt.keys, provider)
			}
			if fwd, ok := provider["forward"]; !ok || fwd != false {
				t.Errorf("provider forward = %v (set: %t), want false: the caller's token must not reach the driver", fwd, ok)
			}
			if admin, ok := boot["admin"]; ok {
				t.Errorf("bootstrap has an admin interface %v, want none: the driver's code could reach it", admin)
			}
		})
	}
}

// sparkAuthKeySources are the two ways the sidecar gets its keys, each
// rendered into a full bootstrap by the tests that must hold for both.
var sparkAuthKeySources = []struct {
	name   string
	ti     TenantIdentity
	caPath string
}{
	{name: "local_jwks", ti: identity("https://kc/realms/tenant-a", "spark-a", testJWK)},
	{name: "remote_jwks", ti: TenantIdentity{Issuer: "https://kc/realms/tenant-a", Audience: "spark-a", JWKSURI: "https://kc.example.com/certs"}, caPath: "/etc/envoy/control-plane-ca/ca.crt"},
}

// renderSparkAuth derives the sidecar config for ti and returns the
// bootstrap both as JSON text and decoded.
func renderSparkAuth(t *testing.T, ti TenantIdentity, caPath string) (string, map[string]any) {
	t.Helper()
	auth, err := DeriveSparkConnectAuth(ti, 15002, 15003, "/etc/envoy/envoy.json", caPath)
	if err != nil {
		t.Fatal(err)
	}
	var boot map[string]any
	if err := json.Unmarshal([]byte(auth.EnvoyConfig), &boot); err != nil {
		t.Fatalf("Envoy config is not valid JSON: %v", err)
	}
	return auth.EnvoyConfig, boot
}

// httpFilters walks a rendered bootstrap to the HCM's http_filters.
func httpFilters(boot map[string]any) []any {
	hcm := boot["static_resources"].(map[string]any)["listeners"].([]any)[0].(map[string]any)["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
	return hcm["http_filters"].([]any)
}

// TestDeriveSparkConnectAuth_RoleCheckBetweenAuthnAndRouter covers where the
// role check sits: after jwt_authn, which verifies the token and writes the
// payload the check reads, and before the router, so a refused request is
// never forwarded to Spark Connect. Anything else in between, or a different
// order, would either check an unverified payload or forward first.
func TestDeriveSparkConnectAuth_RoleCheckBetweenAuthnAndRouter(t *testing.T) {
	for _, tt := range sparkAuthKeySources {
		t.Run(tt.name, func(t *testing.T) {
			_, boot := renderSparkAuth(t, tt.ti, tt.caPath)
			var got []string
			for _, f := range httpFilters(boot) {
				got = append(got, fmt.Sprint(f.(map[string]any)["name"]))
			}
			want := []string{"envoy.filters.http.jwt_authn", "envoy.filters.http.rbac", "envoy.filters.http.router"}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("http_filters = %v, want exactly %v", got, want)
			}
		})
	}
}

// TestDeriveSparkConnectAuth_AdmitsOnlySparkRoles covers what the role check
// admits: an ALLOW policy whose every principal matches one role exactly in
// the verified token's allodium_roles list, read from jwt_authn's payload
// metadata. The admitted set is exactly spark:user and workspace:admin. The
// legacy workspace_admin name, compute:user and compute:manager admit
// nobody, and no principal admits on anything other than that claim.
func TestDeriveSparkConnectAuth_AdmitsOnlySparkRoles(t *testing.T) {
	for _, tt := range sparkAuthKeySources {
		t.Run(tt.name, func(t *testing.T) {
			_, boot := renderSparkAuth(t, tt.ti, tt.caPath)
			rbac := httpFilters(boot)[1].(map[string]any)
			typed := rbac["typed_config"].(map[string]any)
			if typed["@type"] != "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC" {
				t.Fatalf("rbac @type = %v", typed["@type"])
			}
			rules := typed["rules"].(map[string]any)
			if rules["action"] != "ALLOW" {
				t.Errorf("rules.action = %v, want ALLOW: a request matching no policy must be refused", rules["action"])
			}
			admitted := admittedRoles(t, rules["policies"].(map[string]any))
			want := map[string]bool{"spark:user": true, "workspace:admin": true}
			if !reflect.DeepEqual(admitted, want) {
				t.Errorf("admitted roles = %v, want exactly %v", admitted, want)
			}
			for _, role := range []string{"workspace_admin", "compute:user", "compute:manager"} {
				if admitted[role] {
					t.Errorf("role %q must not admit a caller to a Spark cluster", role)
				}
			}
		})
	}
}

// admittedRoles reads back the roles an RBAC ALLOW policy set admits,
// failing on any permission or principal that would admit on something other
// than an exact allodium_roles entry.
func admittedRoles(t *testing.T, policies map[string]any) map[string]bool {
	t.Helper()
	admitted := map[string]bool{}
	for name, p := range policies {
		policy := p.(map[string]any)
		if perms := fmt.Sprint(policy["permissions"]); perms != "[map[any:true]]" {
			t.Errorf("policy %s permissions = %s, want only any:true", name, perms)
		}
		for _, pr := range policy["principals"].([]any) {
			m, ok := pr.(map[string]any)["metadata"].(map[string]any)
			if !ok || len(pr.(map[string]any)) != 1 {
				t.Errorf("policy %s principal %v is not a single metadata matcher", name, pr)
				continue
			}
			if m["filter"] != "envoy.filters.http.jwt_authn" || fmt.Sprint(m["path"]) != "[map[key:jwt_payload] map[key:allodium_roles]]" {
				t.Errorf("policy %s principal matches %v %v, want jwt_authn's jwt_payload/allodium_roles", name, m["filter"], m["path"])
				continue
			}
			match := m["value"].(map[string]any)["list_match"].(map[string]any)["one_of"].(map[string]any)["string_match"].(map[string]any)
			exact, ok := match["exact"].(string)
			if !ok || len(match) != 1 {
				t.Errorf("policy %s principal string_match = %v, want a single exact role", name, match)
				continue
			}
			admitted[exact] = true
		}
	}
	return admitted
}

// TestDeriveSparkConnectAuth_BootstrapIsTypedEnvoyConfig decodes the whole
// rendered bootstrap into Envoy's own protos and runs their validation rules,
// each embedded typed_config included. protojson refuses an unknown field and
// an Any whose type is not registered, so a misspelled field or @type
// anywhere in the bootstrap fails here instead of crash-looping the sidecar.
func TestDeriveSparkConnectAuth_BootstrapIsTypedEnvoyConfig(t *testing.T) {
	for _, tt := range sparkAuthKeySources {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _ := renderSparkAuth(t, tt.ti, tt.caPath)
			var boot bootstrapv3.Bootstrap
			if err := protojson.Unmarshal([]byte(cfg), &boot); err != nil {
				t.Fatalf("bootstrap does not decode as envoy.config.bootstrap.v3.Bootstrap: %v", err)
			}
			validateEnvoyConfig(t, &boot, "bootstrap")
		})
	}
}

// validateEnvoyConfig runs m's validation rules, then unpacks every Any it
// holds and validates that too: a message's own ValidateAll checks an Any's
// presence, not what it carries.
func validateEnvoyConfig(t *testing.T, m proto.Message, at string) {
	t.Helper()
	if v, ok := m.(interface{ ValidateAll() error }); ok {
		if err := v.ValidateAll(); err != nil {
			t.Errorf("%s: %v", at, err)
		}
	}
	for _, a := range nestedAnys(m.ProtoReflect()) {
		inner, err := a.UnmarshalNew()
		if err != nil {
			t.Errorf("%s: unpack %s: %v", at, a.GetTypeUrl(), err)
			continue
		}
		validateEnvoyConfig(t, inner, a.GetTypeUrl())
	}
}

// nestedAnys is every Any set in m's fields, at any depth, without
// descending into the Anys themselves.
func nestedAnys(m protoreflect.Message) []*anypb.Any {
	var out []*anypb.Any
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap():
			if fd.MapValue().Message() != nil {
				v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
					out = append(out, anysIn(mv.Message())...)
					return true
				})
			}
		case fd.Message() == nil:
		case fd.IsList():
			for i := range v.List().Len() {
				out = append(out, anysIn(v.List().Get(i).Message())...)
			}
		default:
			out = append(out, anysIn(v.Message())...)
		}
		return true
	})
	return out
}

// anysIn is m itself when it is an Any, else the Anys nested in it.
func anysIn(m protoreflect.Message) []*anypb.Any {
	if a, ok := m.Interface().(*anypb.Any); ok {
		return []*anypb.Any{a}
	}
	return nestedAnys(m)
}

// TestDeriveSparkConnectAuth_AccessLogNamesCaller covers what the sidecar's
// access log records of the verified token: the caller's preferred_username
// and sub, which are the only truthful record of who used a cluster since
// Spark Connect takes its user_id from the client, and the idp_alias/amr
// login-provenance claims a control-plane-issued token may carry. All four
// come from Envoy's payload_in_metadata through the DYNAMIC_METADATA
// formatter, and the log carries nothing else: no other claim, no request
// header, never the token. None is consulted by jwt_authn's accept/reject
// "requires" rule, nor by the role check, which reads allodium_roles alone, so
// a token without one of these claims (e.g. any older token) still
// authenticates.
func TestDeriveSparkConnectAuth_AccessLogNamesCaller(t *testing.T) {
	auth, err := DeriveSparkConnectAuth(identity("https://kc/realms/tenant-a", "spark-a", testJWK), 15002, 15003, "/x", "")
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

	// ...and the access log reads exactly these claims back out of that
	// metadata, beside the request's outcome and timing. The whole map is
	// pinned: a further field would be another claim, the whole payload, a
	// request header such as authorization, or the token itself.
	accessLogs, ok := hcm["access_log"].([]any)
	if !ok || len(accessLogs) != 1 {
		t.Fatalf("want exactly one access_log entry, got %v", hcm["access_log"])
	}
	jsonFormat := accessLogs[0].(map[string]any)["typed_config"].(map[string]any)["log_format"].(map[string]any)["json_format"].(map[string]any)
	want := map[string]any{
		"start_time":         "%START_TIME%",
		"response_code":      "%RESPONSE_CODE%",
		"response_flags":     "%RESPONSE_FLAGS%",
		"duration_ms":        "%DURATION%",
		"preferred_username": "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:jwt_payload:preferred_username)%",
		"sub":                "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:jwt_payload:sub)%",
		"idp_alias":          "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:jwt_payload:idp_alias)%",
		"amr":                "%DYNAMIC_METADATA(envoy.filters.http.jwt_authn:jwt_payload:amr)%",
	}
	if !reflect.DeepEqual(jsonFormat, want) {
		t.Errorf("access log json_format = %v\nwant exactly %v", jsonFormat, want)
	}

	// Non-enforcement: the "requires" rule only names the provider, never a
	// claim — a request lacking any logged claim is not rejected for that reason.
	rules := hcm["http_filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)["rules"].([]any)
	requires := rules[0].(map[string]any)["requires"].(map[string]any)
	if len(requires) != 1 || requires["provider_name"] != "tenant" {
		t.Errorf("requires rule must only gate on provider_name (never a logged claim): %v", requires)
	}
}

// jwtProvider walks a rendered bootstrap to the jwt_authn "tenant" provider.
func jwtProvider(t *testing.T, boot map[string]any) map[string]any {
	t.Helper()
	hcm := boot["static_resources"].(map[string]any)["listeners"].([]any)[0].(map[string]any)["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
	return hcm["http_filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)["providers"].(map[string]any)["tenant"].(map[string]any)
}

// envoyCluster returns the bootstrap's static cluster called name, or nil.
func envoyCluster(boot map[string]any, name string) map[string]any {
	for _, c := range boot["static_resources"].(map[string]any)["clusters"].([]any) {
		if m := c.(map[string]any); m["name"] == name {
			return m
		}
	}
	return nil
}

// TestDeriveSparkConnectAuth_KeySource covers how the sidecar gets signing
// keys. A jwks_uri renders remote_jwks plus a TLS cluster to the URI's host
// (port defaulting to 443, SNI and SAN pinned to the host) that trusts the
// supplied CA bundle or else the system bundle, and wins over embedded keys
// the same way DeriveTrinoJWTAuth does. Embedded keys alone render
// local_jwks with no fetch cluster. Issuer/audience pinning and the
// payload_in_metadata stash hold in every mode.
func TestDeriveSparkConnectAuth_KeySource(t *testing.T) {
	const (
		issuer  = "https://kc/realms/tenant-a"
		jwksURI = "https://kc.example.com/realms/tenant-a/protocol/openid-connect/certs"
		caPath  = "/etc/envoy/control-plane-ca/ca.crt"
	)
	uriOnly := TenantIdentity{Issuer: issuer, Audience: "spark-a", JWKSURI: jwksURI}
	both := identity(issuer, "spark-a", testJWK)
	both.JWKSURI = jwksURI
	tests := []struct {
		name       string
		ti         TenantIdentity
		caPath     string
		wantRemote bool
		wantHost   string
		wantPort   float64
		wantSAN    string
		wantTrust  string // CA file the fetch cluster trusts
		wantCAPath string // SparkConnectAuth.JWKSCAPath: what the caller must mount
	}{
		{name: "uri only with CA", ti: uriOnly, caPath: caPath, wantRemote: true, wantHost: "kc.example.com", wantPort: 443, wantSAN: "DNS", wantTrust: caPath, wantCAPath: caPath},
		{name: "uri only trims CA path", ti: uriOnly, caPath: "  " + caPath + " ", wantRemote: true, wantHost: "kc.example.com", wantPort: 443, wantSAN: "DNS", wantTrust: caPath, wantCAPath: caPath},
		{name: "uri only without CA uses system bundle", ti: uriOnly, wantRemote: true, wantHost: "kc.example.com", wantPort: 443, wantSAN: "DNS", wantTrust: systemCABundlePath},
		{name: "uri with explicit port", ti: TenantIdentity{Issuer: issuer, Audience: "spark-a", JWKSURI: "https://kc.example.com:8443/certs"}, wantRemote: true, wantHost: "kc.example.com", wantPort: 8443, wantSAN: "DNS", wantTrust: systemCABundlePath},
		{name: "uri with IP host pins an IP SAN", ti: TenantIdentity{Issuer: issuer, Audience: "spark-a", JWKSURI: "https://10.0.0.5/certs"}, caPath: caPath, wantRemote: true, wantHost: "10.0.0.5", wantPort: 443, wantSAN: "IP_ADDRESS", wantTrust: caPath, wantCAPath: caPath},
		{name: "uri wins over static keys", ti: both, caPath: caPath, wantRemote: true, wantHost: "kc.example.com", wantPort: 443, wantSAN: "DNS", wantTrust: caPath, wantCAPath: caPath},
		{name: "static only ignores CA", ti: identity(issuer, "spark-a", testJWK), caPath: caPath},
		{name: "static only without CA", ti: identity(issuer, "spark-a", testJWK)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, err := DeriveSparkConnectAuth(tt.ti, 15002, 15003, "/etc/envoy/envoy.json", tt.caPath)
			if err != nil {
				t.Fatal(err)
			}
			if auth.JWKSCAPath != tt.wantCAPath {
				t.Errorf("JWKSCAPath = %q, want %q", auth.JWKSCAPath, tt.wantCAPath)
			}
			var boot map[string]any
			if err := json.Unmarshal([]byte(auth.EnvoyConfig), &boot); err != nil {
				t.Fatalf("Envoy config is not valid JSON: %v", err)
			}
			provider := jwtProvider(t, boot)
			if provider["issuer"] != issuer || fmt.Sprint(provider["audiences"]) != "[spark-a]" {
				t.Errorf("issuer/audience not pinned: %v %v", provider["issuer"], provider["audiences"])
			}
			if provider["payload_in_metadata"] != "jwt_payload" {
				t.Errorf("payload_in_metadata lost: %v", provider["payload_in_metadata"])
			}
			fetch := envoyCluster(boot, jwksClusterName)
			if !tt.wantRemote {
				if _, ok := provider["remote_jwks"]; ok {
					t.Error("static mode must not render remote_jwks")
				}
				if provider["local_jwks"].(map[string]any)["inline_string"] == "" {
					t.Error("static mode must inline the JWKS document")
				}
				if fetch != nil {
					t.Error("static mode must not render a JWKS fetch cluster")
				}
				return
			}
			if _, ok := provider["local_jwks"]; ok {
				t.Error("uri mode must not render local_jwks")
			}
			remote := provider["remote_jwks"].(map[string]any)
			httpURI := remote["http_uri"].(map[string]any)
			if httpURI["uri"] != strings.TrimSpace(tt.ti.JWKSURI) || httpURI["cluster"] != jwksClusterName || httpURI["timeout"] == nil {
				t.Errorf("http_uri = %v", httpURI)
			}
			if remote["cache_duration"] == nil || remote["async_fetch"].(map[string]any)["fast_listener"] != true || remote["retry_policy"] == nil {
				t.Errorf("remote_jwks must set cache_duration, async_fetch.fast_listener and retry_policy: %v", remote)
			}
			if fetch == nil {
				t.Fatalf("missing %s cluster", jwksClusterName)
			}
			if typ := fetch["type"]; typ != "LOGICAL_DNS" && typ != "STRICT_DNS" {
				t.Errorf("fetch cluster type = %v, want a DNS cluster", typ)
			}
			// c-ares maps *.localhost to loopback and skips /etc/hosts; the fetch
			// must resolve like the system (and Trino) does.
			if r, _ := fetch["typed_dns_resolver_config"].(map[string]any); r["name"] != "envoy.network.dns_resolver.getaddrinfo" {
				t.Errorf("fetch cluster DNS resolver = %v, want getaddrinfo", fetch["typed_dns_resolver_config"])
			}
			addr := fetch["load_assignment"].(map[string]any)["endpoints"].([]any)[0].(map[string]any)["lb_endpoints"].([]any)[0].(map[string]any)["endpoint"].(map[string]any)["address"].(map[string]any)["socket_address"].(map[string]any)
			if addr["address"] != tt.wantHost || addr["port_value"] != tt.wantPort {
				t.Errorf("fetch endpoint = %v, want %s:%v", addr, tt.wantHost, tt.wantPort)
			}
			tls := fetch["transport_socket"].(map[string]any)["typed_config"].(map[string]any)
			if tls["sni"] != tt.wantHost {
				t.Errorf("sni = %v, want %s", tls["sni"], tt.wantHost)
			}
			vc := tls["common_tls_context"].(map[string]any)["validation_context"].(map[string]any)
			if got := vc["trusted_ca"].(map[string]any)["filename"]; got != tt.wantTrust {
				t.Errorf("trusted_ca = %v, want %s", got, tt.wantTrust)
			}
			san := vc["match_typed_subject_alt_names"].([]any)
			if len(san) != 1 || san[0].(map[string]any)["san_type"] != tt.wantSAN || san[0].(map[string]any)["matcher"].(map[string]any)["exact"] != tt.wantHost {
				t.Errorf("SAN matcher = %v, want %s exact %s", san, tt.wantSAN, tt.wantHost)
			}
		})
	}
}

// TestDeriveSparkConnectAuth_BadJWKSURI verifies a jwks_uri the fetch cluster
// cannot be built from fails the derivation rather than rendering a sidecar
// that can never load keys.
func TestDeriveSparkConnectAuth_BadJWKSURI(t *testing.T) {
	for name, tc := range map[string]struct{ uri, wantErr string }{
		"http scheme":       {"http://kc.example.com/certs", "must use the https://"},
		"no host":           {"https:///certs", "has no host"},
		"port out of range": {"https://kc.example.com:70000/certs", "invalid port"},
		"port zero":         {"https://kc.example.com:0/certs", "invalid port"},
		"unparseable":       {"https://kc.example.com:x/certs", "not a valid URL"},
	} {
		t.Run(name, func(t *testing.T) {
			ti := TenantIdentity{Issuer: "https://kc/realms/tenant-a", Audience: "spark-a", JWKSURI: tc.uri}
			_, err := DeriveSparkConnectAuth(ti, 15002, 15003, "/x", "/ca.crt")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// --- static JWKS → per-kid PEM conversion (ALL-170) ---

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// rsaJWK renders pub as an RSA JWK with the given kid and use ("" omits use).
func rsaJWK(t *testing.T, pub *rsa.PublicKey, kid, use string) string {
	t.Helper()
	m := map[string]any{
		"kty": "RSA", "kid": kid, "alg": "RS256",
		"n": b64url(pub.N.Bytes()), "e": b64url([]byte{1, 0, 1}),
		"x5c": []string{"MIIBfake"},
	}
	if use != "" {
		m["use"] = use
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newRSAKey(t *testing.T) *rsa.PublicKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &k.PublicKey
}

func jwksOf(keys ...string) JWKS {
	raw := make([]json.RawMessage, len(keys))
	for i, k := range keys {
		raw[i] = json.RawMessage(k)
	}
	return JWKS{Keys: raw}
}

// parsePEMPublicKey decodes a single PKIX PEM block, failing on trailing data.
func parsePEMPublicKey(t *testing.T, s string) any {
	t.Helper()
	block, rest := pem.Decode([]byte(s))
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
		t.Fatalf("not a single PUBLIC KEY PEM block:\n%s", s)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	return pub
}

// TestTrinoPEMKeyFiles_RealmJWKS mirrors the Keycloak realm JWKS seen live: one
// RS256 `use: sig` key and one RSA-OAEP `use: enc` key. Only the sig key may be
// rendered, as `<kid>.pem`, and it must parse back to the same modulus/exponent.
func TestTrinoPEMKeyFiles_RealmJWKS(t *testing.T) {
	sig, enc := newRSAKey(t), newRSAKey(t)
	files, err := jwksOf(rsaJWK(t, sig, "sig-kid_1", "sig"), rsaJWK(t, enc, "enc-kid", "enc")).TrinoPEMKeyFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Name != "sig-kid_1.pem" {
		t.Fatalf("want exactly sig-kid_1.pem (enc key skipped), got %v", files)
	}
	got, ok := parsePEMPublicKey(t, files[0].PEM).(*rsa.PublicKey)
	if !ok {
		t.Fatalf("PEM did not decode to an RSA key")
	}
	if got.N.Cmp(sig.N) != 0 || got.E != 65537 {
		t.Errorf("round-tripped key differs: E=%d, N equal=%v", got.E, got.N.Cmp(sig.N) == 0)
	}
}

// TestTrinoPEMKeyFiles_MultipleSorted verifies every signing key (use "sig" or
// absent) gets its own file, sorted by name regardless of JWKS order, and that
// repeated conversion is byte-identical (no ConfigMap churn).
func TestTrinoPEMKeyFiles_MultipleSorted(t *testing.T) {
	a, b := newRSAKey(t), newRSAKey(t)
	set := jwksOf(rsaJWK(t, b, "zeta", ""), rsaJWK(t, a, "alpha", "sig"))
	files, err := set.TrinoPEMKeyFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Name != "alpha.pem" || files[1].Name != "zeta.pem" {
		t.Fatalf("want [alpha.pem zeta.pem], got %v", files)
	}
	if parsePEMPublicKey(t, files[0].PEM).(*rsa.PublicKey).N.Cmp(a.N) != 0 {
		t.Error("alpha.pem does not hold the alpha key")
	}
	again, _ := set.TrinoPEMKeyFiles()
	if fmt.Sprint(again) != fmt.Sprint(files) {
		t.Error("conversion is not deterministic")
	}
}

// TestTrinoPEMKeyFiles_EC verifies EC signing keys on each supported curve
// round-trip to the same point.
func TestTrinoPEMKeyFiles_EC(t *testing.T) {
	for crv, curve := range map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()} {
		t.Run(crv, func(t *testing.T) {
			k, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := k.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			size := (len(raw) - 1) / 2
			key := fmt.Sprintf(`{"kty":"EC","use":"sig","kid":"ec1","crv":%q,"x":%q,"y":%q}`, crv, b64url(raw[1:1+size]), b64url(raw[1+size:]))
			files, err := jwksOf(key).TrinoPEMKeyFiles()
			if err != nil {
				t.Fatal(err)
			}
			got, ok := parsePEMPublicKey(t, files[0].PEM).(*ecdsa.PublicKey)
			if !ok || !got.Equal(&k.PublicKey) {
				t.Errorf("EC key did not round-trip")
			}
		})
	}
}

// TestTrinoPEMKeyFiles_Rejects verifies every input that would render a config
// unable to authenticate anyone fails loudly instead.
func TestTrinoPEMKeyFiles_Rejects(t *testing.T) {
	pub := newRSAKey(t)
	cases := []struct {
		name    string
		keys    []string
		wantErr string
	}{
		{"no signing keys (only enc)", []string{rsaJWK(t, pub, "e1", "enc")}, "no signing keys"},
		{"empty key set", nil, "no signing keys"},
		{"sig key without kid", []string{rsaJWK(t, pub, "", "sig")}, "has no kid"},
		{"kid with slash", []string{rsaJWK(t, pub, "a/b", "sig")}, "cannot be used as a key file name"},
		{"kid with space", []string{rsaJWK(t, pub, "a b", "sig")}, "cannot be used as a key file name"},
		// ConfigMap-legal but rewritten to "_" by Trino's key-file substitution.
		{"kid with dot", []string{rsaJWK(t, pub, "a.b", "sig")}, "cannot be used as a key file name"},
		{"kid too long", []string{rsaJWK(t, pub, strings.Repeat("k", 250), "sig")}, "cannot be used as a key file name"},
		{"duplicate kid", []string{rsaJWK(t, pub, "k", "sig"), rsaJWK(t, pub, "k", "")}, "more than one signing key"},
		{"symmetric key", []string{`{"kty":"oct","kid":"h","k":"c2VjcmV0"}`}, "unsupported key type"},
		{"unsupported curve", []string{`{"kty":"EC","kid":"c","crv":"secp256k1","x":"AA","y":"AA"}`}, "unsupported EC curve"},
		{"EC point off curve", []string{`{"kty":"EC","kid":"c","crv":"P-256","x":"AQ","y":"AQ"}`}, "invalid EC point"},
		{"EC missing y", []string{`{"kty":"EC","kid":"c","crv":"P-256","x":"AQ"}`}, `missing "y"`},
		{"EC bad x", []string{`{"kty":"EC","kid":"c","crv":"P-256","x":"!!","y":"AQ"}`}, `invalid base64url "x"`},
		{"RSA missing n", []string{`{"kty":"RSA","kid":"r","e":"AQAB"}`}, `missing "n"`},
		{"RSA bad e", []string{`{"kty":"RSA","kid":"r","n":"AQAB","e":"!!"}`}, `invalid base64url "e"`},
		{"RSA exponent one", []string{`{"kty":"RSA","kid":"r","n":"AQAB","e":"AQ"}`}, "invalid RSA exponent"},
		{"RSA exponent too large", []string{`{"kty":"RSA","kid":"r","n":"AQAB","e":"AQAAAAAB"}`}, "invalid RSA exponent"},
		{"key is not an object", []string{`[1]`}, "jwks key 0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := jwksOf(tc.keys...).TrinoPEMKeyFiles()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// TestDeriveTrinoJWTAuth_StaticBadJWKSFails verifies a static JWKS that cannot be
// converted fails the derivation (and so the warehouse) rather than rendering a
// key-file nobody can authenticate against.
func TestDeriveTrinoJWTAuth_StaticBadJWKSFails(t *testing.T) {
	encOnly := `{"kty":"RSA","use":"enc","kid":"e1","n":"abc","e":"AQAB"}`
	if _, err := DeriveTrinoJWTAuth(identity("https://kc/realms/t1", "trino", encOnly), "/etc/trino/jwt", ""); err == nil {
		t.Fatal("expected error for a JWKS with no signing keys")
	}
}
