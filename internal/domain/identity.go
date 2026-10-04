package domain

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// TenantIdentity is the token-validation contract for a tenant's query path.
// It mirrors the `identity` object on the TenantSpec CRD
// (charts/allodium-agent/crds/tenantspec.yaml): the expected JWT issuer and
// audience, plus either an embedded JWKS public key set or a live JWKS URI.
// It is embedded per tenant so the data plane validates request JWTs locally —
// no live call back to the control plane or to Keycloak on the query path
// (TARGET-ARCHITECTURE.md "Identity — validation is data-plane-local").
//
// This is a pure domain value: the rules for turning it into Trino's JWT
// authenticator configuration live here (DeriveTrinoJWTAuth) so the decision
// "how do we interpret identity.* into auth config" is a testable business rule,
// not logic buried in the k8s rendering adapter.
type TenantIdentity struct {
	// Issuer is the expected JWT `iss` claim (the tenant's Keycloak realm URL).
	Issuer string `json:"issuer"`
	// Audience is the expected JWT `aud` claim.
	Audience string `json:"audience"`
	// JWKS is the embedded public key set used to verify token signatures.
	// May coexist with JWKSURI: Spark Connect's Envoy sidecar requires inline
	// keys (local_jwks) and cannot use a live URI, so JWKS handles Spark auth
	// while JWKSURI handles Trino's live key fetch independently.
	JWKS JWKS `json:"jwks"`
	// JWKSURI is a live HTTPS endpoint the engine fetches signing keys from.
	// Trino's http-server.authentication.jwt.key-file accepts an HTTPS URL in
	// addition to a local file path, enabling automatic key rotation without a
	// pod restart. Spark Connect's Envoy sidecar uses inline keys only (local_jwks)
	// and cannot use a live URI — set JWKS for Spark auth, JWKSURI for Trino-URI auth.
	JWKSURI string `json:"jwks_uri,omitempty"`
}

// JWKS is an embedded RFC 7517 key set. Keys are kept as raw JSON so the agent
// never has to model every JWK field (kty, use, kid, n, e, crv, x, y, …); it
// only re-serialises them verbatim into the JWKS document Trino reads.
type JWKS struct {
	Keys []json.RawMessage `json:"keys"`
}

// Configured reports whether this identity carries enough to enable JWT auth.
// An empty identity (no issuer, no keys, no URI) means the tenant has not been
// wired for query-path authentication yet, and callers decide whether that is
// tolerated (dev) or a hard failure (production, fail-closed).
func (ti TenantIdentity) Configured() bool {
	return strings.TrimSpace(ti.Issuer) != "" || len(ti.JWKS.Keys) > 0 || strings.TrimSpace(ti.JWKSURI) != ""
}

// Validate enforces that a *configured* identity is complete enough to actually
// reject forged tokens: it must name an issuer, an audience, and carry at least
// one signing key source (either embedded JWKS keys or a live JWKS URI). A
// partially-filled identity is rejected rather than silently producing an auth
// config that fails open. A zero identity is valid (means "not configured"); use
// Configured to distinguish.
func (ti TenantIdentity) Validate() error {
	if !ti.Configured() {
		return nil
	}
	if strings.TrimSpace(ti.Issuer) == "" {
		return fmt.Errorf("tenant identity: issuer is required when identity is configured")
	}
	if strings.TrimSpace(ti.Audience) == "" {
		return fmt.Errorf("tenant identity: audience is required when identity is configured")
	}
	return ti.validateKeySources()
}

// validateKeySources enforces that a configured identity carries at least one
// usable signing key source, and that a live JWKS URI (when present) is safe
// to fetch from. Split out of Validate so each guard stays small (ALL-168);
// the order of checks — and therefore the first error returned for any given
// input — is unchanged.
func (ti TenantIdentity) validateKeySources() error {
	// At least one key source is required. Both may be set simultaneously (e.g.,
	// JWKSURI for Trino live-fetch alongside embedded JWKS for Spark Connect's
	// Envoy sidecar which only supports inline keys).
	if len(ti.JWKS.Keys) == 0 && strings.TrimSpace(ti.JWKSURI) == "" {
		return fmt.Errorf("tenant identity: at least one of jwks or jwks_uri must be configured when identity is configured")
	}
	// JWKSURI, when present, must use https:// so keys are always fetched over
	// TLS. http:// would expose the key material to network interception;
	// file:// would allow arbitrary local file reads from the Trino coordinator
	// container. The Terraform boundary enforces the same invariant (al-7wr.1.8),
	// but defence in depth requires the Go domain layer to enforce it too.
	if jwksURI := strings.TrimSpace(ti.JWKSURI); jwksURI != "" && !strings.HasPrefix(jwksURI, "https://") {
		return fmt.Errorf("tenant identity: jwks_uri must use the https:// scheme (got %q); http:// and file:// are not permitted", jwksURI)
	}
	return ti.validateJWKSKeys()
}

// validateJWKSKeys checks that every embedded JWKS key is well-formed JSON.
// Split out of Validate so each guard stays small (ALL-168).
func (ti TenantIdentity) validateJWKSKeys() error {
	for i, k := range ti.JWKS.Keys {
		if !json.Valid(k) {
			return fmt.Errorf("tenant identity: jwks key %d is not valid JSON", i)
		}
	}
	return nil
}

// JWKSDocument renders the embedded keys as a standard JWKS document
// (`{"keys":[…]}`, RFC 7517) — the exact shape Trino's JWT authenticator reads
// from `http-server.authentication.jwt.key-file`. Returns "" when unconfigured.
func (ti TenantIdentity) JWKSDocument() (string, error) {
	if len(ti.JWKS.Keys) == 0 {
		return "", nil
	}
	doc, err := json.MarshalIndent(struct {
		Keys []json.RawMessage `json:"keys"`
	}{Keys: ti.JWKS.Keys}, "", "  ")
	if err != nil {
		return "", fmt.Errorf("render JWKS document: %w", err)
	}
	return string(doc) + "\n", nil
}

// TrinoJWTAuth is the derived, engine-agnostic-ish description of how to make
// Trino validate tokens for this tenant: the config.properties key/values to add
// and the JWKS file that key-file must point at.
type TrinoJWTAuth struct {
	// Properties are the http-server.authentication.* entries to merge into the
	// coordinator's config.properties. Deterministically ordered by Lines().
	Properties map[string]string
	// JWKSFile is the JWKS document (RFC 7517) that KeyFilePath must contain.
	JWKSFile string
	// KeyFilePath is where JWKSFile must be mounted for Trino to read it.
	KeyFilePath string
}

// Lines renders Properties as sorted `key=value` config.properties lines so the
// output is byte-stable across reconciles (a churny ConfigMap would trigger
// needless rolling restarts).
func (a TrinoJWTAuth) Lines() string {
	keys := make([]string, 0, len(a.Properties))
	for k := range a.Properties {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, a.Properties[k])
	}
	return b.String()
}

// SparkConnectAuth is the derived description of how to authenticate the Spark
// Connect gRPC endpoint for a tenant. Unlike Trino (whose engine validates JWTs
// natively via http-server.authentication.type=JWT), Spark Connect has no
// pluggable JWKS/issuer/audience validation without a compiled JVM gRPC
// interceptor, so the same TenantIdentity is enforced by an Envoy sidecar's
// jwt_authn filter fronting the gRPC port. EnvoyConfig is a complete Envoy v3
// bootstrap (JSON) that listens on ListenPort, requires a tenant-signed JWT on
// every request, and forwards to the Spark Connect server on UpstreamPort
// (loopback). This keeps a single identity model across both engines.
type SparkConnectAuth struct {
	// EnvoyConfig is the full Envoy bootstrap document (JSON) the sidecar runs.
	EnvoyConfig string
	// ConfigPath is where EnvoyConfig must be mounted for the sidecar to read it.
	ConfigPath string
	// ListenPort is the externally-exposed gRPC port Envoy terminates.
	ListenPort int
	// UpstreamPort is the loopback port the Spark Connect server binds to; only
	// Envoy (same pod, via 127.0.0.1) reaches it.
	UpstreamPort int
}

// jwtAuthnFilterName is the Envoy http_filters entry name for the jwt_authn
// filter. Envoy also uses a filter's configured name as the dynamic-metadata
// namespace it writes decoded JWT payloads under (see payloadInMetadataKey),
// so this constant is shared between filter registration and the access log
// format that reads that metadata back out.
const jwtAuthnFilterName = "envoy.filters.http.jwt_authn"

// payloadInMetadataKey is the JwtProvider.payload_in_metadata key Envoy stores
// the verified JWT's decoded claims under (as dynamic metadata, namespace
// jwtAuthnFilterName) once jwt_authn accepts a request. Set on the provider
// below and read back by the access log format in envoyBootstrap.
const payloadInMetadataKey = "jwt_payload"

// DeriveSparkConnectAuth turns a tenant identity into an Envoy jwt_authn sidecar
// configuration for the Spark Connect gRPC endpoint. It returns (zero, nil) when
// the identity is not configured — the caller decides whether that is allowed
// (dev) or a hard failure (production, fail-closed), mirroring
// DeriveTrinoJWTAuth. The rendered filter pins the provider to THIS tenant's
// issuer and audience and validates signatures against the embedded JWKS, so a
// structurally-valid JWT minted for a different tenant/realm is rejected — the
// same per-tenant isolation guarantee Trino's required-issuer/required-audience
// provides. listenPort is the exposed gRPC port Envoy owns; upstreamPort is the
// loopback port the Spark Connect server is rebound to.
//
// The rendered access log also surfaces (never enforces — al-d59.3) the
// idp_alias/amr login-provenance claims a control-plane-issued token may carry
// (al-d59.2's protocol mappers): forensic/detection value distinguishing a
// federated-IdP login from a bootstrap local-user one, per the al-d59 decision
// that broker-realm-key compromise, not upstream-IdP chaining, is the actual
// trust boundary. A token without the claim (pre-al-d59.2, or any token source
// that never set it) still authenticates normally — the access log field is
// simply empty; jwt_authn's accept/reject decision never looks at it.
func DeriveSparkConnectAuth(ti TenantIdentity, listenPort, upstreamPort int, configPath string) (SparkConnectAuth, error) {
	if !ti.Configured() {
		return SparkConnectAuth{}, nil
	}
	if err := ti.Validate(); err != nil {
		return SparkConnectAuth{}, err
	}
	doc, err := ti.JWKSDocument()
	if err != nil {
		return SparkConnectAuth{}, err
	}
	bootstrap := envoyBootstrap(strings.TrimSpace(ti.Issuer), strings.TrimSpace(ti.Audience), doc, listenPort, upstreamPort)
	// json.MarshalIndent sorts map keys, so the rendered config is byte-stable
	// across reconciles — a churny ConfigMap would trigger needless restarts.
	cfg, err := json.MarshalIndent(bootstrap, "", "  ")
	if err != nil {
		return SparkConnectAuth{}, fmt.Errorf("render Envoy bootstrap: %w", err)
	}
	return SparkConnectAuth{
		EnvoyConfig:  string(cfg) + "\n",
		ConfigPath:   configPath,
		ListenPort:   listenPort,
		UpstreamPort: upstreamPort,
	}, nil
}

// envoyBootstrap builds an Envoy v3 bootstrap that terminates gRPC (HTTP/2) on
// listenPort, requires a JWT validated by the jwt_authn filter (issuer +
// audience pinned, signature checked against the inline JWKS), and proxies to
// the Spark Connect server on 127.0.0.1:upstreamPort over HTTP/2. A request with
// no token, an expired token, or a token whose iss/aud/signature does not match
// is rejected by Envoy before it can reach Spark Connect (fail-closed).
func envoyBootstrap(issuer, audience, jwksDoc string, listenPort, upstreamPort int) map[string]any {
	jwtAuthn := map[string]any{
		"@type": "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication",
		"providers": map[string]any{
			"tenant": map[string]any{
				"issuer":    issuer,
				"audiences": []string{audience},
				// Forward the token upstream so Spark Connect still sees the caller's
				// bearer credential; Envoy has already validated it.
				"forward": true,
				"from_headers": []map[string]any{
					{"name": "authorization", "value_prefix": "Bearer "},
				},
				// Embedded public keys (RFC 7517) — no live JWKS fetch on the hot path.
				"local_jwks": map[string]any{"inline_string": jwksDoc},
				// Stash the verified token's decoded claims (incl. idp_alias/amr, when
				// present) as dynamic metadata so the access log below can surface them
				// — detection/forensics only (al-d59.3); never consulted by jwt_authn's
				// own accept/reject decision, so a token without these claims still
				// authenticates normally.
				"payload_in_metadata": payloadInMetadataKey,
			},
		},
		"rules": []map[string]any{
			{
				"match":    map[string]any{"prefix": "/"},
				"requires": map[string]any{"provider_name": "tenant"},
			},
		},
	}
	hcm := map[string]any{
		"@type":       "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
		"stat_prefix": "spark_connect",
		"codec_type":  "HTTP2",
		"route_config": map[string]any{
			"name": "local_route",
			"virtual_hosts": []map[string]any{{
				"name":    "spark_connect",
				"domains": []string{"*"},
				"routes": []map[string]any{{
					"match": map[string]any{"prefix": "/"},
					// Spark Connect uses long-lived gRPC streams, so disable the route
					// timeout (0s) — otherwise Envoy would sever active sessions.
					"route": map[string]any{"cluster": "spark_connect", "timeout": "0s"},
				}},
			}},
		},
		"http_filters": []map[string]any{
			{"name": jwtAuthnFilterName, "typed_config": jwtAuthn},
			{
				"name": "envoy.filters.http.router",
				"typed_config": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
				},
			},
		},
		// Stdout access log (captured as container logs, same as every other
		// workload here) recording, per request, whether the caller authenticated
		// via a federated upstream IdP or the bootstrap local-user realm
		// (idp_alias/amr — al-d59.2's provenance claims, surfaced via
		// payload_in_metadata above). This is the data-plane half of al-d59.3:
		// forensic/detection value distinguishing login provenance, analogous to
		// the control plane's logLoginProvenance — NOT an authorization gate. A
		// request whose token carries no such claim (pre-al-d59.2 tokens, or any
		// token source that never set it) is authenticated identically; the log
		// fields are simply empty for it.
		"access_log": []map[string]any{
			{
				"name": "envoy.access_loggers.stdout",
				"typed_config": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog",
					"log_format": map[string]any{
						"json_format": map[string]any{
							"start_time":     "%START_TIME%",
							"response_code":  "%RESPONSE_CODE%",
							"response_flags": "%RESPONSE_FLAGS%",
							"duration_ms":    "%DURATION%",
							"idp_alias":      fmt.Sprintf("%%DYNAMIC_METADATA(%s:%s:idp_alias)%%", jwtAuthnFilterName, payloadInMetadataKey),
							"amr":            fmt.Sprintf("%%DYNAMIC_METADATA(%s:%s:amr)%%", jwtAuthnFilterName, payloadInMetadataKey),
						},
					},
				},
			},
		},
	}
	return map[string]any{
		// Admin bound to loopback only — never exposed on the pod network.
		"admin": map[string]any{
			"address": map[string]any{
				"socket_address": map[string]any{"address": "127.0.0.1", "port_value": 9901},
			},
		},
		"static_resources": map[string]any{
			"listeners": []map[string]any{{
				"name": "spark_connect_listener",
				"address": map[string]any{
					"socket_address": map[string]any{"address": "0.0.0.0", "port_value": listenPort},
				},
				"filter_chains": []map[string]any{{
					"filters": []map[string]any{{
						"name":         "envoy.filters.network.http_connection_manager",
						"typed_config": hcm,
					}},
				}},
			}},
			"clusters": []map[string]any{{
				"name":            "spark_connect",
				"type":            "STATIC",
				"connect_timeout": "5s",
				"typed_extension_protocol_options": map[string]any{
					"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": map[string]any{
						"@type":                "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
						"explicit_http_config": map[string]any{"http2_protocol_options": map[string]any{}},
					},
				},
				"load_assignment": map[string]any{
					"cluster_name": "spark_connect",
					"endpoints": []map[string]any{{
						"lb_endpoints": []map[string]any{{
							"endpoint": map[string]any{
								"address": map[string]any{
									"socket_address": map[string]any{"address": "127.0.0.1", "port_value": upstreamPort},
								},
							},
						}},
					}},
				},
			}},
		},
	}
}

// DeriveTrinoJWTAuth turns a tenant identity into Trino JWT authenticator
// configuration. keyFilePath is where the agent will mount the JWKS document
// inside the Trino container. It returns (zero, nil) when the identity is not
// configured — the caller decides whether that is allowed. Property names follow
// Trino's JWT authenticator (verified against Trino's http-server.authentication
// conventions and mirrored on Polaris' own JWKS/OIDC config in this repo):
//
//	http-server.authentication.type=JWT
//	http-server.authentication.jwt.key-file=<keyFilePath>   (embedded JWKS file, not a live URL)
//	http-server.authentication.jwt.required-issuer=<issuer>   (rejects a token whose iss differs)
//	http-server.authentication.jwt.required-audience=<audience> (rejects a token minted for another context)
//	http-server.authentication.jwt.principal-field=sub
//
// required-issuer + required-audience are what make a structurally-valid JWT
// from a *different* tenant/realm fail even though its signature might verify
// against some key — reinforcing the per-tenant isolation the embedded-per-tenant
// JWKS already provides structurally.
//
// al-d59.3 (idp_alias/amr login-provenance surfacing): unlike Spark Connect's
// Envoy sidecar (DeriveSparkConnectAuth), Trino's built-in JWT authenticator
// has no config-level mechanism to pass an arbitrary claim through to a log —
// principal-field maps exactly one claim to Trino's "user" and nothing else is
// exposed short of a custom (Java) event-listener/access-control plugin, which
// is out of scope for this config-generation layer. This is a known gap, not
// an oversight: the query-path provenance claim is surfaced for Spark Connect
// today but not yet for Trino. Either way it remains detection/forensics only,
// never an authz gate — a token without the claim still authenticates on both
// engines.
func DeriveTrinoJWTAuth(ti TenantIdentity, keyFilePath string) (TrinoJWTAuth, error) {
	if !ti.Configured() {
		return TrinoJWTAuth{}, nil
	}
	if err := ti.Validate(); err != nil {
		return TrinoJWTAuth{}, err
	}

	// Live JWKS URI mode: Trino's key-file property accepts an HTTPS URL as well as
	// a local file path, so the engine fetches and caches keys from the live
	// endpoint — enabling key rotation without a pod restart (al-7wr.1).
	// When JWKSURI is set it takes precedence over the embedded JWKS file; no
	// ConfigMap key or volume mount is needed (JWKSFile and KeyFilePath are empty).
	if jwksURI := strings.TrimSpace(ti.JWKSURI); jwksURI != "" {
		return TrinoJWTAuth{
			Properties: map[string]string{
				"http-server.authentication.type":                  "JWT",
				"http-server.authentication.jwt.key-file":          jwksURI,
				"http-server.authentication.jwt.required-issuer":   strings.TrimSpace(ti.Issuer),
				"http-server.authentication.jwt.required-audience": strings.TrimSpace(ti.Audience),
				"http-server.authentication.jwt.principal-field":   "sub",
			},
			// JWKSFile and KeyFilePath remain zero — no static file to mount or embed.
		}, nil
	}

	// Static JWKS mode: embed the keys in a ConfigMap file mounted into the
	// coordinator container (original path, preserved for backward compatibility).
	doc, err := ti.JWKSDocument()
	if err != nil {
		return TrinoJWTAuth{}, err
	}
	return TrinoJWTAuth{
		Properties: map[string]string{
			"http-server.authentication.type":                  "JWT",
			"http-server.authentication.jwt.key-file":          keyFilePath,
			"http-server.authentication.jwt.required-issuer":   strings.TrimSpace(ti.Issuer),
			"http-server.authentication.jwt.required-audience": strings.TrimSpace(ti.Audience),
			"http-server.authentication.jwt.principal-field":   "sub",
		},
		JWKSFile:    doc,
		KeyFilePath: keyFilePath,
	}, nil
}
