package domain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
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
	// JWKS is the embedded public key set used to verify token signatures when
	// no JWKSURI is set: Trino reads it as per-kid PEM files and Spark Connect's
	// Envoy sidecar as an inline document (local_jwks). When JWKSURI is also
	// set, both engines ignore it in favour of the live endpoint.
	JWKS JWKS `json:"jwks"`
	// JWKSURI is a live HTTPS endpoint the engines fetch signing keys from, so
	// a key rotation reaches them without a pod restart. Trino passes it as
	// http-server.authentication.jwt.key-file (which accepts an HTTPS URL);
	// Spark Connect's Envoy sidecar fetches it with remote_jwks. It takes
	// precedence over JWKS on both engines so they never disagree on the key
	// source.
	JWKSURI string `json:"jwks_uri,omitempty"`
}

// JWKS is an embedded RFC 7517 key set. Keys are kept as raw JSON so the agent
// never has to model every JWK field (kty, use, kid, n, e, crv, x, y, …).
// Validate rejects any key carrying secret material, and both engines render
// only the public members of the signing keys: Trino as per-key PEM files
// (TrinoPEMKeyFiles), Spark Connect's Envoy sidecar as a filtered JWKS document
// (JWKSDocument). Nothing re-serialises a key verbatim, because the rendered
// config lands in a ConfigMap.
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
	// At least one key source is required. Both may be set; JWKSURI then wins
	// on every engine (see DeriveTrinoJWTAuth and DeriveSparkConnectAuth).
	if len(ti.JWKS.Keys) == 0 && strings.TrimSpace(ti.JWKSURI) == "" {
		return fmt.Errorf("tenant identity: at least one of jwks or jwks_uri must be configured when identity is configured")
	}
	// JWKSURI, when present, must use https:// so keys are always fetched over
	// TLS. http:// would expose the key material to network interception;
	// file:// would allow arbitrary local file reads from the Trino coordinator
	// container. The Terraform boundary enforces the same invariant,
	// but defence in depth requires the Go domain layer to enforce it too.
	if jwksURI := strings.TrimSpace(ti.JWKSURI); jwksURI != "" && !strings.HasPrefix(jwksURI, "https://") {
		return fmt.Errorf("tenant identity: jwks_uri must use the https:// scheme (got %q); http:// and file:// are not permitted", jwksURI)
	}
	return ti.validateJWKSKeys()
}

// validateJWKSKeys checks that every embedded JWKS key is a JSON object that
// carries public key material only. A tenant's key set is verification input:
// a symmetric key or a private key in it is a misconfiguration, and whatever
// the engines render from it ends up in a ConfigMap, so such a set is refused
// outright rather than filtered. Both engines run this check, so they reject
// the same inputs.
func (ti TenantIdentity) validateJWKSKeys() error {
	for i, k := range ti.JWKS.Keys {
		if !json.Valid(k) {
			return fmt.Errorf("tenant identity: jwks key %d is not valid JSON", i)
		}
		if err := rejectSecretMembers(k); err != nil {
			return fmt.Errorf("tenant identity: jwks key %d %w", i, err)
		}
	}
	return nil
}

// secretJWKMembers are the RFC 7518 members that hold secret key material: the
// symmetric key value of an `oct` key and the private parts of RSA, EC and OKP
// keys.
var secretJWKMembers = []string{"k", "d", "p", "q", "dp", "dq", "qi", "oth"}

// rejectSecretMembers fails for a symmetric (`oct`) key or a key carrying any
// secret member, whatever its value, even null or empty. The error names the
// member, never its value.
func rejectSecretMembers(raw json.RawMessage) error {
	var members map[string]json.RawMessage
	// A JSON null decodes to a nil map without error; it is not a key either.
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return fmt.Errorf("is not a JSON object")
	}
	var kty string
	if err := json.Unmarshal(members["kty"], &kty); err == nil && kty == "oct" {
		return fmt.Errorf("is a symmetric (oct) key; only public RSA or EC signing keys are accepted")
	}
	for _, m := range secretJWKMembers {
		if _, ok := members[m]; ok {
			return fmt.Errorf("carries private key member %q; only public keys are accepted", m)
		}
	}
	return nil
}

// JWKSDocument renders the embedded signing keys as a standard JWKS document
// (`{"keys":[…]}`, RFC 7517), the shape Envoy's jwt_authn local_jwks reads.
// Each key is rebuilt from its public members only (see jwk.public), so a
// member the agent does not know about never reaches the rendered config.
// Not for Trino: its key-file misreads a JWKS file as an HMAC secret; see
// TrinoPEMKeyFiles. Returns "" when unconfigured.
func (ti TenantIdentity) JWKSDocument() (string, error) {
	if len(ti.JWKS.Keys) == 0 {
		return "", nil
	}
	keys, err := ti.JWKS.signingKeys()
	if err != nil {
		return "", err
	}
	public := make([]publicJWK, 0, len(keys))
	for _, k := range keys {
		p, err := k.public()
		if err != nil {
			return "", err
		}
		public = append(public, p)
	}
	doc, err := json.MarshalIndent(struct {
		Keys []publicJWK `json:"keys"`
	}{Keys: public}, "", "  ")
	if err != nil {
		return "", fmt.Errorf("render JWKS document: %w", err)
	}
	return string(doc) + "\n", nil
}

// TrinoJWTAuth is the derived, engine-agnostic-ish description of how to make
// Trino validate tokens for this tenant: the config.properties key/values to add
// and, in static-JWKS mode, the per-key PEM files key-file must resolve to.
type TrinoJWTAuth struct {
	// Properties are the http-server.authentication.* entries to merge into the
	// coordinator's config.properties. Deterministically ordered by Lines().
	Properties map[string]string
	// KeyFiles are the signing keys as one PEM public-key file each, named
	// `<kid>.pem` and sorted by name (ALL-170). Trino's key-file only accepts a
	// URL or a single-key PEM/HMAC file — a JWKS document on disk is misread as
	// a base64 HMAC secret and the coordinator crashes on startup — so the
	// static JWKS is split per key and key-file uses Trino's `${KID}`
	// substitution to pick the file matching the token's `kid` header. Empty in
	// URI mode.
	KeyFiles []PEMKeyFile
	// KeyDir is the directory every KeyFiles entry must be mounted into
	// (as KeyDir/<Name>) for key-file to resolve. Empty in URI mode.
	KeyDir string
	// JWKSTrustStorePath is the PEM trust file Trino's JWKS fetch client
	// trusts, which the caller must provide at exactly this path, holding the
	// image's system roots plus the control-plane CA bundle: the client trusts
	// that one file alone. Set only in URI mode and only when the caller
	// supplied one; empty otherwise, meaning the fetch uses the JVM's default
	// trust and nothing needs mounting.
	JWKSTrustStorePath string
}

// PEMKeyFile is one signing key rendered for Trino's JWT authenticator.
type PEMKeyFile struct {
	// Name is the file name, exactly `<kid>.pem`. It doubles as the ConfigMap
	// data key, so it is restricted to ConfigMap-key characters.
	Name string
	// PEM is the PKIX `-----BEGIN PUBLIC KEY-----` encoding of the key.
	PEM string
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
// bootstrap (JSON) that listens on ListenPort, requires on every request a
// tenant-signed JWT whose allodium_roles claim names spark:user or
// workspace:admin (see sparkUserRoles), and forwards to the Spark Connect
// server on UpstreamPort (loopback). This keeps a single identity model across
// both engines.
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
	// JWKSCAPath is the PEM trust file Envoy's live JWKS fetch trusts, which
	// the caller must provide at exactly this path, holding the Envoy image's
	// system roots plus the control-plane CA bundle: Envoy trusts that one
	// file alone. Set only in URI mode and only when the caller supplied one;
	// empty otherwise, meaning the fetch trusts the Envoy image's system
	// bundle (or, in static mode, nothing is fetched) and nothing needs
	// mounting.
	JWKSCAPath string
}

// jwksClusterName is the Envoy cluster remote_jwks fetches the tenant's JWKS
// through. Shared by the provider's http_uri and the cluster definition.
const jwksClusterName = "tenant_jwks"

// SystemCABundlePath is the system trust bundle inside both images that fetch
// JWKS live: the pinned Envoy image (Debian/Ubuntu layout) and the Trino image
// (a link into its distribution's extracted bundle). A control-plane CA bundle
// is appended to a copy of this file, never used in its place, so supplying
// one never stops the fetch trusting public CAs.
const SystemCABundlePath = "/etc/ssl/certs/ca-certificates.crt"

// systemCABundlePath is what Envoy's live JWKS fetch trusts when the caller
// supplies no trust file, i.e. when the JWKS endpoint has a publicly-trusted
// cert.
const systemCABundlePath = SystemCABundlePath

// defaultHTTPSPort is the JWKS endpoint port when the URI names none.
const defaultHTTPSPort = 443

// jwtAuthnFilterName is the Envoy http_filters entry name for the jwt_authn
// filter. Envoy also uses a filter's configured name as the dynamic-metadata
// namespace it writes decoded JWT payloads under (see payloadInMetadataKey),
// so this constant is shared between filter registration and the access log
// format that reads that metadata back out.
const jwtAuthnFilterName = "envoy.filters.http.jwt_authn"

// payloadInMetadataKey is the JwtProvider.payload_in_metadata key Envoy stores
// the verified JWT's decoded claims under (as dynamic metadata, namespace
// jwtAuthnFilterName) once jwt_authn accepts a request. Set on the provider
// below and read back by the role check (sparkRoleRBACFilter) and the access
// log format in envoyBootstrap.
const payloadInMetadataKey = "jwt_payload"

// allodiumRolesClaim is the token claim carrying the caller's platform roles,
// a JSON array of strings. The control plane sets it on the data-plane tokens
// it exchanges for a workspace's users; a token without it holds no role.
const allodiumRolesClaim = "allodium_roles"

// sparkUserRoles are the allodium_roles values that let a caller use a Spark
// cluster; a verified token naming none of them is refused. Using Spark is a
// permission of its own, spark:user, and a workspace admin holds every
// permission, so workspace:admin carries it too. compute:manager deliberately
// does not: a Spark cluster reads all of the tenant's data whatever the
// catalog grants, so managing compute must not imply reading it. Each value
// is matched exactly, so a near miss or another spelling of either name
// admits nobody.
var sparkUserRoles = []string{"spark:user", "workspace:admin"}

// rbacFilterName is the Envoy http_filters entry name for the RBAC filter that
// enforces sparkUserRoles.
const rbacFilterName = "envoy.filters.http.rbac"

// jwtClaimFormat is the Envoy access-log command that prints claim from the
// verified token's payload, which jwt_authn stores as dynamic metadata.
func jwtClaimFormat(claim string) string {
	return fmt.Sprintf("%%DYNAMIC_METADATA(%s:%s:%s)%%", jwtAuthnFilterName, payloadInMetadataKey, claim)
}

// DeriveSparkConnectAuth turns a tenant identity into an Envoy jwt_authn sidecar
// configuration for the Spark Connect gRPC endpoint. It returns (zero, nil) when
// the identity is not configured — the caller decides whether that is allowed
// (dev) or a hard failure (production, fail-closed), mirroring
// DeriveTrinoJWTAuth. The rendered filter pins the provider to THIS tenant's
// issuer and audience and validates signatures against the tenant's keys, so a
// structurally-valid JWT minted for a different tenant/realm is rejected — the
// same per-tenant isolation guarantee Trino's required-issuer/required-audience
// provides. listenPort is the exposed gRPC port Envoy owns; upstreamPort is the
// loopback port the Spark Connect server is rebound to.
//
// The key source follows DeriveTrinoJWTAuth's precedence so both engines agree:
// a JWKSURI makes Envoy fetch keys live (remote_jwks) through a TLS cluster to
// the URI's host; otherwise the embedded JWKS is inlined (local_jwks).
// jwksCAPath, when non-empty, is the PEM trust file inside the sidecar that
// the live fetch trusts in place of the image's system bundle — needed when
// the endpoint's certificate chains to a private CA. The caller fills it with
// the system roots plus the private bundle, so public CAs stay trusted;
// without it the fetch trusts the system bundle alone. Static mode fetches
// nothing, so it ignores the path.
//
// The rendered access log names each caller by the verified token's
// preferred_username and sub, and surfaces the idp_alias/amr
// login-provenance claims a control-plane-issued token may carry (set by the
// control plane's protocol mappers): forensic/detection value distinguishing
// a federated-IdP login from a bootstrap local-user one, per the decision
// that broker-realm-key compromise, not upstream-IdP chaining, is the actual
// trust boundary. None of these four is enforced. A token without one of
// them (issued before the mappers existed, or any token source that never
// set it) still authenticates normally — the access log field is simply
// empty; neither jwt_authn nor the role check looks at it.
//
// The one claim that is enforced is allodium_roles: after jwt_authn verifies
// the token, an RBAC filter admits the request only if that claim is an
// array naming one of sparkUserRoles, and otherwise answers 403, which a
// gRPC client receives as PermissionDenied.
func DeriveSparkConnectAuth(ti TenantIdentity, listenPort, upstreamPort int, configPath, jwksCAPath string) (SparkConnectAuth, error) {
	if !ti.Configured() {
		return SparkConnectAuth{}, nil
	}
	if err := ti.Validate(); err != nil {
		return SparkConnectAuth{}, err
	}
	keys, err := sparkJWKSSource(ti, jwksCAPath)
	if err != nil {
		return SparkConnectAuth{}, err
	}
	bootstrap := envoyBootstrap(strings.TrimSpace(ti.Issuer), strings.TrimSpace(ti.Audience), keys, listenPort, upstreamPort)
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
		JWKSCAPath:   keys.caPath,
	}, nil
}

// envoyJWKSSource is where the jwt_authn provider gets its signing keys: the
// provider field to set (local_jwks or remote_jwks) and its value, plus the
// static cluster a live fetch goes through (nil for inline keys).
type envoyJWKSSource struct {
	field   string
	config  map[string]any
	cluster map[string]any
	// caPath is the caller-supplied trust file the cluster trusts; empty when
	// the caller must provide nothing (static mode, or the system bundle).
	caPath string
}

// sparkJWKSSource picks the key source with DeriveTrinoJWTAuth's precedence:
// a live JWKSURI wins over embedded keys.
func sparkJWKSSource(ti TenantIdentity, jwksCAPath string) (envoyJWKSSource, error) {
	if uri := strings.TrimSpace(ti.JWKSURI); uri != "" {
		return remoteJWKSSource(uri, strings.TrimSpace(jwksCAPath))
	}
	doc, err := ti.JWKSDocument()
	if err != nil {
		return envoyJWKSSource{}, err
	}
	// Embedded public keys (RFC 7517): no JWKS fetch at all.
	return envoyJWKSSource{field: "local_jwks", config: map[string]any{"inline_string": doc}}, nil
}

// remoteJWKSSource renders remote_jwks for uri and the TLS cluster that
// reaches its host, trusting caPath or, when empty, the system bundle. Envoy's
// trusted_ca takes one file and trusts nothing outside it, so caPath must
// already hold the system roots plus any private bundle.
func remoteJWKSSource(uri, caPath string) (envoyJWKSSource, error) {
	host, port, err := jwksEndpoint(uri)
	if err != nil {
		return envoyJWKSSource{}, err
	}
	trust := caPath
	if trust == "" {
		trust = systemCABundlePath
	}
	remote := map[string]any{
		"http_uri": map[string]any{"uri": uri, "cluster": jwksClusterName, "timeout": "5s"},
		// Refetch every five minutes so a newly published key reaches the
		// sidecar without a restart.
		"cache_duration": "300s",
		// fast_listener brings the listener up without waiting for the first
		// fetch, so an unreachable endpoint cannot hold the pod in a
		// half-started state; until keys arrive every request is rejected
		// (fail-closed). async_fetch also refetches ahead of cache expiry, off
		// the request path.
		"async_fetch": map[string]any{"fast_listener": true},
		// Ride out a brief blip at the endpoint rather than leaving the sidecar
		// keyless until the next refetch.
		"retry_policy": map[string]any{
			"num_retries":    3,
			"retry_back_off": map[string]any{"base_interval": "0.5s", "max_interval": "5s"},
		},
	}
	return envoyJWKSSource{field: "remote_jwks", config: remote, cluster: jwksCluster(host, port, trust), caPath: caPath}, nil
}

// jwksEndpoint extracts the host and port (default 443) the JWKS cluster
// dials. Validate has already required the https:// scheme.
func jwksEndpoint(uri string) (string, int, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", 0, fmt.Errorf("tenant identity: jwks_uri %q is not a valid URL: %w", uri, err)
	}
	host := u.Hostname()
	if host == "" {
		return "", 0, fmt.Errorf("tenant identity: jwks_uri %q has no host", uri)
	}
	if u.Port() == "" {
		return host, defaultHTTPSPort, nil
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("tenant identity: jwks_uri %q has an invalid port", uri)
	}
	return host, port, nil
}

// jwksCluster is the static cluster remote_jwks fetches through: TLS to
// host:port with SNI, the chain verified against caFile, and the certificate
// required to name host. Envoy's validation_context checks only the chain
// unless a SAN matcher is set, and the system bundle trusts every public CA,
// so without the matcher any publicly-valid certificate could serve forged
// keys. Trino's JWKS client verifies the hostname too.
func jwksCluster(host string, port int, caFile string) map[string]any {
	sanType := "DNS"
	if net.ParseIP(host) != nil {
		sanType = "IP_ADDRESS"
	}
	return map[string]any{
		"name": jwksClusterName,
		// LOGICAL_DNS: one external endpoint (usually a load balancer), re-resolved
		// on new connections so a moved LB IP is followed.
		"type":            "LOGICAL_DNS",
		"connect_timeout": "5s",
		// Pod networks are commonly IPv4-only even where DNS also returns AAAA
		// records; prefer A so the fetch doesn't dial an unreachable address.
		"dns_lookup_family": "V4_PREFERRED",
		// Resolve through the system resolver (getaddrinfo), as the Trino
		// coordinator's JVM does, rather than Envoy's default c-ares resolver.
		// c-ares answers every *.localhost name with loopback (RFC 6761) and
		// ignores /etc/hosts and hostAliases, so an issuer host that pods resolve
		// fine would fail here with connection refused while Trino works.
		"typed_dns_resolver_config": map[string]any{
			"name": "envoy.network.dns_resolver.getaddrinfo",
			"typed_config": map[string]any{
				"@type": "type.googleapis.com/envoy.extensions.network.dns_resolver.getaddrinfo.v3.GetAddrInfoDnsResolverConfig",
			},
		},
		"load_assignment": map[string]any{
			"cluster_name": jwksClusterName,
			"endpoints": []map[string]any{{
				"lb_endpoints": []map[string]any{{
					"endpoint": map[string]any{
						"address": map[string]any{
							"socket_address": map[string]any{"address": host, "port_value": port},
						},
					},
				}},
			}},
		},
		"transport_socket": map[string]any{
			"name": "envoy.transport_sockets.tls",
			"typed_config": map[string]any{
				"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
				"sni":   host,
				"common_tls_context": map[string]any{
					"validation_context": map[string]any{
						"trusted_ca": map[string]any{"filename": caFile},
						"match_typed_subject_alt_names": []map[string]any{
							{"san_type": sanType, "matcher": map[string]any{"exact": host}},
						},
					},
				},
			},
		},
	}
}

// envoyBootstrap builds an Envoy v3 bootstrap that terminates gRPC (HTTP/2) on
// listenPort, requires a JWT validated by the jwt_authn filter (issuer +
// audience pinned, signature checked against keys), and proxies to the Spark
// Connect server on 127.0.0.1:upstreamPort over HTTP/2. A request with no
// token, an expired token, or a token whose iss/aud/signature does not match
// is rejected by Envoy before it can reach Spark Connect (fail-closed). A
// verified token must also carry spark:user or workspace:admin in its
// allodium_roles claim (sparkRoleRBACFilter); one that does not is refused
// with 403 before the router, so it never reaches Spark Connect either.
//
// The driver Envoy fronts runs users' code, and every container in the pod
// shares its network namespace, so the bootstrap gives that code nothing to
// take: the verified token is stripped before the request goes upstream, and
// there is no admin interface for it to reach.
func envoyBootstrap(issuer, audience string, keys envoyJWKSSource, listenPort, upstreamPort int) map[string]any {
	provider := map[string]any{
		"issuer":    issuer,
		"audiences": []string{audience},
		// Strip the token once it verifies. The driver runs users' code, so a
		// token that reached it could be read by another user's code on the
		// same cluster and replayed against the catalog as its owner. Spark
		// Connect never needs it: it does not authenticate callers, and Envoy
		// already has.
		"forward": false,
		"from_headers": []map[string]any{
			{"name": "authorization", "value_prefix": "Bearer "},
		},
		// Stash the verified token's decoded claims as dynamic metadata. The
		// role check reads allodium_roles from it, and the access log below
		// reads the caller's name and login provenance. jwt_authn's own
		// accept/reject decision never consults the payload; only the RBAC
		// filter after it gates on a claim.
		"payload_in_metadata": payloadInMetadataKey,
	}
	provider[keys.field] = keys.config
	jwtAuthn := map[string]any{
		"@type":     "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication",
		"providers": map[string]any{"tenant": provider},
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
		// Order matters: the role check reads the payload jwt_authn writes,
		// and both must decide before the router forwards anything.
		"http_filters": []map[string]any{
			{"name": jwtAuthnFilterName, "typed_config": jwtAuthn},
			sparkRoleRBACFilter(),
			{
				"name": "envoy.filters.http.router",
				"typed_config": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
				},
			},
		},
		// Stdout access log (captured as container logs, same as every other
		// workload here) recording, per request, who the verified token says
		// called and how they logged in. Spark Connect takes the caller's
		// user_id from the client, which picks it freely, so this line is the
		// only truthful record of who used a cluster: preferred_username is
		// the name the user's SQL runs as on Trino, and sub the IdP subject it
		// belongs to. idp_alias/amr are the control plane's provenance claims,
		// telling a federated-IdP login from a bootstrap local-user one,
		// analogous to its logLoginProvenance. All four are read back from
		// payload_in_metadata above and named one by one: the whole payload
		// would log every claim the IdP adds later, and the token itself
		// never appears. None of these four is an authorization gate; a token
		// lacking one authenticates identically and its field is simply empty.
		"access_log": []map[string]any{
			{
				"name": "envoy.access_loggers.stdout",
				"typed_config": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog",
					"log_format": map[string]any{
						"json_format": map[string]any{
							"start_time":         "%START_TIME%",
							"response_code":      "%RESPONSE_CODE%",
							"response_flags":     "%RESPONSE_FLAGS%",
							"duration_ms":        "%DURATION%",
							"preferred_username": jwtClaimFormat("preferred_username"),
							"sub":                jwtClaimFormat("sub"),
							"idp_alias":          jwtClaimFormat("idp_alias"),
							"amr":                jwtClaimFormat("amr"),
						},
					},
				},
			},
		},
	}
	clusters := []map[string]any{sparkConnectCluster(upstreamPort)}
	if keys.cluster != nil {
		clusters = append(clusters, keys.cluster)
	}
	// No admin block. Envoy's admin interface is unauthenticated, and a TCP
	// address, loopback included, is reachable from every container in the
	// pod: code on the driver could POST /quitquitquit to stop the
	// auth-proxy and bind its listen port itself, receiving every caller's
	// token, or raise the log level until request headers are logged. The
	// probes are tcpSocket on listenPort, so nothing needs it. The executor
	// also runs Envoy with --disable-hot-restart, whose sockets are reachable
	// from the pod the same way.
	return map[string]any{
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
			"clusters": clusters,
		},
	}
}

// sparkRoleRBACFilter is the RBAC filter that admits a request only when the
// verified token's allodium_roles claim, read from the payload jwt_authn
// stores as dynamic metadata, is a list holding one of sparkUserRoles
// exactly. The principals of one policy are OR'd, one per role. A claim that
// is absent, empty, or not a list (the bare string "spark:user") matches no
// principal, so the request is refused with 403, which Envoy's local reply
// turns into grpc-status PermissionDenied for a gRPC caller.
func sparkRoleRBACFilter() map[string]any {
	principals := make([]map[string]any, 0, len(sparkUserRoles))
	for _, role := range sparkUserRoles {
		principals = append(principals, map[string]any{
			// Principal.metadata, not sourced_metadata: the pinned auth-proxy
			// image's Envoy refuses a bootstrap naming sourced_metadata, and
			// later Envoys accept metadata with only a deprecation warning.
			"metadata": map[string]any{
				"filter": jwtAuthnFilterName,
				"path":   []map[string]any{{"key": payloadInMetadataKey}, {"key": allodiumRolesClaim}},
				"value": map[string]any{
					"list_match": map[string]any{
						"one_of": map[string]any{"string_match": map[string]any{"exact": role}},
					},
				},
			},
		})
	}
	return map[string]any{
		"name": rbacFilterName,
		"typed_config": map[string]any{
			"@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC",
			"rules": map[string]any{
				"action": "ALLOW",
				"policies": map[string]any{
					"spark-users": map[string]any{
						"permissions": []map[string]any{{"any": true}},
						"principals":  principals,
					},
				},
			},
		},
	}
}

// sparkConnectCluster is the loopback HTTP/2 upstream to the Spark Connect
// server on upstreamPort.
func sparkConnectCluster(upstreamPort int) map[string]any {
	return map[string]any{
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
	}
}

// DeriveTrinoJWTAuth turns a tenant identity into Trino JWT authenticator
// configuration. keyDir is the directory inside the Trino container where the
// agent mounts one `<kid>.pem` file per signing key (static-JWKS mode).
// jwksTrustStorePath, when non-empty, is a PEM trust file inside the container
// that the live JWKS fetch (URI mode) trusts instead of the JVM defaults —
// needed when the JWKS endpoint's certificate chains to a private CA. The
// caller fills it with the image's system roots plus the private bundle, so
// public CAs stay trusted. Static mode fetches nothing, so it ignores the
// path. It returns (zero, nil) when the
// identity is not configured — the caller decides whether that is allowed.
// Property names follow Trino's JWT authenticator (verified against Trino's
// http-server.authentication conventions and mirrored on Polaris' own JWKS/OIDC
// config in this repo):
//
//	http-server.authentication.type=JWT
//	http-server.authentication.jwt.key-file=<keyDir>/${KID}.pem   (static mode; or the jwks_uri in URI mode)
//	http-server.authentication.jwt.required-issuer=<issuer>   (rejects a token whose iss differs)
//	http-server.authentication.jwt.required-audience=<audience> (rejects a token minted for another context)
//	http-server.authentication.jwt.principal-field=preferred_username
//	jwk.http-client.trust-store-path=<jwksTrustStorePath>   (URI mode, only when a path is given)
//
// The trust-store property belongs to the HTTP client Trino binds for JWK
// fetches (config prefix `jwk`), so it affects that fetch alone. It replaces
// rather than extends the default trust for that client, so the file must hold
// every CA the JWKS endpoint's chain can terminate at: the system roots plus
// the private bundle, never the bundle alone.
//
// The principal is the token's preferred_username, the user's username:
// Trino runs the query as it, and SQL's current_user returns it, so it is
// what a customer's row rules compare against. It is the email for a
// password user and the upstream IdP's login, normally the UPN, for a
// federated one, and a user cannot change it themselves. The sub, a
// Keycloak ID, means nothing to a customer, and the email claim is not used
// because a user can edit their own. A token without preferred_username
// fails authentication: Trino's JWT authenticator finds no principal and
// answers 401, so a token that names no username never runs a query under
// some other name.
//
// required-issuer + required-audience are what make a structurally-valid JWT
// from a *different* tenant/realm fail even though its signature might verify
// against some key — reinforcing the per-tenant isolation the embedded-per-tenant
// JWKS already provides structurally.
//
// Login-provenance surfacing (idp_alias/amr): unlike Spark Connect's
// Envoy sidecar (DeriveSparkConnectAuth), Trino's built-in JWT authenticator
// has no config-level mechanism to pass an arbitrary claim through to a log —
// principal-field maps exactly one claim to Trino's "user" and nothing else is
// exposed short of a custom (Java) event-listener/access-control plugin, which
// is out of scope for this config-generation layer. This is a known gap, not
// an oversight: the query-path provenance claim is surfaced for Spark Connect
// today but not yet for Trino. Either way it remains detection/forensics only,
// never an authz gate — a token without the claim still authenticates on both
// engines.
func DeriveTrinoJWTAuth(ti TenantIdentity, keyDir, jwksTrustStorePath string) (TrinoJWTAuth, error) {
	if !ti.Configured() {
		return TrinoJWTAuth{}, nil
	}
	if err := ti.Validate(); err != nil {
		return TrinoJWTAuth{}, err
	}

	// Live JWKS URI mode: Trino's key-file property accepts an HTTPS URL as well as
	// a local file path, so the engine fetches and caches keys from the live
	// endpoint — enabling key rotation without a pod restart.
	// When JWKSURI is set it takes precedence over the embedded JWKS; no
	// ConfigMap key or volume mount is needed (KeyFiles and KeyDir are empty).
	if jwksURI := strings.TrimSpace(ti.JWKSURI); jwksURI != "" {
		auth := TrinoJWTAuth{
			Properties: map[string]string{
				"http-server.authentication.type":                  "JWT",
				"http-server.authentication.jwt.key-file":          jwksURI,
				"http-server.authentication.jwt.required-issuer":   strings.TrimSpace(ti.Issuer),
				"http-server.authentication.jwt.required-audience": strings.TrimSpace(ti.Audience),
				"http-server.authentication.jwt.principal-field":   trinoPrincipalClaim,
			},
			// KeyFiles and KeyDir remain zero — no static file to mount or embed.
		}
		if path := strings.TrimSpace(jwksTrustStorePath); path != "" {
			auth.Properties[trinoJWKTrustStoreProperty] = path
			auth.JWKSTrustStorePath = path
		}
		return auth, nil
	}

	// Static JWKS mode: Trino cannot read a JWKS document from disk (ALL-170), so
	// each signing key becomes its own PEM file under keyDir and key-file uses
	// Trino's ${KID} placeholder, which it replaces with the token's `kid` header.
	files, err := ti.JWKS.TrinoPEMKeyFiles()
	if err != nil {
		return TrinoJWTAuth{}, err
	}
	return TrinoJWTAuth{
		Properties: map[string]string{
			"http-server.authentication.type":                  "JWT",
			"http-server.authentication.jwt.key-file":          strings.TrimSuffix(keyDir, "/") + "/" + trinoKeyIDPlaceholder + pemKeyFileSuffix,
			"http-server.authentication.jwt.required-issuer":   strings.TrimSpace(ti.Issuer),
			"http-server.authentication.jwt.required-audience": strings.TrimSpace(ti.Audience),
			"http-server.authentication.jwt.principal-field":   trinoPrincipalClaim,
		},
		KeyFiles: files,
		KeyDir:   keyDir,
	}, nil
}

// trinoPrincipalClaim is the token claim Trino takes as the user's name; see
// DeriveTrinoJWTAuth for why it is the username.
const trinoPrincipalClaim = "preferred_username"

// trinoKeyIDPlaceholder is the token Trino replaces with the JWT header's `kid`
// in http-server.authentication.jwt.key-file before loading the file. Trino's
// FileSigningKeyLocator matches the literal "${KID}"; any other spelling (e.g.
// "$KEYID", which some docs summaries give) makes Trino treat the path as ONE
// static key file, fail to load it at startup, and crash with "Unknown signing
// key ID".
const trinoKeyIDPlaceholder = "${KID}"

// trinoJWKTrustStoreProperty points the HTTP client Trino's JWT
// authenticator uses for JWKS fetches at a trust store. Airlift's HTTP client
// accepts a PEM CA bundle at this path.
const trinoJWKTrustStoreProperty = "jwk.http-client.trust-store-path"

// pemKeyFileSuffix is appended to the raw kid to form each key's file name.
const pemKeyFileSuffix = ".pem"

// maxConfigMapKeyLen is the Kubernetes limit on a ConfigMap data key (a DNS
// subdomain-length name); the kid plus pemKeyFileSuffix must fit within it.
const maxConfigMapKeyLen = 253

// trinoKIDPattern is the kid character set that survives Trino's key-file
// substitution unchanged: FileSigningKeyLocator rewrites every character outside
// [a-zA-Z0-9_-] to '_' before building the path, so a kid with any other
// character (even a ConfigMap-legal '.') would point at a file we never wrote.
// Such kids are rejected instead of producing a config that authenticates
// nobody; rejecting rather than mirroring the rewrite also rules out two kids
// collapsing onto one file. The set is also a subset of what Kubernetes allows
// in a ConfigMap data key.
var trinoKIDPattern = regexp.MustCompile(`^[-_a-zA-Z0-9]+$`)

// jwk is the subset of RFC 7517/7518 fields needed to turn a signing key into
// a PEM public key or a publicJWK. Unknown fields (x5c, x5t, …) are ignored.
type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// TrinoPEMKeyFiles converts the key set into one PKIX PEM file per signing key
// (`use` is "sig" or absent; "enc" and other uses are skipped), named
// `<kid>.pem` and sorted by name so the rendered ConfigMap is byte-stable across
// reconciles. RSA and EC (P-256/P-384/P-521) keys are supported. A signing key
// without a usable kid, a duplicate kid, an unsupported key type, or a set with
// no signing keys at all is an error: Trino selects the file by the token's
// kid, so any of these would render a config that cannot authenticate anyone.
func (j JWKS) TrinoPEMKeyFiles() ([]PEMKeyFile, error) {
	keys, err := j.signingKeys()
	if err != nil {
		return nil, err
	}
	files := make([]PEMKeyFile, 0, len(keys))
	seen := map[string]bool{}
	for _, k := range keys {
		f, err := k.pemKeyFile()
		if err != nil {
			return nil, err
		}
		if seen[f.Name] {
			return nil, fmt.Errorf("tenant identity: jwks has more than one signing key with kid %q", k.Kid)
		}
		seen[f.Name] = true
		files = append(files, f)
	}
	sort.Slice(files, func(a, b int) bool { return files[a].Name < files[b].Name })
	return files, nil
}

// signingKeys decodes the keys and keeps only those usable for signature
// verification. Zero signing keys is an error (see TrinoPEMKeyFiles).
func (j JWKS) signingKeys() ([]jwk, error) {
	var out []jwk
	for i, raw := range j.Keys {
		var k jwk
		if err := json.Unmarshal(raw, &k); err != nil {
			return nil, fmt.Errorf("tenant identity: jwks key %d: %w", i, err)
		}
		if k.Use == "" || k.Use == "sig" {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("tenant identity: jwks contains no signing keys (use \"sig\" or no use); no engine could verify a token")
	}
	return out, nil
}

// publicJWK is a signing key reduced to the members a verifier needs. It is
// the only shape JWKSDocument renders, so it has no field for secret material.
type publicJWK struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

// public checks the key decodes to an RSA or EC public key, the same check
// the Trino path applies, and copies only the members of its key type.
func (k jwk) public() (publicJWK, error) {
	if _, err := k.publicKey(); err != nil {
		return publicJWK{}, fmt.Errorf("tenant identity: jwks key %q: %w", k.Kid, err)
	}
	p := publicJWK{Kty: k.Kty, Use: k.Use, Kid: k.Kid, Alg: k.Alg}
	if k.Kty == "RSA" {
		p.N, p.E = k.N, k.E
	} else {
		p.Crv, p.X, p.Y = k.Crv, k.X, k.Y
	}
	return p, nil
}

// pemKeyFile renders one signing key as a `<kid>.pem` PKIX public-key file.
func (k jwk) pemKeyFile() (PEMKeyFile, error) {
	if err := validateKeyID(k.Kid); err != nil {
		return PEMKeyFile{}, err
	}
	pub, err := k.publicKey()
	if err != nil {
		return PEMKeyFile{}, fmt.Errorf("tenant identity: jwks key %q: %w", k.Kid, err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return PEMKeyFile{}, fmt.Errorf("tenant identity: jwks key %q: encode public key: %w", k.Kid, err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return PEMKeyFile{Name: k.Kid + pemKeyFileSuffix, PEM: string(block)}, nil
}

// validateKeyID enforces that a signing key's kid can be used verbatim as a
// ConfigMap data key / file name, because Trino substitutes the raw kid.
func validateKeyID(kid string) error {
	if kid == "" {
		return fmt.Errorf("tenant identity: jwks signing key has no kid; Trino selects the key file by kid, so every signing key needs one")
	}
	if !trinoKIDPattern.MatchString(kid) || len(kid)+len(pemKeyFileSuffix) > maxConfigMapKeyLen {
		return fmt.Errorf("tenant identity: jwks signing key kid %q cannot be used as a key file name (must match [-_a-zA-Z0-9]+, at most %d chars)", kid, maxConfigMapKeyLen-len(pemKeyFileSuffix))
	}
	return nil
}

// publicKey builds the crypto public key for the JWK's key type.
func (k jwk) publicKey() (any, error) {
	switch k.Kty {
	case "RSA":
		return k.rsaPublicKey()
	case "EC":
		return k.ecPublicKey()
	default:
		return nil, fmt.Errorf("unsupported key type %q for a signing key (want RSA or EC)", k.Kty)
	}
}

// rsaPublicKey decodes the RSA modulus (n) and public exponent (e).
func (k jwk) rsaPublicKey() (*rsa.PublicKey, error) {
	n, err := decodeB64URL("n", k.N)
	if err != nil {
		return nil, err
	}
	e, err := decodeB64URL("e", k.E)
	if err != nil {
		return nil, err
	}
	exp := new(big.Int).SetBytes(e)
	if len(e) > 4 || exp.Int64() < 2 {
		return nil, fmt.Errorf("invalid RSA exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp.Int64())}, nil
}

// jwkCurves maps the JWK `crv` names Trino-relevant ES256/384/512 keys use.
var jwkCurves = map[string]elliptic.Curve{
	"P-256": elliptic.P256(),
	"P-384": elliptic.P384(),
	"P-521": elliptic.P521(),
}

// ecPublicKey decodes an EC point (x, y) on a supported NIST curve. The point
// is validated on-curve by ecdsa.ParseUncompressedPublicKey.
func (k jwk) ecPublicKey() (*ecdsa.PublicKey, error) {
	curve, ok := jwkCurves[k.Crv]
	if !ok {
		return nil, fmt.Errorf("unsupported EC curve %q (want P-256, P-384 or P-521)", k.Crv)
	}
	x, err := decodeB64URL("x", k.X)
	if err != nil {
		return nil, err
	}
	y, err := decodeB64URL("y", k.Y)
	if err != nil {
		return nil, err
	}
	point := append(append([]byte{4}, x...), y...)
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, fmt.Errorf("invalid EC point: %w", err)
	}
	return pub, nil
}

// decodeB64URL decodes a required base64url JWK member (RFC 7518 uses the
// unpadded form; trailing padding is tolerated).
func decodeB64URL(field, v string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(v, "="))
	if err != nil {
		return nil, fmt.Errorf("invalid base64url %q member: %w", field, err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("missing %q member", field)
	}
	return b, nil
}
