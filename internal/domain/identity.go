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
// audience, plus an embedded JWKS public key set. It is embedded per tenant so
// the data plane validates request JWTs locally — no live call back to the
// control plane or to Keycloak on the query path (TARGET-ARCHITECTURE.md
// "Identity — validation is data-plane-local").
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
	JWKS JWKS `json:"jwks"`
}

// JWKS is an embedded RFC 7517 key set. Keys are kept as raw JSON so the agent
// never has to model every JWK field (kty, use, kid, n, e, crv, x, y, …); it
// only re-serialises them verbatim into the JWKS document Trino reads.
type JWKS struct {
	Keys []json.RawMessage `json:"keys"`
}

// Configured reports whether this identity carries enough to enable JWT auth.
// An empty identity (no issuer, no keys) means the tenant has not been wired for
// query-path authentication yet, and callers decide whether that is tolerated
// (dev) or a hard failure (production, fail-closed).
func (ti TenantIdentity) Configured() bool {
	return strings.TrimSpace(ti.Issuer) != "" || len(ti.JWKS.Keys) > 0
}

// Validate enforces that a *configured* identity is complete enough to actually
// reject forged tokens: it must name an issuer, an audience, and carry at least
// one signing key. A partially-filled identity is rejected rather than silently
// producing an auth config that fails open. A zero identity is valid (means
// "not configured"); use Configured to distinguish.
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
	if len(ti.JWKS.Keys) == 0 {
		return fmt.Errorf("tenant identity: jwks must contain at least one key when identity is configured")
	}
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
func DeriveTrinoJWTAuth(ti TenantIdentity, keyFilePath string) (TrinoJWTAuth, error) {
	if !ti.Configured() {
		return TrinoJWTAuth{}, nil
	}
	if err := ti.Validate(); err != nil {
		return TrinoJWTAuth{}, err
	}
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
