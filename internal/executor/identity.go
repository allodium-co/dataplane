package executor

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/allodium-co/dataplane/internal/domain"
)

// jwtKeyDir is the directory inside the Trino coordinator container where each
// static-JWKS signing key is mounted as `<kid>.pem` (also its ConfigMap data
// key). Trino's JWT authenticator reads them via
// http-server.authentication.jwt.key-file=/etc/trino/jwt/${KID}.pem; a single
// JWKS file there would be misread as an HMAC secret (ALL-170).
const jwtKeyDir = "/etc/trino/jwt"

// jwksCADir is the directory inside the Trino coordinator container where the
// control-plane CA bundle is mounted for the live JWKS fetch. Only the one
// configured Secret key is projected into it, so the directory holds nothing
// else from that Secret.
const jwksCADir = "/etc/trino/control-plane-ca"

// sparkJWKSCADir is the same bundle's directory inside the Spark Connect
// driver's auth-proxy (Envoy) container, for the sidecar's live JWKS fetch.
const sparkJWKSCADir = "/etc/envoy/control-plane-ca"

// jwksCAVolumeName names the pod volume carrying that bundle, in coordinator
// and Spark driver pods alike.
const jwksCAVolumeName = "control-plane-ca"

// defaultJWKSCASecretKey is the bundle's data key when only the Secret name is
// configured. It matches the agent chart's controlPlaneTlsCaBundleSecretRef.key
// default.
const defaultJWKSCASecretKey = "ca.crt"

// internalSecretEnvVar is the environment variable, injected into every Trino
// pod from the TrinoInternalSecret Secret, that carries Trino's
// internal-communication.shared-secret. config.properties references it via
// Trino's ${ENV:...} substitution so the actual secret value never lands in the
// (world-readable) ConfigMap.
const internalSecretEnvVar = "TRINO_INTERNAL_SHARED_SECRET"

// defaultTrinoInternalSecretKey is the data key of the shared secret in
// TrinoInternalSecret when none is configured.
const defaultTrinoInternalSecretKey = "shared-secret"

// warehouseAuth is the resolved, ready-to-render authentication config for one
// warehouse. When enabled is false the warehouse is rendered exactly as before
// (no auth) — preserving backward compatibility for dev clusters that have no
// tenant identity wired.
type warehouseAuth struct {
	trino   domain.TrinoJWTAuth
	enabled bool
	// jwksCA is the Secret projected at trino.JWKSTrustStorePath. Zero unless
	// the domain wired a JWKS trust store (URI mode with a CA Secret configured).
	jwksCA jwksCASecret
}

// jwksCASecret names the Secret key holding the PEM CA bundle the coordinator
// trusts for its live JWKS fetch. The agent only references it in the pod spec;
// the kubelet mounts it.
type jwksCASecret struct {
	name string
	key  string
}

// jwksCASecretRef returns the configured CA Secret reference, defaulting the key,
// or the zero value when no Secret name is configured.
func (e *Executor) jwksCASecretRef() jwksCASecret {
	name := strings.TrimSpace(e.cfg.TrinoJWTJWKSCASecretName)
	if name == "" {
		return jwksCASecret{}
	}
	key := strings.TrimSpace(e.cfg.TrinoJWTJWKSCASecretKey)
	if key == "" {
		key = defaultJWKSCASecretKey
	}
	return jwksCASecret{name: name, key: key}
}

// trustStorePath is where ref's bundle lands when mounted at dir, or "" when no
// Secret is configured (the JWKS fetch then keeps the engine's default trust).
func (ref jwksCASecret) trustStorePath(dir string) string {
	if ref.name == "" {
		return ""
	}
	return dir + "/" + ref.key
}

// mountAt returns the read-only volume mount at dir and the Secret volume that
// projects only ref's key. A directory mount with items rather than a subPath
// mount, because subPath mounts never pick up Secret updates.
func (ref jwksCASecret) mountAt(dir string) (map[string]any, map[string]any) {
	mount := map[string]any{"name": jwksCAVolumeName, "mountPath": dir, "readOnly": true}
	volume := map[string]any{
		"name": jwksCAVolumeName,
		"secret": map[string]any{
			"secretName": ref.name,
			"items":      []map[string]any{{"key": ref.key, "path": ref.key}},
		},
	}
	return mount, volume
}

// tenantIdentity assembles the domain TenantIdentity from the agent's namespaced
// config. Reading/assembling from config is the adapter concern; interpreting it
// into Trino auth config is the domain's job (domain.DeriveTrinoJWTAuth).
func (e *Executor) tenantIdentity() (domain.TenantIdentity, error) {
	ti := domain.TenantIdentity{
		Issuer:   strings.TrimSpace(e.cfg.TrinoJWTIssuer),
		Audience: strings.TrimSpace(e.cfg.TrinoJWTAudience),
		JWKSURI:  strings.TrimSpace(e.cfg.TrinoJWTJWKSURI),
	}
	raw := strings.TrimSpace(e.cfg.TrinoJWTJWKS)
	if raw == "" {
		return ti, nil
	}
	jwks, err := parseJWKS(raw)
	if err != nil {
		return domain.TenantIdentity{}, fmt.Errorf("parse TrinoJWTJWKS: %w", err)
	}
	ti.JWKS = jwks
	return ti, nil
}

// parseJWKS accepts either a full JWKS document (`{"keys":[…]}`) or a bare key
// array (`[…]`), so onboarding can deliver whichever it holds.
func parseJWKS(raw string) (domain.JWKS, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") {
		var keys []json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &keys); err != nil {
			return domain.JWKS{}, err
		}
		return domain.JWKS{Keys: keys}, nil
	}
	var doc domain.JWKS
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return domain.JWKS{}, err
	}
	return doc, nil
}

// resolveWarehouseAuth derives the warehouse's auth config, applying the
// fail-closed policy. It performs no k8s IO, so callers can invoke it before any
// resource creation (mirroring the Validate-before-k8s discipline in T2/T9).
func (e *Executor) resolveWarehouseAuth() (warehouseAuth, error) {
	ti, err := e.tenantIdentity()
	if err != nil {
		return warehouseAuth{}, err
	}
	if !ti.Configured() {
		if e.cfg.RequireWarehouseAuth {
			return warehouseAuth{}, fmt.Errorf(
				"warehouse auth required (RequireWarehouseAuth) but tenant identity (issuer/audience/jwks or jwks_uri) is not configured — refusing to start an unauthenticated Trino warehouse")
		}
		return warehouseAuth{}, nil // auth disabled — legacy/dev path, unchanged rendering
	}
	caRef := e.jwksCASecretRef()
	trino, err := domain.DeriveTrinoJWTAuth(ti, jwtKeyDir, caRef.trustStorePath(jwksCADir))
	if err != nil {
		return warehouseAuth{}, err
	}
	auth := warehouseAuth{
		trino:   trino,
		enabled: true,
	}
	// The domain decides whether the bundle is used (URI mode only); mount it
	// exactly when it did, so a static-JWKS coordinator never references a
	// Secret it has no use for.
	if trino.JWKSTrustStorePath != "" {
		auth.jwksCA = caRef
	}
	return auth, nil
}

// sparkConnectInternalPort is the loopback port the Spark Connect gRPC server is
// rebound to when auth is enabled. The Envoy sidecar owns the externally-exposed
// sparkConnectPort and forwards validated requests to 127.0.0.1 on this port.
const sparkConnectInternalPort = 15003

// sparkEnvoyConfigKey is the ConfigMap data key holding the Envoy bootstrap, and
// sparkEnvoyConfigPath is where it is mounted into the Envoy sidecar container.
const (
	sparkEnvoyConfigKey  = "envoy.json"
	sparkEnvoyConfigPath = "/etc/envoy/envoy.json"
)

// defaultSparkAuthProxyImage is the Envoy image used for the Spark Connect auth
// sidecar when Config.SparkAuthProxyImage is empty. Overridable via config so
// deployments can pin a different digest / mirror it in a private registry.
//
// Pinned by digest (rather than a tag, which can be repointed) to keep Spark
// cluster provisioning reproducible. Digest resolved from envoyproxy/envoy:v1.31.10
// (the latest v1.31.x patch release at the time of pinning); update both the
// tag comment and digest together when re-pinning.
const defaultSparkAuthProxyImage = "envoyproxy/envoy@sha256:caa5b411be1633b90023592a34a7e010c933d6e60206c758f631485e53006865"

// sparkClusterAuth is the resolved, ready-to-render authentication config for one
// Spark Connect cluster. When enabled is false the cluster is rendered exactly as
// before (no auth, gRPC exposed directly) — preserving backward compatibility for
// dev clusters that have no tenant identity wired.
type sparkClusterAuth struct {
	spark   domain.SparkConnectAuth
	enabled bool
	// jwksCA is the Secret projected at spark.JWKSCAPath in the auth-proxy
	// container. Zero unless the domain wired a JWKS CA (URI mode with a CA
	// Secret configured).
	jwksCA jwksCASecret
}

// resolveSparkClusterAuth derives the Spark Connect cluster's auth config from the
// same tenant identity used for Trino, applying the fail-closed policy. It does no
// k8s IO, so callers can invoke it before any resource creation (mirroring the
// Validate-before-k8s discipline in T2/T9 and resolveWarehouseAuth). Either key
// source counts as configured: the sidecar inlines a static JWKS or fetches a
// live jwks_uri, with the same precedence Trino uses.
func (e *Executor) resolveSparkClusterAuth() (sparkClusterAuth, error) {
	ti, err := e.tenantIdentity()
	if err != nil {
		return sparkClusterAuth{}, err
	}
	if !ti.Configured() {
		if e.cfg.RequireSparkClusterAuth {
			return sparkClusterAuth{}, fmt.Errorf(
				"spark connect auth required (RequireSparkClusterAuth) but tenant identity (issuer/audience/jwks or jwks_uri) is not configured — refusing to start an unauthenticated Spark Connect endpoint")
		}
		return sparkClusterAuth{}, nil // auth disabled — legacy/dev path, unchanged rendering
	}
	// The sidecar's live JWKS fetch reaches the same control-plane endpoint as
	// the coordinator's, so it trusts the same CA bundle.
	caRef := e.jwksCASecretRef()
	spark, err := domain.DeriveSparkConnectAuth(ti, sparkConnectPort, sparkConnectInternalPort, sparkEnvoyConfigPath, caRef.trustStorePath(sparkJWKSCADir))
	if err != nil {
		return sparkClusterAuth{}, err
	}
	auth := sparkClusterAuth{spark: spark, enabled: true}
	// Mount the bundle exactly when the domain used it, so a static-JWKS driver
	// never references a Secret it has no use for.
	if spark.JWKSCAPath != "" {
		auth.jwksCA = caRef
	}
	return auth, nil
}

// sparkAuthProxyImage returns the configured Envoy sidecar image or the default.
func (e *Executor) sparkAuthProxyImage() string {
	if img := strings.TrimSpace(e.cfg.SparkAuthProxyImage); img != "" {
		return img
	}
	return defaultSparkAuthProxyImage
}

// internalSecretEnv injects the internal shared secret into a Trino pod as
// internalSecretEnvVar, by secretKeyRef to the configured TrinoInternalSecret.
// config.properties dereferences it via ${ENV:...}. The agent only names the
// Secret; the kubelet reads it.
func (e *Executor) internalSecretEnv() []map[string]any {
	ref := e.cfg.TrinoInternalSecret
	return []map[string]any{secretKeyEnv(internalSecretEnvVar, ref.Name, orDef(ref.Key, defaultTrinoInternalSecretKey))}
}
