package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/allodium-co/dataplane/internal/domain"
)

// jwtKeyFilePath is where the per-warehouse JWKS document is mounted inside the
// Trino coordinator container. Trino's JWT authenticator reads it via
// http-server.authentication.jwt.key-file.
const jwtKeyFilePath = "/etc/trino/jwt/jwks.json"

// jwksConfigKey is the ConfigMap data key holding the JWKS document.
const jwksConfigKey = "jwks.json"

// warehouseAuth is the resolved, ready-to-render authentication config for one
// warehouse. When enabled is false the warehouse is rendered exactly as before
// (no auth) — preserving backward compatibility for dev clusters that have no
// tenant identity wired.
type warehouseAuth struct {
	trino        domain.TrinoJWTAuth
	sharedSecret string
	enabled      bool
}

// tenantIdentity assembles the domain TenantIdentity from the agent's namespaced
// config. Reading/assembling from config is the adapter concern; interpreting it
// into Trino auth config is the domain's job (domain.DeriveTrinoJWTAuth).
func (e *Executor) tenantIdentity() (domain.TenantIdentity, error) {
	ti := domain.TenantIdentity{
		Issuer:   strings.TrimSpace(e.cfg.TrinoJWTIssuer),
		Audience: strings.TrimSpace(e.cfg.TrinoJWTAudience),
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
func (e *Executor) resolveWarehouseAuth(warehouseID string) (warehouseAuth, error) {
	ti, err := e.tenantIdentity()
	if err != nil {
		return warehouseAuth{}, err
	}
	if !ti.Configured() {
		if e.cfg.RequireWarehouseAuth {
			return warehouseAuth{}, fmt.Errorf(
				"warehouse auth required (RequireWarehouseAuth) but tenant identity (issuer/audience/jwks) is not configured — refusing to start an unauthenticated Trino warehouse")
		}
		return warehouseAuth{}, nil // auth disabled — legacy/dev path, unchanged rendering
	}
	trino, err := domain.DeriveTrinoJWTAuth(ti, jwtKeyFilePath)
	if err != nil {
		return warehouseAuth{}, err
	}
	return warehouseAuth{
		trino:        trino,
		sharedSecret: internalSharedSecret(e.cfg.TenantID, warehouseID),
		enabled:      true,
	}, nil
}

// internalSharedSecret derives Trino's internal-communication.shared-secret,
// which Trino requires on every node once any http-server authentication type is
// enabled. It is derived deterministically from the tenant + warehouse IDs so it
// is identical across coordinator and workers and stable across reconciles (a
// changing value would churn the ConfigMap and force needless rolling restarts).
// This secret only guards intra-cluster coordinator<->worker traffic; the
// query-path security is the JWT auth itself.
func internalSharedSecret(tenantID, warehouseID string) string {
	sum := sha256.Sum256([]byte("allodium-trino-internal/" + tenantID + "/" + warehouseID))
	return hex.EncodeToString(sum[:])
}
