package kind

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
)

// The tenant's identity as the check configures the executor with it, and a
// second realm whose well-signed tokens it must refuse.
const (
	checkIssuer   = "https://kc.spark-auth-check.local/realms/check-tenant"
	checkAudience = "spark-check-tenant"
	otherIssuer   = "https://kc.spark-auth-check.local/realms/other-tenant"
	otherAudience = "spark-other-tenant"
	checkSubject  = "spark-auth-check-user"
	checkUsername = "spark-auth-check@example.com"
)

// signingKey is an RSA key and the kid its tokens name in their header.
type signingKey struct {
	kid string
	key *rsa.PrivateKey
}

func newSigningKey(t *testing.T, kid string) signingKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key %s: %v", kid, err)
	}
	return signingKey{kid: kid, key: key}
}

// jwks is the RFC 7517 document holding k's public key, the shape the
// executor's TrinoJWTJWKS accepts and a JWKS endpoint serves.
func (k signingKey) jwks(t *testing.T) string {
	t.Helper()
	pub := k.key.PublicKey
	doc := map[string]any{"keys": []map[string]string{{
		"kty": "RSA",
		"kid": k.kid,
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	return string(b)
}

// tokenLifetime is how long a token is valid from its iat.
const tokenLifetime = 15 * time.Minute

// claims are the registered claims every token carries, and its platform
// roles. ttl is measured from now and may be negative, for a token that has
// already expired; such a token was issued tokenLifetime before it expired.
// roles is the allodium_roles claim as it is put in the token, normally a
// []string; a nil roles leaves the claim out, and any other value, such as a
// bare string, goes in as it is, for a claim of the wrong shape.
type claims struct {
	issuer, audience string
	ttl              time.Duration
	roles            any
}

func (c claims) payload() map[string]any {
	now := time.Now()
	exp := now.Add(c.ttl)
	iat := now
	if c.ttl < 0 {
		iat = exp.Add(-tokenLifetime)
	}
	p := map[string]any{
		"iss":                c.issuer,
		"aud":                c.audience,
		"sub":                checkSubject,
		"preferred_username": checkUsername,
		"iat":                iat.Unix(),
		"exp":                exp.Unix(),
	}
	if c.roles != nil {
		p["allodium_roles"] = c.roles
	}
	return p
}

// withRoles is c with its allodium_roles claim set to roles, or left out
// when roles is nil.
func (c claims) withRoles(roles any) claims {
	c.roles = roles
	return c
}

// sign is a compact RS256 JWT (RFC 7515 section 3.1) for c, signed with k.
func (k signingKey) sign(t *testing.T, c claims) string {
	t.Helper()
	input := signingInput(t, map[string]any{"alg": "RS256", "typ": "JWT", "kid": k.kid}, c.payload())
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// unsigned is an alg:none JWT for c: decodable header and claims, and an
// empty signature segment, as RFC 7515 section 6 allows for "none". A
// verifier must refuse it, since "none" is not an algorithm any of its keys
// is for.
func unsigned(t *testing.T, c claims) string {
	t.Helper()
	return signingInput(t, map[string]any{"alg": "none", "typ": "JWT"}, c.payload()) + "."
}

func signingInput(t *testing.T, header, payload map[string]any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal JWT header: %v", err)
	}
	p, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal JWT claims: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
}

// tamper flips every bit of the last signature byte, so the header and
// claims still decode and only the signature fails to verify.
func tamper(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("tamper: want a 3-part compact JWT, got %d parts", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		t.Fatalf("tamper: decode signature: %v (%d bytes)", err, len(sig))
	}
	sig[len(sig)-1] ^= 0xFF
	parts[2] = base64.RawURLEncoding.EncodeToString(sig)
	return strings.Join(parts, ".")
}

// validClaims are the claims of a token the tenant's auth-proxy accepts:
// the tenant's issuer and audience, unexpired, and spark:user, the role that
// lets a caller use a Spark cluster.
var validClaims = claims{issuer: checkIssuer, audience: checkAudience, ttl: tokenLifetime, roles: []string{"spark:user"}}

// admitCase is a tenant-signed token carrying roles other than validClaims'
// that the auth-proxy must still let through.
type admitCase struct {
	name  string
	token string
}

// admitCases are the role sets besides spark:user alone that admit a caller:
// workspace:admin, which holds every permission, and spark:user among other
// roles, so the role is found wherever it sits in the claim.
func admitCases(t *testing.T, tenant signingKey) []admitCase {
	t.Helper()
	return []admitCase{
		{name: "workspace:admin", token: tenant.sign(t, validClaims.withRoles([]string{"workspace:admin"}))},
		{name: "spark:user among other roles", token: tenant.sign(t, validClaims.withRoles([]string{"compute:user", "spark:user"}))},
	}
}

// rejectCase is a token the auth-proxy must refuse, with the one defect it
// carries and the gRPC code the refusal arrives as. An empty token sends no
// authorization header at all.
type rejectCase struct {
	name  string
	token string
	want  codes.Code
}

// rejectCases are the tokens the auth-proxy must refuse. Each one but the
// foreign key is signed by the tenant's own key, and each carries the
// tenant's issuer and audience and validClaims' spark:user role unless its
// defect is one of those, so it is refused for its named defect alone.
//
// Envoy's jwt_authn answers an audience it does not accept with HTTP 403,
// which reaches a gRPC client as PermissionDenied, and every other token it
// cannot verify with 401, which reaches it as Unauthenticated. A verified
// token whose allodium_roles claim is not an array naming spark:user or
// workspace:admin exactly is refused by the auth-proxy's role check with 403,
// PermissionDenied too: no claim, an empty one, a bare string, roles that do
// not include Spark use (compute:user, compute:manager), the legacy
// workspace_admin name, and a near miss. None of these is a code Spark
// Connect sends for an unknown method, so each means the request stopped at
// the auth-proxy.
//
// The expired token expired an hour ago, not minutes: a kind node's clock can
// lag the host's after the host sleeps, and Envoy allows 60 seconds of skew
// on top, so a token only just expired could still be valid on the node.
func rejectCases(t *testing.T, tenant, foreign signingKey) []rejectCase {
	t.Helper()
	expired := validClaims
	expired.ttl = -time.Hour
	wrongIssuer := validClaims
	wrongIssuer.issuer = otherIssuer
	wrongAudience := validClaims
	wrongAudience.audience = otherAudience
	return []rejectCase{
		{name: "no token", token: "", want: codes.Unauthenticated},
		{name: "malformed", token: "not-a-jwt", want: codes.Unauthenticated},
		{name: "tampered signature", token: tamper(t, tenant.sign(t, validClaims)), want: codes.Unauthenticated},
		{name: "expired", token: tenant.sign(t, expired), want: codes.Unauthenticated},
		{name: "alg none", token: unsigned(t, validClaims), want: codes.Unauthenticated},
		{name: "wrong issuer", token: tenant.sign(t, wrongIssuer), want: codes.Unauthenticated},
		{name: "wrong audience", token: tenant.sign(t, wrongAudience), want: codes.PermissionDenied},
		{name: "foreign key", token: foreign.sign(t, validClaims), want: codes.Unauthenticated},
		{name: "no allodium_roles", token: tenant.sign(t, validClaims.withRoles(nil)), want: codes.PermissionDenied},
		{name: "compute:user only", token: tenant.sign(t, validClaims.withRoles([]string{"compute:user"})), want: codes.PermissionDenied},
		{name: "compute:manager only", token: tenant.sign(t, validClaims.withRoles([]string{"compute:manager"})), want: codes.PermissionDenied},
		{name: "legacy workspace_admin", token: tenant.sign(t, validClaims.withRoles([]string{"workspace_admin"})), want: codes.PermissionDenied},
		{name: "empty allodium_roles", token: tenant.sign(t, validClaims.withRoles([]string{})), want: codes.PermissionDenied},
		{name: "allodium_roles a string, not an array", token: tenant.sign(t, validClaims.withRoles("spark:user")), want: codes.PermissionDenied},
		{name: "near miss Spark:User", token: tenant.sign(t, validClaims.withRoles([]string{"Spark:User"})), want: codes.PermissionDenied},
		{name: "near miss spark:users", token: tenant.sign(t, validClaims.withRoles([]string{"spark:users"})), want: codes.PermissionDenied},
	}
}
