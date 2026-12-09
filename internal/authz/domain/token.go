package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// AccessToken is a verified access token: signed by the issuer, for this
// data plane and currently valid. On the browser path it is a DPoP access
// token bound to a browser key; on the machine path an unbound token minted
// for a machine client, with JKT empty.
type AccessToken struct {
	// Subject is the token's sub, for access logs. It may be empty.
	Subject string
	// JKT is the RFC 7638 SHA-256 thumbprint of the browser key the token is
	// bound to (cnf.jkt, RFC 9449 §6.1). It is empty for a machine token.
	JKT string
	// Groups is the token's groups claim: nil when absent, a single string
	// becomes one group. The catalog maps these to principal roles; nothing
	// else in the gateway reads them.
	Groups []string
	// Roles is the token's allodium_roles claim: nil when absent. It is
	// read through HasAnyRole and the predicates built on it, never
	// compared by hand.
	Roles []string
	// PreferredUsername is the token's preferred_username claim, or empty
	// when it is absent or not a string. It names a user for people to
	// read, the name Trino's current_user shows, and decides nothing.
	PreferredUsername string
	// Kernel is whether the token was minted for a notebook kernel's client:
	// its azp starts with KernelClientIDPrefix. Such a token holds only the
	// roles the kernel client's scope lets through, expanded by Keycloak's
	// composites, so the roles it lacks say nothing about the user's.
	Kernel bool
	// Expiry is the token's exp. Only the machine token cache reads it, to
	// know how long a token it holds may still be served.
	Expiry time.Time
	// raw is the compact token, kept for the proof's ath check and for the
	// Bearer header Trino receives. Unexported so it is not logged by
	// accident when the struct is.
	raw string
}

type tokenClaims struct {
	Issuer    string           `json:"iss"`
	Subject   string           `json:"sub"`
	Audience  jwt.Audience     `json:"aud"`
	Expiry    *jwt.NumericDate `json:"exp"`
	NotBefore *jwt.NumericDate `json:"nbf"`
	// Type is the issuer's typ claim, not the JWS header typ: Keycloak puts
	// "JWT" in the header of every token it signs and tells its token kinds
	// apart only by this claim.
	Type string `json:"typ"`
	// Confirmation is decoded loosely so a cnf without a usable jkt is
	// reported as an unbound token rather than a malformed one.
	Confirmation map[string]any `json:"cnf"`
	// Groups accepts the shapes IdPs emit for a multi-valued claim.
	Groups groupsClaim `json:"groups"`
	// Roles is the data plane's own role claim, decoded strictly.
	Roles rolesClaim `json:"allodium_roles"`
	// PreferredUsername is decoded loosely: it is only a display name, so
	// one of the wrong shape is dropped rather than refusing a token that
	// is otherwise valid.
	PreferredUsername looseString `json:"preferred_username"`
	// AuthorizedParty is the client the issuer minted the token for. It
	// decides no access on the browser path, only whether the token is a
	// kernel's, so it is decoded loosely and an odd value cannot make a
	// browser token malformed.
	AuthorizedParty looseString `json:"azp"`
	// MachineMarker is set only when the marker claim is JSON true. It is
	// decoded loosely for the same reason as AuthorizedParty: the browser
	// path never reads it.
	MachineMarker looseTrue `json:"allodium_machine"`
}

// looseTrue is a claim that is true only when it is the JSON literal true;
// every other value, the string "true" included, is false and never an error.
type looseTrue bool

func (b *looseTrue) UnmarshalJSON(data []byte) error {
	var v bool
	*b = looseTrue(json.Unmarshal(data, &v) == nil && v)
	return nil
}

// looseString is a claim kept when it is a JSON string and empty otherwise.
type looseString string

func (s *looseString) UnmarshalJSON(b []byte) error {
	var v string
	if json.Unmarshal(b, &v) == nil {
		*s = looseString(v)
	}
	return nil
}

// groupsClaim is the groups claim decoded strictly: a JSON array of strings,
// or a single string, which some IdPs emit when a user has exactly one
// group. Any other shape, null included, fails decoding and so the token is
// malformed: a groups value the gateway cannot read must not be treated as
// "no groups", or a broken claim would silently strip a user's roles.
type groupsClaim []string

func (g *groupsClaim) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil && string(b) != "null" {
		*g = groupsClaim{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil || many == nil {
		return errors.New("groups claim is neither a string nor an array of strings")
	}
	*g = many
	return nil
}

// rolesClaim is the allodium_roles claim decoded strictly: only a JSON array
// of strings. Unlike groups, no IdP emits it in another shape, so a single
// string, null or any other value is a malformed token. A role claim the
// data plane cannot read is refused rather than read as "no roles", so a
// broken claim is seen at once instead of silently demoting an admin.
type rolesClaim []string

func (r *rolesClaim) UnmarshalJSON(b []byte) error {
	var many []string
	if err := json.Unmarshal(b, &many); err != nil || many == nil {
		return errors.New("allodium_roles claim is not an array of strings")
	}
	*r = many
	return nil
}

// WorkspaceAdminRole is the allodium_roles value that makes the caller an
// admin of the workspace, in the platform's area:level role names.
const WorkspaceAdminRole = "workspace:admin"

// WorkspaceAdmin reports whether the token's allodium_roles claim names
// WorkspaceAdminRole, exactly. It is the only thing that does: realm_access,
// groups and anything else a request carries never make the caller an admin.
func (t AccessToken) WorkspaceAdmin() bool {
	return t.HasAnyRole(WorkspaceAdminRole)
}

// The compute roles of allodium_roles, in the platform's area:level role
// names. Manager includes Use and Monitor; Monitor alone does not include
// Use.
const (
	// ComputeUserRole lets the caller run queries on the workspace's
	// warehouses.
	ComputeUserRole = "compute:user"
	// ComputeManagerRole lets the caller manage the workspace's compute, and
	// so also use it and monitor it.
	ComputeManagerRole = "compute:manager"
	// ComputeMonitorRole lets the caller watch every user's queries without
	// running any.
	ComputeMonitorRole = "compute:monitor"
)

// HasAnyRole reports whether the token's allodium_roles claim names at
// least one of roles, compared exactly: no case folding, no prefix match.
// realm_access, groups and anything else a request carries never grant a
// role.
func (t AccessToken) HasAnyRole(roles ...string) bool {
	return slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(t.Roles, r) })
}

// UsesCompute reports whether the token's allodium_roles claim lets the
// caller run queries on a warehouse: ComputeUserRole, ComputeManagerRole or
// WorkspaceAdminRole. It is the only thing that does: realm_access, groups
// and anything else a request carries never do.
func (t AccessToken) UsesCompute() bool {
	return t.HasAnyRole(ComputeUserRole, ComputeManagerRole, WorkspaceAdminRole)
}

// MonitorsQueries reports whether the token's allodium_roles claim lets the
// caller read every user's queries: ComputeMonitorRole, ComputeManagerRole
// or WorkspaceAdminRole. It is the only thing that does: realm_access,
// groups and anything else a request carries never do.
func (t AccessToken) MonitorsQueries() bool {
	return t.HasAnyRole(ComputeMonitorRole, ComputeManagerRole, WorkspaceAdminRole)
}

// KernelClientIDPrefix begins the ID of every workspace's notebook kernel
// client, the client a kernel's tokens are minted for. It is the agent's
// ToolKernelClientIDPrefix, spelled out here because the query log builds
// from this package and shares no package with the agent.
const KernelClientIDPrefix = "dataplane-kernel-"

// WorkspaceViewerRole is the allodium_roles value every signed-in user's
// workspace token carries: the control plane issues a data-plane token only
// to a session holding it, and every workspace role includes it. A notebook
// kernel's token can carry it too, through the composite of a compute role
// its scope lets through, so on its own it does not mark a token whose roles
// are the user's whole set.
const WorkspaceViewerRole = "workspace:viewer"

// CatalogAdminRole is the allodium_roles value that makes the caller the
// catalog's administrator, in the platform's area:level role names.
const CatalogAdminRole = "catalog:admin"

// CatalogAdmin reports whether the token's allodium_roles claim names
// CatalogAdminRole, exactly. It is the only thing that does: a group of
// that name, realm_access and anything else a request carries never make
// the caller the catalog's administrator.
func (t AccessToken) CatalogAdmin() bool {
	return t.HasAnyRole(CatalogAdminRole)
}

// noSubject stands in for the sub of a token that has none. Every such
// token is one subject to the replay quota, so leaving sub out of a token
// cannot buy a budget of its own.
const noSubject = "\x00nosub"

// SubjectHash is the hex SHA-256 of the token's sub: the subject the replay
// store counts proofs against, and the name logs give a subject without
// recording the sub itself. Tokens without a sub share one hash. It is never
// the key thumbprint: a fresh sign-in brings a fresh browser key, and would
// bring a fresh quota with it.
func (t AccessToken) SubjectHash() string {
	sub := t.Subject
	if sub == "" {
		sub = noSubject
	}
	sum := sha256.Sum256([]byte(sub))
	return hex.EncodeToString(sum[:])
}

// accessTokenType is the typ claim Keycloak gives an access token issued with
// DPoP. Its ID tokens carry "ID" and its unbound access tokens "Bearer".
const accessTokenType = "DPoP"

// ErrUnknownKeyID marks a token whose kid matches no key in the set. It is
// still denied as ReasonTokenSignature, so clients cannot tell it from a bad
// signature, but the app layer tests for it with errors.Is: an unknown kid
// usually means the issuer has rotated in a key published after the set was
// fetched, so the app asks the key source for a rate-limited refresh and
// verifies once more. A bad signature under a known kid never refreshes.
var ErrUnknownKeyID = errors.New("authz: no key in the issuer key set has the access token's kid")

// VerifyAccessToken verifies a compact JWS access token against the issuer's
// key set. The key is chosen by kid. This function never refetches: an
// unknown kid fails with an Error wrapping ErrUnknownKeyID, and retrying with
// a newer set is up to the caller.
func VerifyAccessToken(raw string, keys jose.JSONWebKeySet, cfg Config, now time.Time) (AccessToken, error) {
	claims, err := verifiedClaims(raw, keys, cfg.TokenAlgs)
	if err != nil {
		return AccessToken{}, err
	}
	if err := claims.validate(cfg, now); err != nil {
		return AccessToken{}, err
	}
	return claims.accessToken(raw), nil
}

// verifiedClaims parses raw as a compact JWS signed with one of algs,
// verifies it against keys and decodes its claims. It checks no claim: that
// is up to the policy of the path the token arrived on.
func verifiedClaims(raw string, keys jose.JSONWebKeySet, algs []string) (tokenClaims, error) {
	if raw == "" || len(raw) > maxTokenBytes {
		return tokenClaims{}, NewError(ReasonTokenMalformed, "access token is empty or too large")
	}
	jws, err := jose.ParseSignedCompact(raw, signatureAlgs(algs))
	if err != nil {
		return tokenClaims{}, NewError(ReasonTokenMalformed, "access token is not a compact JWS with an accepted algorithm")
	}
	payload, err := verifyWithKeySet(jws, keys)
	if err != nil {
		return tokenClaims{}, err
	}
	var claims tokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return tokenClaims{}, NewError(ReasonTokenMalformed, "access token claims are not valid")
	}
	return claims, nil
}

// accessToken is the AccessToken for claims that have passed a policy.
func (c tokenClaims) accessToken(raw string) AccessToken {
	t := AccessToken{
		Subject: c.Subject, JKT: c.jkt(), Groups: c.Groups, Roles: c.Roles,
		PreferredUsername: string(c.PreferredUsername), raw: raw,
		Kernel: strings.HasPrefix(string(c.AuthorizedParty), KernelClientIDPrefix),
	}
	if c.Expiry != nil {
		t.Expiry = c.Expiry.Time()
	}
	return t
}

// verifyWithKeySet tries every key carrying the token's kid; RFC 7517 allows
// a set to repeat a kid. Only the public half of a key is used, so a
// symmetric key in the set can never verify anything.
func verifyWithKeySet(jws *jose.JSONWebSignature, keys jose.JSONWebKeySet) ([]byte, error) {
	candidates := keys.Key(jws.Signatures[0].Header.KeyID)
	if len(candidates) == 0 {
		return nil, &Error{Reason: ReasonTokenSignature, detail: "no key in the issuer key set has the access token's kid", cause: ErrUnknownKeyID}
	}
	for _, k := range candidates {
		if payload, err := jws.Verify(k.Public()); err == nil {
			return payload, nil
		}
	}
	return nil, NewError(ReasonTokenSignature, "no key in the issuer key set verifies the access token")
}

// validate checks the claims in the order a misconfiguration is most likely
// to show: wrong issuer, wrong audience, wrong token type, then lifetime, then
// binding.
func (c tokenClaims) validate(cfg Config, now time.Time) error {
	if c.Issuer != cfg.Issuer {
		return NewError(ReasonTokenIssuer, "access token issuer is not the configured issuer")
	}
	// Exactly our audience and nothing else: a token that also names another
	// audience is usable there too, so the data plane would be accepting a
	// credential some other service can replay against it.
	if len(c.Audience) != 1 || c.Audience[0] != cfg.Audience {
		return NewError(ReasonTokenAudience, "access token audience is not exactly the data-plane audience")
	}
	// Only a DPoP access token: an ID token, or a plain Bearer access token,
	// issued for the same audience must be refused for what it is, not
	// passed or failed on whether it happens to carry a cnf.jkt.
	if c.Type != accessTokenType {
		return NewError(ReasonTokenType, "access token is not a DPoP access token")
	}
	if err := checkLifetime(c.Expiry, c.NotBefore, cfg.Leeway, now); err != nil {
		return err
	}
	if c.jkt() == "" {
		return NewError(ReasonTokenUnbound, "access token has no cnf.jkt key binding")
	}
	return nil
}

// checkLifetime requires exp and honours nbf when present, both with leeway.
// A token is expired at exp itself (RFC 7519 §4.1.4: "on or after").
func checkLifetime(exp, nbf *jwt.NumericDate, leeway time.Duration, now time.Time) error {
	if exp == nil {
		return NewError(ReasonTokenMalformed, "access token has no exp")
	}
	if !now.Before(exp.Time().Add(leeway)) {
		return NewError(ReasonTokenExpired, "access token has expired")
	}
	if nbf != nil && now.Add(leeway).Before(nbf.Time()) {
		return NewError(ReasonTokenNotYetValid, "access token is not yet valid")
	}
	return nil
}

func (c tokenClaims) jkt() string {
	jkt, _ := c.Confirmation["jkt"].(string)
	return jkt
}

// MachineMarkerClaim is the claim the issuer sets to JSON true on every
// token it mints for a machine client, and on no other. A machine token is
// refused without it, so a token minted for some other client of the same
// issuer and audience cannot pass as one.
const MachineMarkerClaim = "allodium_machine"

// machineTokenType is the typ claim of the unbound access token the issuer
// mints for a machine client: it holds no browser key, so it is no DPoP
// token.
const machineTokenType = "Bearer"

// MachinePolicy is the verification policy for a token minted for a machine
// client. Issuer is configuration, not a constant, so the tokens can come
// from any issuer whose keys the app layer is given.
type MachinePolicy struct {
	// Issuer is the exact iss the token must carry.
	Issuer string
	// Audience is the data-plane audience; the token must name it and only it.
	Audience string
	// TokenAlgs are the signature algorithms accepted.
	TokenAlgs []string
	// Leeway is the clock skew tolerated on exp and nbf.
	Leeway time.Duration
}

// VerifyMachineToken verifies a token the gateway minted for the machine
// client clientID, against the issuer's key set. It parses and selects keys
// exactly as VerifyAccessToken does, and like it never refetches: an
// unknown kid fails with an error wrapping ErrUnknownKeyID. Every failure is
// a machine denial whose cause names the check, so it answers like any other
// refused machine request.
//
// The token comes from the gateway's own token source, not from the client,
// so a failure here is a misprovisioned client or issuer rather than an
// attack. It is checked anyway: what it allows is a query as its subject.
func VerifyMachineToken(raw string, keys jose.JSONWebKeySet, p MachinePolicy, clientID string, now time.Time) (AccessToken, error) {
	if !isCompactJWSText(raw) {
		return AccessToken{}, MachineDenied(ReasonTokenMalformed, "machine token holds a character no compact JWS has")
	}
	claims, err := verifiedClaims(raw, keys, p.TokenAlgs)
	if err != nil {
		return AccessToken{}, asMachineDenial(err)
	}
	if err := claims.validateIssued(p, now); err != nil {
		return AccessToken{}, err
	}
	if err := claims.validateMachine(clientID); err != nil {
		return AccessToken{}, err
	}
	return claims.accessToken(raw), nil
}

// isCompactJWSText reports whether raw is only base64url and the dots
// between a compact JWS's parts. The JWS decoder skips line breaks, so a
// token with one would verify; a browser token is held to this by Precheck,
// and a minted token, which skips Precheck, must be held to it here before
// Allow writes it into the headers Trino reads.
func isCompactJWSText(raw string) bool {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."
	return strings.Trim(raw, alphabet) == ""
}

// asMachineDenial turns a token check's error into a machine denial with
// its reason as the cause, keeping what it wraps, so errors.Is still finds
// ErrUnknownKeyID.
func asMachineDenial(err error) error {
	var e *Error
	if !errors.As(err, &e) {
		return MachineDenied(ReasonTokenMalformed, "machine token failed an unknown check")
	}
	return &Error{Reason: ReasonMachineAccessDenied, code: e.Reason, detail: e.detail, cause: e.cause}
}

// validateIssued checks the claims that say who issued the token, for whom
// and for how long, in the same order and with the same audience rule as
// validate, but for an unbound Bearer token.
func (c tokenClaims) validateIssued(p MachinePolicy, now time.Time) error {
	if c.Issuer != p.Issuer {
		return MachineDenied(ReasonTokenIssuer, "machine token issuer is not the configured issuer")
	}
	if len(c.Audience) != 1 || c.Audience[0] != p.Audience {
		return MachineDenied(ReasonTokenAudience, "machine token audience is not exactly the data-plane audience")
	}
	if c.Type != machineTokenType {
		return MachineDenied(ReasonTokenType, "machine token is not a Bearer access token")
	}
	if err := checkLifetime(c.Expiry, c.NotBefore, p.Leeway, now); err != nil {
		return asMachineDenial(err)
	}
	return nil
}

// validateMachine checks that the token is one minted for clientID and
// nothing more. A key binding means the issuer took the token for a
// browser's, and a role no machine client is granted is refused by
// machineRoleDenial.
func (c tokenClaims) validateMachine(clientID string) error {
	switch {
	case c.jkt() != "":
		return MachineDenied(ReasonTokenBound, "machine token carries a cnf.jkt key binding")
	case !bool(c.MachineMarker):
		return MachineDenied(ReasonMachineMarker, "machine token lacks the machine marker claim")
	case clientID == "" || string(c.AuthorizedParty) != clientID:
		return MachineDenied(ReasonMachineAZP, "machine token was minted for another client")
	case c.Subject == "":
		return MachineDenied(ReasonTokenMalformed, "machine token has no sub")
	case c.PreferredUsername == "":
		// The warehouses run a query as the token's preferred_username and
		// refuse a token without one, so a client provisioned without it is
		// refused here, under its own cause, rather than by Trino.
		return MachineDenied(ReasonMachineUsername, "machine token has no preferred_username")
	}
	return c.accessToken("").machineRoleDenial()
}

// machineRoleDenial refuses a machine token that names a role no machine
// client is granted. The workspace admin role is refused rather than allowed
// to administer the workspace from a script. The catalog admin role is
// refused the same way: the identity sync would otherwise make the machine's
// principal catalog administrator, and Polaris would activate that for every
// statement the script runs.
func (t AccessToken) machineRoleDenial() error {
	switch {
	case t.WorkspaceAdmin():
		return MachineDenied(ReasonMachineRole, "machine token carries the workspace admin role")
	case t.CatalogAdmin():
		return MachineDenied(ReasonMachineRole, "machine token carries the catalog admin role")
	}
	return nil
}
