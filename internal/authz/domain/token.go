package domain

import (
	"encoding/json"
	"errors"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// AccessToken is a verified access token: signed by the issuer, for this
// data plane, a DPoP access token, currently valid, and bound to a browser
// key.
type AccessToken struct {
	// Subject is the token's sub, for access logs. It may be empty.
	Subject string
	// JKT is the RFC 7638 SHA-256 thumbprint of the browser key the token is
	// bound to (cnf.jkt, RFC 9449 §6.1).
	JKT string
	// Groups is the token's groups claim: nil when absent, a single string
	// becomes one group. The catalog maps these to principal roles; nothing
	// else in the gateway reads them.
	Groups []string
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
	if raw == "" || len(raw) > maxTokenBytes {
		return AccessToken{}, NewError(ReasonTokenMalformed, "access token is empty or too large")
	}
	jws, err := jose.ParseSignedCompact(raw, signatureAlgs(cfg.TokenAlgs))
	if err != nil {
		return AccessToken{}, NewError(ReasonTokenMalformed, "access token is not a compact JWS with an accepted algorithm")
	}
	payload, err := verifyWithKeySet(jws, keys)
	if err != nil {
		return AccessToken{}, err
	}
	var claims tokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return AccessToken{}, NewError(ReasonTokenMalformed, "access token claims are not valid")
	}
	if err := claims.validate(cfg, now); err != nil {
		return AccessToken{}, err
	}
	return AccessToken{Subject: claims.Subject, JKT: claims.jkt(), Groups: claims.Groups, raw: raw}, nil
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
