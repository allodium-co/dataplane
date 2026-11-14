package domain

import (
	"encoding/json"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// AccessToken is a verified access token: signed by the issuer, for this
// data plane, currently valid, and bound to a browser key.
type AccessToken struct {
	// Subject is the token's sub, for access logs. It may be empty.
	Subject string
	// JKT is the RFC 7638 SHA-256 thumbprint of the browser key the token is
	// bound to (cnf.jkt, RFC 9449 §6.1).
	JKT string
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
	// Confirmation is decoded loosely so a cnf without a usable jkt is
	// reported as an unbound token rather than a malformed one.
	Confirmation map[string]any `json:"cnf"`
}

// VerifyAccessToken verifies a compact JWS access token against the issuer's
// key set. The key is chosen by kid; an unknown kid fails rather than
// triggering a refetch, which is the key source's concern.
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
	return AccessToken{Subject: claims.Subject, JKT: claims.jkt(), raw: raw}, nil
}

// verifyWithKeySet tries every key carrying the token's kid; RFC 7517 allows
// a set to repeat a kid. Only the public half of a key is used, so a
// symmetric key in the set can never verify anything.
func verifyWithKeySet(jws *jose.JSONWebSignature, keys jose.JSONWebKeySet) ([]byte, error) {
	for _, k := range keys.Key(jws.Signatures[0].Header.KeyID) {
		if payload, err := jws.Verify(k.Public()); err == nil {
			return payload, nil
		}
	}
	return nil, NewError(ReasonTokenSignature, "no key in the issuer key set verifies the access token")
}

// validate checks the claims in the order a misconfiguration is most likely
// to show: wrong issuer, wrong audience, then lifetime, then binding.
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
