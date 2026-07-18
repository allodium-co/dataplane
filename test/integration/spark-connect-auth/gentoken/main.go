// Command gentoken mints a self-signed RS256 JWT and its matching JWKS
// document, for use ONLY by scripts/verify-spark-connect-auth.sh (which
// invokes it via `go run ./test/integration/spark-connect-auth/gentoken`)
// against a local kind cluster. It intentionally hand-builds the JWT rather than
// pulling in a JWT library: RS256 signing is just crypto/rsa.SignPKCS1v15
// over a SHA-256 digest, which the standard library already implements
// correctly — no custom cryptography, just JSON + base64url framing around
// it (RFC 7515 §3.1).
//
// This is a dev/test-only tool. It is not imported by, and does not ship
// with, any production binary.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gentoken:", err)
		os.Exit(1)
	}
}

func run() error {
	issuer := flag.String("issuer", "", "JWT `iss` claim (required)")
	audience := flag.String("audience", "", "JWT `aud` claim (required)")
	subject := flag.String("subject", "test-user", "JWT `sub` claim")
	kid := flag.String("kid", "test-key-1", "JWK `kid` embedded in both the JWT header and the JWKS key")
	ttl := flag.Duration("ttl", 5*time.Minute, "token lifetime")
	jwksOut := flag.String("jwks-out", "", "path to write the RFC 7517 JWKS document (required)")
	flag.Parse()

	if *issuer == "" {
		return fmt.Errorf("-issuer is required")
	}
	if *audience == "" {
		return fmt.Errorf("-audience is required")
	}
	if *jwksOut == "" {
		return fmt.Errorf("-jwks-out is required")
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate signing key: %w", err)
	}

	jwks, err := jwksDocument(&priv.PublicKey, *kid)
	if err != nil {
		return fmt.Errorf("render JWKS: %w", err)
	}
	if err := os.WriteFile(*jwksOut, jwks, 0o600); err != nil {
		return fmt.Errorf("write JWKS to %s: %w", *jwksOut, err)
	}

	token, err := signJWT(priv, *kid, *issuer, *audience, *subject, *ttl)
	if err != nil {
		return fmt.Errorf("sign JWT: %w", err)
	}

	fmt.Println(token)
	return nil
}

// jwksDocument renders pub as a one-key RFC 7517 JWKS document — the exact
// shape charts/spark's auth.jwt.jwksJson value expects (see
// internal/domain/identity.go's JWKSDocument, which this mirrors for tests).
func jwksDocument(pub *rsa.PublicKey, kid string) ([]byte, error) {
	jwk := map[string]string{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
	return json.MarshalIndent(map[string]any{"keys": []map[string]string{jwk}}, "", "  ")
}

// signJWT hand-builds a compact RS256 JWT (RFC 7519 + RFC 7515 §3.1):
// base64url(header) + "." + base64url(claims), signed with
// crypto/rsa.SignPKCS1v15 over the SHA-256 digest of that string.
func signJWT(priv *rsa.PrivateKey, kid, issuer, audience, subject string, ttl time.Duration) (string, error) {
	header := map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid}
	now := time.Now()
	claims := map[string]any{
		"iss": issuer,
		"aud": audience,
		"sub": subject,
		"iat": now.Unix(),
		"exp": now.Add(ttl).Unix(),
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
