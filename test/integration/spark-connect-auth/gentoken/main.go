// Command gentoken mints a self-signed RS256 JWT and its matching JWKS
// document, for use ONLY by scripts/verify-spark-connect-auth.sh (which
// invokes it via `go run ./test/integration/spark-connect-auth/gentoken`)
// against a local kind cluster. It intentionally hand-builds the JWT rather than
// pulling in a JWT library: RS256 signing is just crypto/rsa.SignPKCS1v15
// over a SHA-256 digest, which the standard library already implements
// correctly — no custom cryptography, just JSON + base64url framing around
// it (RFC 7515 §3.1).
//
// Beyond minting a valid token, gentoken can also produce three forgery
// shapes for negative test coverage against Envoy's jwt_authn filter
// (al-5om.21):
//
//   - -tamper-signature: sign normally, then flip a bit in the signature so
//     the token is structurally valid (decodable header/claims) but the
//     signature no longer verifies.
//   - -alg-none: set the header's "alg" to "none" and emit an empty
//     signature segment (RFC 7515 §6 permits this when alg is "none") — the
//     classic algorithm-confusion / alg:none forgery.
//   - -ttl with a negative duration: mints a token with a normal, valid
//     signature but an already-expired "exp" claim.
//
// -priv-key-out / -priv-key-in let a caller mint the real token and a
// forged variant (e.g. expired) from the SAME signing key, so the forged
// token's only defect is the one under test, not an incidental key
// mismatch.
//
// This is a dev/test-only tool. It is not imported by, and does not ship
// with, any production binary.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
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
	ttl := flag.Duration("ttl", 5*time.Minute, "token lifetime (pass a negative duration, e.g. -5m, to mint an already-expired token)")
	jwksOut := flag.String("jwks-out", "", "path to write the RFC 7517 JWKS document (required)")
	privKeyOut := flag.String("priv-key-out", "", "path to write the generated RSA private key as PEM (optional; lets a later invocation reuse it via -priv-key-in)")
	privKeyIn := flag.String("priv-key-in", "", "path to an existing PEM RSA private key to sign with, instead of generating a new one (pairs with an earlier -priv-key-out so a forged token shares its key with the real one)")
	tamperSignature := flag.Bool("tamper-signature", false, "sign normally, then flip a bit in the signature -- produces a structurally valid JWT with a WRONG signature (forgery test coverage)")
	algNone := flag.Bool("alg-none", false, "set the JWT header's alg to \"none\" and emit an empty signature segment -- simulates an alg:none / algorithm-confusion forgery attempt")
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
	if *tamperSignature && *algNone {
		return fmt.Errorf("-tamper-signature and -alg-none are mutually exclusive")
	}

	priv, err := loadOrGenerateKey(*privKeyIn)
	if err != nil {
		return err
	}
	if *privKeyOut != "" {
		if err := writeKeyPEM(priv, *privKeyOut); err != nil {
			return fmt.Errorf("write private key to %s: %w", *privKeyOut, err)
		}
	}

	jwks, err := jwksDocument(&priv.PublicKey, *kid)
	if err != nil {
		return fmt.Errorf("render JWKS: %w", err)
	}
	if err := os.WriteFile(*jwksOut, jwks, 0o600); err != nil {
		return fmt.Errorf("write JWKS to %s: %w", *jwksOut, err)
	}

	token, err := signJWT(priv, *kid, *issuer, *audience, *subject, *ttl, *algNone)
	if err != nil {
		return fmt.Errorf("sign JWT: %w", err)
	}

	if *tamperSignature {
		token, err = tamperTokenSignature(token)
		if err != nil {
			return fmt.Errorf("tamper signature: %w", err)
		}
	}

	fmt.Println(token)
	return nil
}

// loadOrGenerateKey returns the RSA private key at path (PEM-encoded PKCS#1,
// as written by writeKeyPEM), or generates a fresh 2048-bit key if path is
// empty. Loading an existing key lets a forged token (expired, tampered)
// share the same signing key as an earlier real token, so the deployed JWKS
// still matches it and the forged token's only defect is the one under
// test.
func loadOrGenerateKey(path string) (*rsa.PrivateKey, error) {
	if path == "" {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("generate signing key: %w", err)
		}
		return priv, nil
	}

	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", path, err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse RSA private key from %s: %w", path, err)
	}
	return priv, nil
}

// writeKeyPEM writes priv as PEM-encoded PKCS#1 to path, for a later
// gentoken invocation to load back via -priv-key-in.
func writeKeyPEM(priv *rsa.PrivateKey, path string) error {
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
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

// signJWT hand-builds a compact JWT (RFC 7519 + RFC 7515 §3.1):
// base64url(header) + "." + base64url(claims), signed with
// crypto/rsa.SignPKCS1v15 over the SHA-256 digest of that string.
//
// If algNone is true, the header's "alg" is set to "none" and no signature
// is computed at all -- RFC 7515 §6 permits an empty third segment for
// alg:none, and this is the classic algorithm-confusion forgery: a
// structurally valid, decodable token that asserts it needs no signature
// verification. A correctly configured verifier (Envoy's jwt_authn here)
// must still reject it, since "none" isn't in the set of algorithms its
// JWKS implies (RS256).
func signJWT(priv *rsa.PrivateKey, kid, issuer, audience, subject string, ttl time.Duration, algNone bool) (string, error) {
	alg := "RS256"
	if algNone {
		alg = "none"
	}
	header := map[string]string{"alg": alg, "typ": "JWT", "kid": kid}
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

	if algNone {
		return signingInput + ".", nil
	}

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// tamperTokenSignature flips a bit in the signature segment of a
// structurally valid compact JWT (RFC 7515 §3.1: header.claims.signature),
// producing a token whose header and claims still decode fine but whose
// signature no longer verifies against any key -- forged-signature test
// coverage, independent of which key actually signed it originally.
func tamperTokenSignature(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("expected a 3-part compact JWT, got %d part(s)", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("decode signature segment: %w", err)
	}
	if len(sig) == 0 {
		return "", fmt.Errorf("signature segment is empty, nothing to tamper")
	}

	tampered := slices.Clone(sig)
	tampered[len(tampered)-1] ^= 0xFF
	parts[2] = base64.RawURLEncoding.EncodeToString(tampered)
	return strings.Join(parts, "."), nil
}
