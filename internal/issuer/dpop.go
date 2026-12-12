package issuer

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/allodium-co/dataplane/internal/signing"
)

const (
	dpopProofType       = "dpop+jwt"
	maxDPoPProofBytes   = 8 << 10
	maxDPoPJTILength    = 256
	dpopThumbprintLen   = 43
	DefaultProofMaxAge  = 60 * time.Second
	DefaultProofMaxSkew = 60 * time.Second
)

var (
	ErrDPoPMissing  = errors.New("issuer: DPoP proof header is required")
	ErrDPoPInvalid  = errors.New("issuer: invalid DPoP proof")
	ErrDPoPReplayed = errors.New("issuer: DPoP proof has already been used")
	ErrDPoPBinding  = errors.New("issuer: DPoP proof key does not match binding")
)

type TokenDPoPProof struct {
	JTI      string
	JKT      string
	IssuedAt time.Time
}

func (p TokenDPoPProof) ReplayKey() string {
	sum := sha256.Sum256([]byte(p.JKT + "\x00" + p.JTI))
	return hex.EncodeToString(sum[:])
}

func (p TokenDPoPProof) OwnerHash() string {
	sum := sha256.Sum256([]byte(p.JKT))
	return hex.EncodeToString(sum[:])
}

type dpopHeader struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
}

type dpopClaims struct {
	JTI string           `json:"jti"`
	HTM string           `json:"htm"`
	HTU string           `json:"htu"`
	IAT *jwt.NumericDate `json:"iat"`
}

type dpopURLTarget struct {
	host, port, path string
}

func ExtractSingleDPoPHeader(h http.Header) (string, error) {
	vals := h.Values("DPoP")
	if len(vals) == 0 {
		return "", ErrDPoPMissing
	}
	if len(vals) > 1 {
		return "", ErrDPoPInvalid
	}
	raw := strings.TrimSpace(vals[0])
	if raw == "" || strings.Contains(raw, ",") {
		return "", ErrDPoPInvalid
	}
	return raw, nil
}

func VerifyTokenDPoPProof(raw, expectedMethod, expectedHTU string, maxAge, maxFuture time.Duration, now time.Time) (TokenDPoPProof, error) {
	if err := validateDPoPHeader(raw); err != nil {
		return TokenDPoPProof{}, err
	}
	jwk, payload, err := verifyDPoPSignature(raw)
	if err != nil {
		return TokenDPoPProof{}, err
	}
	jkt, err := jwkThumbprint(jwk)
	if err != nil {
		return TokenDPoPProof{}, err
	}
	claims, err := parseAndValidateDPoPClaims(payload, expectedMethod, expectedHTU, maxAge, maxFuture, now)
	if err != nil {
		return TokenDPoPProof{}, err
	}
	return TokenDPoPProof{JTI: claims.JTI, JKT: jkt, IssuedAt: claims.IAT.Time()}, nil
}

func validateDPoPHeader(raw string) error {
	hdr, err := decodeDPoPHeader(raw)
	if err != nil {
		return err
	}
	if hdr.Typ != dpopProofType || hdr.Alg != signing.AlgES256 {
		return ErrDPoPInvalid
	}
	return nil
}

func decodeDPoPHeader(raw string) (dpopHeader, error) {
	if raw == "" || len(raw) > maxDPoPProofBytes {
		return dpopHeader{}, ErrDPoPInvalid
	}
	seg, _, ok := strings.Cut(raw, ".")
	if !ok {
		return dpopHeader{}, ErrDPoPInvalid
	}
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return dpopHeader{}, ErrDPoPInvalid
	}
	var hdr dpopHeader
	if err := json.Unmarshal(b, &hdr); err != nil {
		return dpopHeader{}, ErrDPoPInvalid
	}
	return hdr, nil
}

func verifyDPoPSignature(raw string) (*jose.JSONWebKey, []byte, error) {
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(jws.Signatures) != 1 {
		return nil, nil, ErrDPoPInvalid
	}
	jwk := jws.Signatures[0].Header.JSONWebKey
	if jwk == nil || !jwk.IsPublic() || !jwk.Valid() {
		return nil, nil, ErrDPoPInvalid
	}
	payload, err := jws.Verify(jwk)
	if err != nil {
		return nil, nil, ErrDPoPInvalid
	}
	return jwk, payload, nil
}

func jwkThumbprint(jwk *jose.JSONWebKey) (string, error) {
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", ErrDPoPInvalid
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

func parseAndValidateDPoPClaims(payload []byte, expectedMethod, expectedHTU string, maxAge, maxFuture time.Duration, now time.Time) (dpopClaims, error) {
	var c dpopClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return dpopClaims{}, ErrDPoPInvalid
	}
	if c.JTI == "" || len(c.JTI) > maxDPoPJTILength || c.HTM != expectedMethod {
		return dpopClaims{}, ErrDPoPInvalid
	}
	if !dpopHTUMatches(c.HTU, expectedHTU) {
		return dpopClaims{}, ErrDPoPInvalid
	}
	if !dpopIATValid(c.IAT, maxAge, maxFuture, now) {
		return dpopClaims{}, ErrDPoPInvalid
	}
	return c, nil
}

func dpopIATValid(iat *jwt.NumericDate, maxAge, maxFuture time.Duration, now time.Time) bool {
	if iat == nil {
		return false
	}
	t := iat.Time()
	return !t.Before(now.Add(-maxAge)) && !t.After(now.Add(maxFuture))
}

func dpopHTUMatches(got, want string) bool {
	gotTarget, ok1 := parseHTTPSURLTarget(got)
	wantTarget, ok2 := parseHTTPSURLTarget(want)
	return ok1 && ok2 && gotTarget == wantTarget
}

func parseHTTPSURLTarget(raw string) (dpopURLTarget, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return dpopURLTarget{}, false
	}
	t := dpopURLTarget{
		host: strings.ToLower(u.Hostname()),
		port: u.Port(),
		path: u.EscapedPath(),
	}
	if t.port == "443" {
		t.port = ""
	}
	if t.path == "" {
		t.path = "/"
	}
	return t, true
}

func isValidBase64URLDigest(s string) bool {
	if len(s) != dpopThumbprintLen {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil
}
