package domain

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// proofType is the JWS typ a DPoP proof must carry (RFC 9449 §4.2), which
// keeps any other JWT signed by the browser key from passing as a proof.
const proofType = "dpop+jwt"

// Proof is a verified DPoP proof (RFC 9449 §4.3), not yet checked for replay.
type Proof struct {
	// JTI is the proof's unique identifier.
	JTI string
	// JKT is the RFC 7638 SHA-256 thumbprint of the key that signed the
	// proof; it equals the access token's cnf.jkt.
	JKT string
	// IssuedAt is the proof's iat.
	IssuedAt time.Time
}

// ReplayKey is the key the replay store remembers this proof by. jti is only
// unique per key, so the thumbprint is part of it; hashing bounds the stored
// size whatever the client sent.
func (p Proof) ReplayKey() string {
	sum := sha256.Sum256([]byte(p.JKT + "\x00" + p.JTI))
	return hex.EncodeToString(sum[:])
}

// ClaimOutcome is what the replay store found when a proof was claimed. The
// zero value is no outcome, so a claim left unset is never mistaken for a
// first use.
type ClaimOutcome int

const (
	// ClaimFirstUse is a proof not seen before: it is now recorded, and
	// counted against its subject's quota.
	ClaimFirstUse ClaimOutcome = iota + 1
	// ClaimReplayed is a proof already recorded. A replay is not counted, so
	// whoever holds a captured proof cannot spend its owner's quota with it.
	ClaimReplayed
	// ClaimOverQuota is a proof whose subject has spent its quota for the
	// window; it is not recorded.
	ClaimOverQuota
	// ClaimWarming is a proof the store cannot judge: it came back empty
	// less than a replay window ago, so a proof used before then would look
	// unused. It is not recorded.
	ClaimWarming
)

// ProofClaim is the replay store's answer to a claim.
type ProofClaim struct {
	Outcome ClaimOutcome
	// RetryAfter is when the denial ends, for ClaimOverQuota (the quota
	// window's end) and ClaimWarming (the warming window's end); 0 otherwise.
	RetryAfter time.Duration
}

type proofHeader struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
}

type proofClaims struct {
	JTI string           `json:"jti"`
	HTM string           `json:"htm"`
	HTU string           `json:"htu"`
	IAT *jwt.NumericDate `json:"iat"`
	ATH string           `json:"ath"`
}

// VerifyProof verifies the DPoP proof raw for req and binds it to token: the
// proof must be signed by the key the token's cnf.jkt names, for this exact
// method and URL, recently, and for this exact access token.
func VerifyProof(raw string, req Request, token AccessToken, cfg Config, now time.Time) (Proof, error) {
	jwk, payload, err := verifyProofSignature(raw, cfg)
	if err != nil {
		return Proof{}, err
	}
	jkt, err := thumbprint(jwk)
	if err != nil {
		return Proof{}, err
	}
	if jkt != token.JKT {
		return Proof{}, NewError(ReasonProofKeyMismatch, "proof key is not the key the access token is bound to")
	}
	var claims proofClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Proof{}, NewError(ReasonProofMalformed, "proof claims are not valid")
	}
	if err := claims.validate(req, token.raw, cfg, now); err != nil {
		return Proof{}, err
	}
	return Proof{JTI: claims.JTI, JKT: jkt, IssuedAt: claims.IAT.Time()}, nil
}

// verifyProofSignature checks the proof's JOSE header and verifies its
// signature with the public key embedded in it.
func verifyProofSignature(raw string, cfg Config) (*jose.JSONWebKey, []byte, error) {
	if err := checkProofHeader(raw, cfg); err != nil {
		return nil, nil, err
	}
	jws, err := jose.ParseSignedCompact(raw, signatureAlgs(cfg.ProofAlgs))
	if err != nil {
		// go-jose also lands here for an embedded jwk holding private or
		// symmetric key material, which RFC 7515 §4.1.3 forbids.
		return nil, nil, NewError(ReasonProofMalformed, "proof is not a compact JWS with a public jwk")
	}
	jwk := jws.Signatures[0].Header.JSONWebKey
	if jwk == nil || !jwk.IsPublic() {
		return nil, nil, NewError(ReasonProofMalformed, "proof has no public jwk header")
	}
	payload, err := jws.Verify(jwk)
	if err != nil {
		return nil, nil, NewError(ReasonProofSignature, "proof signature does not verify with its jwk")
	}
	return jwk, payload, nil
}

// checkProofHeader decodes the protected header before go-jose does, so a
// wrong typ or a disallowed alg is reported as such instead of as a generic
// parse failure. go-jose enforces the algorithm list again when it parses.
func checkProofHeader(raw string, cfg Config) error {
	if raw == "" || len(raw) > maxProofBytes {
		return NewError(ReasonProofMalformed, "proof is empty or too large")
	}
	var h proofHeader
	if err := decodeSegment(raw, &h); err != nil {
		return NewError(ReasonProofMalformed, "proof header is not valid")
	}
	if h.Typ != proofType {
		return NewError(ReasonProofTyp, "proof typ is not dpop+jwt")
	}
	if !slices.Contains(cfg.ProofAlgs, h.Alg) {
		return NewError(ReasonProofAlg, "proof alg is not accepted")
	}
	return nil
}

// decodeSegment decodes the first segment of a compact JWS into v.
func decodeSegment(raw string, v any) error {
	seg, _, _ := strings.Cut(raw, ".")
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// thumbprint is the RFC 7638 SHA-256 thumbprint of jwk, base64url without
// padding: the form cnf.jkt carries.
func thumbprint(jwk *jose.JSONWebKey) (string, error) {
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", NewError(ReasonProofMalformed, "proof jwk has no thumbprint")
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

func (c proofClaims) validate(req Request, accessToken string, cfg Config, now time.Time) error {
	if c.JTI == "" || len(c.JTI) > maxJTILength {
		return NewError(ReasonProofMalformed, "proof jti is missing or too long")
	}
	if c.HTM != req.Method {
		return NewError(ReasonProofHTM, "proof htm is not the request method")
	}
	if !htuMatches(c.HTU, req) {
		return NewError(ReasonProofHTU, "proof htu is not the request URL")
	}
	if err := checkIssuedAt(c.IAT, cfg, now); err != nil {
		return err
	}
	if c.ATH != accessTokenHash(accessToken) {
		return NewError(ReasonProofATH, "proof ath is not the hash of the access token")
	}
	return nil
}

// checkIssuedAt requires iat within [now−ProofMaxAge, now+ProofMaxFuture].
func checkIssuedAt(iat *jwt.NumericDate, cfg Config, now time.Time) error {
	if iat == nil {
		return NewError(ReasonProofIAT, "proof has no iat")
	}
	t := iat.Time()
	if t.Before(now.Add(-cfg.ProofMaxAge)) || t.After(now.Add(cfg.ProofMaxFuture)) {
		return NewError(ReasonProofIAT, "proof iat is outside the accepted window")
	}
	return nil
}

// accessTokenHash is the ath value for token: base64url, no padding, of the
// SHA-256 of its ASCII bytes (RFC 9449 §4.2).
func accessTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// target is a URL reduced to what RFC 9449 §4.3 compares for htu.
type target struct {
	host, port, path string
}

// htuMatches compares the proof's htu with the URL the request was sent to,
// https:// + Host + Path. Query and fragment are ignored on both sides; the
// scheme must be https; the host is case-insensitive; port 443 equals no
// port; the path is compared exactly.
func htuMatches(htu string, req Request) bool {
	want, ok := requestTarget(req)
	if !ok {
		return false
	}
	got, ok := htuTarget(htu)
	return ok && got == want
}

func htuTarget(htu string) (target, bool) {
	u, err := url.Parse(htu)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return target{}, false
	}
	return toTarget(u), true
}

// requestTarget rebuilds the request URL. Host and Path come from the client,
// so the parse must give back exactly the Host it was given: a Host smuggling
// a path, userinfo or query does not round-trip and is refused.
func requestTarget(req Request) (target, bool) {
	if !strings.HasPrefix(req.Path, "/") {
		return target{}, false
	}
	u, err := url.Parse("https://" + req.Host + req.Path)
	if err != nil || u.Host != req.Host || u.Host == "" {
		return target{}, false
	}
	return toTarget(u), true
}

// toTarget applies RFC 3986 §6.2.3 scheme-based normalisation for https: the
// host is lower-cased, the default port dropped and an empty path is "/".
func toTarget(u *url.URL) target {
	t := target{host: strings.ToLower(u.Hostname()), port: u.Port(), path: u.EscapedPath()}
	if t.port == "443" {
		t.port = ""
	}
	if t.path == "" {
		t.path = "/"
	}
	return t
}
