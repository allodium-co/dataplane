package domain

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Defaults for a Config field left at its zero value.
const (
	// DefaultProofMaxAge is how old a proof's iat may be. A browser mints a
	// fresh proof per request, so a minute covers slow networks without
	// letting a captured proof live long.
	DefaultProofMaxAge = 60 * time.Second
	// DefaultProofMaxFuture is how far ahead of our clock a proof's iat may
	// be. Browser clocks are not NTP-disciplined; a minute of skew is common.
	DefaultProofMaxFuture = 60 * time.Second
	// DefaultLeeway is the clock skew tolerated on the token's exp and nbf.
	// The issuer's clock is a server clock, so this is small.
	DefaultLeeway = 10 * time.Second
	// DefaultProofsPerSubject is how many proofs one subject may spend in a
	// replay window (ReplayTTL, two minutes by default), 25 a second
	// sustained. A browser mints one proof per request, and a workspace
	// paging through results or polling a few warehouses sends a handful a
	// second, so a person never meets it. Each spent proof is a key the
	// replay store keeps for the window, so a subject at the limit holds a
	// few thousand keys, well under a megabyte, and filling the store takes
	// dozens of subjects rather than one token holder with a loop.
	DefaultProofsPerSubject = 3000
)

// Size caps, enforced before any parsing so a hostile header cannot make the
// gateway decode megabytes. Real tokens are a few KiB; proofs well under one.
const (
	maxTokenBytes = 16 << 10
	maxProofBytes = 8 << 10
	// maxJTILength bounds the proof identifier; the replay key is a hash of
	// it, so this only rejects absurd input early.
	maxJTILength = 256
)

// defaultTokenAlgs are the issuer signing algorithms accepted when none are
// configured: what customer IdPs commonly sign with.
func defaultTokenAlgs() []string { return []string{"RS256", "PS256", "ES256"} }

// defaultProofAlgs is ES256 only: it is what WebCrypto can generate as a
// non-extractable key in every browser.
func defaultProofAlgs() []string { return []string{"ES256"} }

// asymmetricAlgs are the algorithms either list may name. HMAC algorithms and
// "none" are absent on purpose: with a public key set, accepting HS* lets a
// caller sign with the public key as the secret, and "none" signs nothing.
var asymmetricAlgs = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"EdDSA": true,
}

// Config is the gateway's verification policy for one data plane.
type Config struct {
	// Issuer is the exact iss the access token must carry.
	Issuer string
	// Audience is the data-plane audience; the token must name it and only it.
	Audience string
	// AllowedOrigin is the exact workspace origin, e.g.
	// https://acme.app.allodium.io.
	AllowedOrigin string
	// TokenAlgs are the access token signature algorithms accepted.
	TokenAlgs []string
	// ProofAlgs are the DPoP proof signature algorithms accepted.
	ProofAlgs []string
	// ProofMaxAge is how old a proof's iat may be.
	ProofMaxAge time.Duration
	// ProofMaxFuture is how far in the future a proof's iat may be.
	ProofMaxFuture time.Duration
	// Leeway is the clock skew tolerated on the token's exp and nbf.
	Leeway time.Duration
	// ProofsPerSubject is how many proofs one subject (the token's sub) may
	// spend per replay window; a proof beyond it is refused until the
	// window ends. Replays do not count.
	ProofsPerSubject int
}

// WithDefaults returns c with every zero-valued optional field set to its
// default. The algorithm lists are copied so later changes to the caller's
// slices cannot alter the policy.
func (c Config) WithDefaults() Config {
	c.TokenAlgs = cloneOr(c.TokenAlgs, defaultTokenAlgs)
	c.ProofAlgs = cloneOr(c.ProofAlgs, defaultProofAlgs)
	c.ProofMaxAge = durationOr(c.ProofMaxAge, DefaultProofMaxAge)
	c.ProofMaxFuture = durationOr(c.ProofMaxFuture, DefaultProofMaxFuture)
	c.Leeway = durationOr(c.Leeway, DefaultLeeway)
	if c.ProofsPerSubject == 0 {
		c.ProofsPerSubject = DefaultProofsPerSubject
	}
	return c
}

func cloneOr(algs []string, def func() []string) []string {
	if len(algs) == 0 {
		return def()
	}
	return slices.Clone(algs)
}

func durationOr(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}

// Validate rejects a policy that would let forged or misdirected requests
// through: it must name the issuer, the audience and the workspace origin,
// and accept only asymmetric signature algorithms. Call it on the result of
// WithDefaults.
func (c Config) Validate() error {
	return errors.Join(
		required("issuer", c.Issuer),
		required("audience", c.Audience),
		validateOrigin(c.AllowedOrigin),
		validateAlgs("token", c.TokenAlgs),
		validateAlgs("proof", c.ProofAlgs),
		validateDurations(c),
		validateProofsPerSubject(c.ProofsPerSubject),
	)
}

func required(name, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("authz config: %s is required", name)
	}
	return nil
}

// originHostPattern is a DNS name with an optional port: the only host an
// allowed origin may name. The origin is written into a tool host's
// Content-Security-Policy and page as it is, so a character a URL parser
// tolerates in a host, such as ';' or a quote, must not get that far.
var originHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)

// validateOrigin requires a serialised origin, scheme://host[:port] in lower
// case with nothing after it. Origin is compared byte for byte, so a trailing
// slash or a capital letter here would deny every browser request.
func validateOrigin(origin string) error {
	if origin == "" {
		return errors.New("authz config: allowed origin is required")
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || !originHostPattern.MatchString(u.Host) ||
		origin != strings.ToLower(u.Scheme+"://"+u.Host) {
		return fmt.Errorf("authz config: allowed origin %q must be scheme://host[:port] in lower case", origin)
	}
	return nil
}

func validateAlgs(name string, algs []string) error {
	if len(algs) == 0 {
		return fmt.Errorf("authz config: %s algorithms are required", name)
	}
	for _, a := range algs {
		if !asymmetricAlgs[a] {
			return fmt.Errorf("authz config: %s algorithm %q is not an accepted asymmetric algorithm", name, a)
		}
	}
	return nil
}

func validateDurations(c Config) error {
	if c.ProofMaxAge < 0 || c.ProofMaxFuture < 0 || c.Leeway < 0 {
		return errors.New("authz config: proof max age, proof max future and leeway must not be negative")
	}
	return nil
}

// validateProofsPerSubject requires a quota of at least one proof: zero
// would refuse every request, and a negative number is a typo.
func validateProofsPerSubject(n int) error {
	if n < 1 {
		return fmt.Errorf("authz config: proofs per subject must be at least 1, got %d", n)
	}
	return nil
}

// ReplayTTL is how long a proof's replay key must be remembered. A proof is
// accepted while now is in [iat−ProofMaxFuture, iat+ProofMaxAge], a window of
// ProofMaxAge+ProofMaxFuture, so after that long from its first use it can
// no longer pass the iat check and the key can be forgotten. It is also the
// window ProofsPerSubject counts over, so a subject's quota bounds the proof
// keys it holds in the store at any time.
func ReplayTTL(cfg Config) time.Duration {
	return cfg.ProofMaxAge + cfg.ProofMaxFuture
}

func signatureAlgs(algs []string) []jose.SignatureAlgorithm {
	out := make([]jose.SignatureAlgorithm, len(algs))
	for i, a := range algs {
		out[i] = jose.SignatureAlgorithm(a)
	}
	return out
}
