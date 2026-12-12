package app

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

type MachineIdentity struct {
	ClientID string
	secret   string
}

func NewMachineIdentity(clientID, secret string) MachineIdentity {
	return MachineIdentity{ClientID: clientID, secret: secret}
}

func (m MachineIdentity) Secret() string { return m.secret }

func (m MachineIdentity) String() string { return "client " + strconv.Quote(m.ClientID) }

func (m MachineIdentity) GoString() string { return m.String() }

func (m MachineIdentity) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, m.String()) }

func (m MachineIdentity) LogValue() slog.Value { return slog.StringValue(m.ClientID) }

// CredentialVerifier checks a machine client's credentials. The checker
// asks it on every Basic request, before it looks at any cached token, so a
// credential that has been disabled, rotated or has expired is refused at
// once, even while a token minted for it is cached and even while the token
// issuer is down.
type CredentialVerifier interface {
	// Verify returns the identity for c, an error wrapping
	// ErrCredentialRefused when c is not a valid, enabled, unexpired
	// credential (unknown client and wrong secret alike), or any other error
	// when it cannot decide. Errors are logged, so they must never carry the
	// secret.
	Verify(ctx context.Context, c domain.ClientCredentials) (MachineIdentity, error)
}

// TokenSource mints the access tokens machine clients' requests are
// forwarded with. The checker caches what it mints, verifies every token
// against the machine policy before it is used, and calls it with a context
// that ends within the ext_authz timeout.
type TokenSource interface {
	// Mint returns a compact access token for id. An error wrapping
	// ErrTokenRefused means the issuer refused the identity (a 4xx such as
	// 401); any other error is an outage (5xx, timeout). Errors are logged,
	// so they must never carry a secret or a token.
	Mint(ctx context.Context, id MachineIdentity) (string, error)
}

// Errors the machine ports wrap to say no, as distinct from failing.
var (
	ErrCredentialRefused = errors.New("authz: machine credential refused")
	ErrTokenRefused      = errors.New("authz: token issuer refused the machine identity")
)

// MachineAccess configures the machine path; see EnableMachineAccess.
type MachineAccess struct {
	// WarehouseDomain is the domain the warehouse hosts wh-<id>.<domain>
	// are under: a lower-case DNS name without a port. Basic credentials are
	// taken on those hosts and no other.
	WarehouseDomain string
	// Credentials checks a client's ID and secret.
	Credentials CredentialVerifier
	// Tokens mints the token a client's requests are forwarded with.
	Tokens TokenSource
	// Issuer is the iss the minted tokens must carry; "" means the checker's
	// configured issuer. With Keys it lets the tokens come from an issuer
	// other than the one that signs browser tokens.
	Issuer string
	// Keys supplies the minted tokens' issuer keys; nil means the checker's
	// key source.
	Keys KeySource
}

type machineAccess struct {
	hosts       domain.WarehouseHosts
	credentials CredentialVerifier
	tokens      TokenSource
	keys        KeySource
	policy      domain.MachinePolicy
	// hmacKey keys the cache keys, so a cache key gives no way to test
	// guesses at a secret. It is drawn at start-up and never leaves the
	// process; each replica has its own cache.
	hmacKey []byte
	cache   *machineCache
}

// machineHMACKeyBytes is the size of the cache key's HMAC key: the size of
// SHA-256's output.
const (
	machineHMACKeyBytes     = 32
	machineVerifyRetryAfter = time.Second
)

// EnableMachineAccess makes the checker take Basic credentials from machine
// clients, such as dbt, JDBC drivers and BI tools, on warehouse hosts.
// Without it a Basic request is refused like any request that is not DPoP.
// It refuses an invalid domain or a missing port. Call it before the checker
// serves requests; it is not safe to call concurrently with Check.
func (c *Checker) EnableMachineAccess(m MachineAccess) error {
	if !isDNSName(m.WarehouseDomain) {
		return fmt.Errorf("authz checker: warehouse domain %q must be a lower-case DNS name without a port", m.WarehouseDomain)
	}
	if m.Credentials == nil || m.Tokens == nil {
		return errors.New("authz checker: machine access needs a credential verifier and a token source")
	}
	hmacKey := make([]byte, machineHMACKeyBytes)
	if _, err := rand.Read(hmacKey); err != nil {
		return fmt.Errorf("authz checker: machine cache key: %w", err)
	}
	keys := m.Keys
	if keys == nil {
		keys = c.keys
	}
	c.machine = &machineAccess{
		hosts:       domain.NewWarehouseHosts(m.WarehouseDomain),
		credentials: m.Credentials,
		tokens:      m.Tokens,
		keys:        keys,
		policy: domain.MachinePolicy{
			Issuer: cmp.Or(m.Issuer, c.cfg.Issuer), Audience: c.cfg.Audience,
			TokenAlgs: c.cfg.TokenAlgs, Leeway: c.cfg.Leeway,
		},
		hmacKey: hmacKey,
		cache:   newMachineCache(),
	}
	return nil
}

// RevokeMachineClient drops every token cached for clientID, so its next
// request mints a fresh one. A mint in flight when it is called is not
// cached either. Safe to call concurrently with Check; a no-op without
// machine access.
func (c *Checker) RevokeMachineClient(clientID string) {
	if c.machine == nil {
		return
	}
	c.machine.cache.revokeClient(clientID)
}

// checkMachine decides a Basic request. Once its token is in hand it is
// held to the same compute role as a browser's, with no allowance for being
// a machine's, and then allowed exactly as a browser request is: Trino gets
// the token as a Bearer and as the extra credential, the impersonation
// headers are stripped, and a statement submission syncs the token's
// principal first. Every refusal is the same 401, every outage the same 503;
// see domain.DenyMachine.
func (c *Checker) checkMachine(ctx context.Context, req domain.Request) domain.Decision {
	token, err := c.machineToken(ctx, req)
	if err == nil {
		err = domain.CheckComputeRole(req, token)
	}
	if err == nil {
		err = c.syncIdentity(ctx, req, token)
	}
	if err != nil {
		return domain.DenyMachine(err)
	}
	return domain.Allow(token)
}

// machineToken checks req's credential and returns the token to forward it
// with. The credential is checked on every request, before the cache, so a
// cached token never outlives the credential it was minted for.
func (c *Checker) machineToken(ctx context.Context, req domain.Request) (domain.AccessToken, error) {
	m := c.machine
	creds, err := domain.MachinePrecheck(req, m.hosts)
	if err != nil {
		return domain.AccessToken{}, err
	}
	key := domain.MachineCacheKey(m.hmacKey, creds)
	id, err := c.verifyCredential(ctx, key, creds)
	if err != nil {
		return domain.AccessToken{}, err
	}
	if e, ok := m.cache.fresh(key, c.now()); ok {
		return e.token, nil
	}
	return c.mintShared(ctx, key, id)
}

// verifyCredential asks the credential verifier about creds. A refused
// credential evicts the token cached under key, so a credential refused
// once can never be served from the cache again. An identity without a
// client ID is a verifier fault and is not trusted (fail closed).
func (c *Checker) verifyCredential(ctx context.Context, key string, creds domain.ClientCredentials) (MachineIdentity, error) {
	id, err := c.machine.credentials.Verify(ctx, creds)
	switch {
	case errors.Is(err, ErrCredentialRefused):
		c.machine.cache.evict(key)
		c.machineVerify.refused.Add(1)
		c.logLimited(ctx, slog.LevelWarn, domain.ReasonCredentialRefused, "authz: machine credential refused",
			"client_id", loggableClientID(creds.ClientID))
		return MachineIdentity{}, domain.MachineDenied(domain.ReasonCredentialRefused, "machine credential refused")
	case err == nil && id.ClientID == "":
		err = errors.New("credential verifier accepted a credential without naming its client")
	}
	if err != nil {
		c.machineVerify.unavailable.Add(1)
		c.logLimited(ctx, slog.LevelError, domain.ReasonMachineBackendUnavailable, "authz: machine credential verifier is unavailable",
			"client_id", loggableClientID(creds.ClientID), "err", err)
		return MachineIdentity{}, domain.NewRetryError(domain.ReasonMachineBackendUnavailable, "machine credential verifier is unavailable", machineVerifyRetryAfter)
	}
	c.machineVerify.ok.Add(1)
	return id, nil
}

func loggableClientID(id string) string {
	if domain.ValidServiceAccountClientID(id) {
		return id
	}
	return "<invalid>"
}
