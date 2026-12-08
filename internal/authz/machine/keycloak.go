package machine

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/allodium-co/dataplane/internal/authz/app"
)

// The OAuth URNs of a client credentials grant authenticated by a JWT client
// assertion (RFC 7523 §2.2).
//
//nolint:gosec // G101: protocol identifiers, not credentials
const (
	grantTypeClientCredentials   = "client_credentials"
	clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

const (
	// assertionLifetime bounds how long a captured client assertion could be
	// replayed. Keycloak remembers each jti until exp, so a short lifetime
	// also keeps that cache small.
	assertionLifetime = 60 * time.Second

	// assertionIDBytes is the jti's entropy: 128 bits, so Keycloak's replay
	// check never sees an honest collision.
	assertionIDBytes = 16

	// maxResponseBytes caps a token response: a JWT access token and a few
	// fields are a few KiB.
	maxResponseBytes = 64 << 10

	// defaultHTTPTimeout is only a backstop for a client the caller did not
	// supply. The context Mint is called with carries the real deadline,
	// which the checker keeps inside Envoy's ext_authz timeout.
	defaultHTTPTimeout = 10 * time.Second
)

// errorCodePattern is the shape of an RFC 6749 §5.2 error code as Keycloak
// sends them (invalid_client, unauthorized_client, ...). Only a code of this
// shape is carried into an error, and so into logs; anything else in an
// error response is dropped.
var errorCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// KeycloakConfig configures NewKeycloakTokens.
type KeycloakConfig struct {
	// TokenEndpoint is the realm's token endpoint, an absolute http(s) URL
	// with no user info, query or fragment. It is also the client
	// assertion's audience, so it must be the URL Keycloak knows itself by.
	TokenEndpoint string
	// Key signs the client assertions; its public half must be registered
	// on every service account's client.
	Key *SigningKey
	// HTTPClient calls the token endpoint; nil means a client that uses no
	// proxy from the environment and has a backstop timeout. Either way
	// redirects are never followed.
	HTTPClient *http.Client
	// Now is the clock the assertions are stamped with; nil means time.Now.
	Now func() time.Time
}

// KeycloakTokens mints machine clients' access tokens with the client
// credentials grant, authenticating as the service account's own Keycloak
// client by private_key_jwt. Keycloak stores no secret for those clients, so
// nothing a client presents to the gateway is ever sent to Keycloak. It
// implements app.TokenSource and is safe for concurrent use.
type KeycloakTokens struct {
	endpoint string
	signer   jose.Signer
	client   *http.Client
	now      func() time.Time
}

var _ app.TokenSource = (*KeycloakTokens)(nil)

// NewKeycloakTokens returns a token source for cfg. It refuses a missing key
// and an endpoint that is not an absolute http(s) URL.
func NewKeycloakTokens(cfg KeycloakConfig) (*KeycloakTokens, error) {
	if err := validateTokenEndpoint(cfg.TokenEndpoint); err != nil {
		return nil, err
	}
	if cfg.Key == nil {
		return nil, errors.New("machine tokens: a signing key is required")
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: cfg.Key.priv, KeyID: cfg.Key.kid, Algorithm: string(jose.ES256)}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return nil, fmt.Errorf("machine tokens: client assertion signer: %w", err)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &KeycloakTokens{
		endpoint: cfg.TokenEndpoint,
		signer:   signer,
		client:   tokenHTTPClient(cfg.HTTPClient),
		now:      now,
	}, nil
}

// validateTokenEndpoint accepts an absolute http or https URL without user
// info, which the HTTP client would send as a credential, and without query
// or fragment, which have no place in the assertion's audience. The error
// does not name an endpoint that fails to parse, since it could hold a
// password, and names any other without one.
func validateTokenEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return errors.New("machine tokens: token endpoint is not a URL; it must be an absolute http(s) URL")
	}
	if !bareHTTPURL(u) {
		return fmt.Errorf("machine tokens: token endpoint %q must be an absolute http(s) URL without user info, query or fragment", u.Redacted())
	}
	return nil
}

func bareHTTPURL(u *url.URL) bool {
	return (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

// tokenHTTPClient returns a copy of c, or a default client when c is nil,
// that follows no redirect and keeps no cookies. A followed redirect would
// re-send the client assertion to wherever it points.
func tokenHTTPClient(c *http.Client) *http.Client {
	if c == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		// The token endpoint is the realm's in-cluster address; a proxy
		// from the environment would see every assertion.
		transport.Proxy = nil
		c = &http.Client{Transport: transport, Timeout: defaultHTTPTimeout}
	}
	cp := *c
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cp.Jar = nil
	return &cp
}

// Mint returns an access token for id from Keycloak. Its errors name the
// client and the HTTP status, and on a refusal Keycloak's error code; never
// a token, the assertion or a response body.
func (k *KeycloakTokens) Mint(ctx context.Context, id app.MachineIdentity) (string, error) {
	if id.ClientID == "" {
		return "", errors.New("machine tokens: identity has no client ID")
	}
	assertion, err := k.clientAssertion(id.ClientID, k.now())
	if err != nil {
		return "", fmt.Errorf("machine tokens: client %q: %w", id.ClientID, err)
	}
	resp, err := k.post(ctx, id.ClientID, assertion)
	if err != nil {
		// The *url.Error names only the endpoint; the form travels in the
		// body and is never part of it.
		return "", fmt.Errorf("machine tokens: client %q: %w", id.ClientID, err)
	}
	defer func() { _ = resp.Body.Close() }()
	token, err := tokenFromResponse(resp)
	if err != nil {
		return "", fmt.Errorf("machine tokens: client %q: %w", id.ClientID, err)
	}
	return token, nil
}

// clientAssertion is the RFC 7523 client authentication JWT: iss and sub are
// the client ID and aud is the token endpoint URL, as Keycloak requires of a
// client authenticating with a signed JWT.
func (k *KeycloakTokens) clientAssertion(clientID string, now time.Time) (string, error) {
	jti := make([]byte, assertionIDBytes)
	// crypto/rand.Read never returns an error; it crashes the program
	// rather than return short.
	_, _ = rand.Read(jti)
	claims := jwt.Claims{
		Issuer:   clientID,
		Subject:  clientID,
		Audience: jwt.Audience{k.endpoint},
		ID:       base64.RawURLEncoding.EncodeToString(jti),
		IssuedAt: jwt.NewNumericDate(now),
		Expiry:   jwt.NewNumericDate(now.Add(assertionLifetime)),
	}
	assertion, err := jwt.Signed(k.signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("sign client assertion: %w", err)
	}
	return assertion, nil
}

// post sends the client credentials grant. No scope is asked for, so the
// token carries the client's default scopes, which the control plane sets.
func (k *KeycloakTokens) post(ctx context.Context, clientID, assertion string) (*http.Response, error) {
	form := url.Values{
		"grant_type":            {grantTypeClientCredentials},
		"client_id":             {clientID},
		"client_assertion_type": {clientAssertionTypeJWTBearer},
		"client_assertion":      {assertion},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return k.client.Do(req)
}

// tokenResponse is the part of a token endpoint response Mint reads. Error
// responses (RFC 6749 §5.2) share the body; error_description is never read.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	Error       string `json:"error"`
}

// tokenFromResponse classifies Keycloak's answer. A 4xx is a refusal of the
// client, except 408 and 429, which say Keycloak is busy, not that the
// client is wrong; everything else that is not a 200 with a token is an
// outage. The body is never quoted: on a 200 it holds the token.
func tokenFromResponse(resp *http.Response) (string, error) {
	body, readErr := readBounded(resp.Body)
	switch status := resp.StatusCode; {
	case status == http.StatusOK:
		return accessToken(body, readErr)
	case isRefusal(status):
		return "", refusal(status, body)
	default:
		return "", fmt.Errorf("token endpoint answered HTTP %d", status)
	}
}

func isRefusal(status int) bool {
	return status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests
}

// readBounded reads at most maxResponseBytes of r, and refuses more.
func readBounded(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxResponseBytes+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("read token response: %w", err)
	case len(body) > maxResponseBytes:
		return nil, fmt.Errorf("token response exceeds %d bytes", maxResponseBytes)
	}
	return body, nil
}

// accessToken takes the token from a 200's body.
func accessToken(body []byte, readErr error) (string, error) {
	if readErr != nil {
		return "", fmt.Errorf("HTTP 200: %w", readErr)
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", errors.New("HTTP 200 with an undecodable body")
	}
	if tr.AccessToken == "" {
		return "", errors.New("HTTP 200 without an access_token")
	}
	return tr.AccessToken, nil
}

// refusal wraps app.ErrTokenRefused with the status and, when the body has
// one of the expected shape, Keycloak's error code. A body that could not
// be read in full is nil here and only costs the code.
func refusal(status int, body []byte) error {
	var tr tokenResponse
	if json.Unmarshal(body, &tr) != nil || !errorCodePattern.MatchString(tr.Error) {
		return fmt.Errorf("%w: HTTP %d", app.ErrTokenRefused, status)
	}
	return fmt.Errorf("%w: HTTP %d: keycloak error %s", app.ErrTokenRefused, status, tr.Error)
}
