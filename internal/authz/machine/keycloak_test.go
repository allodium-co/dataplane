package machine_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/machine"
)

const (
	kcClientID = "svc-dbt"
	// kcToken stands in for the access token Keycloak issues.
	kcToken = "eyJhbGciOiJSUzI1NiJ9.eyJhenAiOiJzdmMtZGJ0In0.dG9rZW4tc2lnbmF0dXJl" //nolint:gosec // G101: fixture, not a credential
)

var kcNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

// kcKeycloak is a token endpoint that records each request and answers
// with the status and body of the moment.
type kcKeycloak struct {
	srv *httptest.Server

	mu       sync.Mutex
	status   int
	body     string
	requests []kcRequest
}

type kcRequest struct {
	method, contentType, accept string
	form                        url.Values
}

func newKCKeycloak(t *testing.T, status int, body string) *kcKeycloak {
	t.Helper()
	kc := &kcKeycloak{status: status, body: body}
	kc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		kc.mu.Lock()
		kc.requests = append(kc.requests, kcRequest{
			method: r.Method, contentType: r.Header.Get("Content-Type"), accept: r.Header.Get("Accept"), form: r.PostForm,
		})
		status, body := kc.status, kc.body
		kc.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(kc.srv.Close)
	return kc
}

func (kc *kcKeycloak) endpoint() string {
	return kc.srv.URL + "/realms/acme/protocol/openid-connect/token"
}

func (kc *kcKeycloak) recorded() []kcRequest {
	kc.mu.Lock()
	defer kc.mu.Unlock()
	return slices.Clone(kc.requests)
}

func kcKey(t *testing.T) *machine.SigningKey {
	t.Helper()
	return skLoad(t, skWrite(t, skSEC1(t, skGenerate(t, elliptic.P256()))))
}

func kcTokens(t *testing.T, endpoint string, key *machine.SigningKey, client *http.Client) *machine.KeycloakTokens {
	t.Helper()
	tokens, err := machine.NewKeycloakTokens(machine.KeycloakConfig{
		TokenEndpoint: endpoint, Key: key, HTTPClient: client, Now: func() time.Time { return kcNow },
	})
	if err != nil {
		t.Fatalf("NewKeycloakTokens: %v", err)
	}
	return tokens
}

func kcMint(ctx context.Context, tokens *machine.KeycloakTokens) (string, error) {
	return tokens.Mint(ctx, app.MachineIdentity{ClientID: kcClientID})
}

// kcPublicKey is the public key Keycloak would take from the JWKS the
// control plane registered.
func kcPublicKey(t *testing.T, key *machine.SigningKey) *ecdsa.PublicKey {
	t.Helper()
	jwk := key.JWKS().Keys[0]
	x, errX := base64.RawURLEncoding.DecodeString(jwk.X)
	y, errY := base64.RawURLEncoding.DecodeString(jwk.Y)
	if errX != nil || errY != nil {
		t.Fatalf("decode JWK coordinates: %v %v", errX, errY)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		t.Fatalf("JWKS public key: %v", err)
	}
	return pub
}

// A service account's client authenticates with nothing but an assertion
// signed by the gateway's key, which Keycloak checks against the registered
// JWKS: a client credentials grant, private_key_jwt, no scope.
func TestKeycloakTokensMintsWithAClientAssertion(t *testing.T) {
	kc := newKCKeycloak(t, http.StatusOK, `{"access_token":"`+kcToken+`","token_type":"Bearer","expires_in":300}`)
	key := kcKey(t)
	tokens := kcTokens(t, kc.endpoint(), key, nil)

	for range 2 {
		got, err := kcMint(t.Context(), tokens)
		if err != nil {
			t.Fatalf("Mint: %v", err)
		}
		if got != kcToken {
			t.Fatalf("Mint = %q, want Keycloak's access token", got)
		}
	}

	reqs := kc.recorded()
	if len(reqs) != 2 {
		t.Fatalf("Keycloak saw %d requests, want 2", len(reqs))
	}
	var jtis []string
	for _, r := range reqs {
		kcCheckRequest(t, r)
		claims := kcCheckAssertion(t, r.form.Get("client_assertion"), key, kc.endpoint())
		jtis = append(jtis, claims.ID)
	}
	if jtis[0] == jtis[1] {
		t.Fatalf("two mints reused the jti %q; Keycloak would refuse the second as a replay", jtis[0])
	}
}

func kcCheckRequest(t *testing.T, r kcRequest) {
	t.Helper()
	if r.method != http.MethodPost || r.contentType != "application/x-www-form-urlencoded" || r.accept != "application/json" {
		t.Errorf("request is %s, Content-Type %q, Accept %q; want a form POST accepting JSON", r.method, r.contentType, r.accept)
	}
	var keys []string
	for k, vs := range r.form {
		keys = append(keys, k)
		if len(vs) != 1 {
			t.Errorf("form field %s sent %d times", k, len(vs))
		}
	}
	slices.Sort(keys)
	if want := []string{"client_assertion", "client_assertion_type", "client_id", "grant_type"}; !slices.Equal(keys, want) {
		t.Errorf("form fields = %v, want exactly %v", keys, want)
	}
	if got := r.form.Get("grant_type"); got != "client_credentials" {
		t.Errorf("grant_type = %q", got)
	}
	if got := r.form.Get("client_id"); got != kcClientID {
		t.Errorf("client_id = %q, want %q", got, kcClientID)
	}
	if got := r.form.Get("client_assertion_type"); got != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Errorf("client_assertion_type = %q", got)
	}
}

// kcCheckAssertion verifies the assertion as Keycloak does, with the public
// key from the JWKS, and returns its claims.
func kcCheckAssertion(t *testing.T, assertion string, key *machine.SigningKey, endpoint string) jwt.Claims {
	t.Helper()
	tok, err := jwt.ParseSigned(assertion, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse assertion: %v", err)
	}
	h := tok.Headers[0]
	if h.KeyID != key.KeyID() || h.Algorithm != string(jose.ES256) || h.ExtraHeaders[jose.HeaderType] != "JWT" {
		t.Errorf("assertion header kid %q alg %q typ %v; want kid %q, ES256, JWT", h.KeyID, h.Algorithm, h.ExtraHeaders[jose.HeaderType], key.KeyID())
	}
	var claims jwt.Claims
	if err := tok.Claims(kcPublicKey(t, key), &claims); err != nil {
		t.Fatalf("assertion does not verify with the JWKS key: %v", err)
	}
	if claims.Issuer != kcClientID || claims.Subject != kcClientID {
		t.Errorf("iss %q sub %q, want both %q", claims.Issuer, claims.Subject, kcClientID)
	}
	if !slices.Equal([]string(claims.Audience), []string{endpoint}) {
		t.Errorf("aud = %v, want exactly the token endpoint %q", claims.Audience, endpoint)
	}
	if claims.IssuedAt == nil || claims.Expiry == nil || !claims.IssuedAt.Time().Equal(kcNow) ||
		claims.Expiry.Time().Sub(claims.IssuedAt.Time()) != 60*time.Second {
		t.Errorf("iat %v exp %v, want iat now and a 60 s lifetime", claims.IssuedAt, claims.Expiry)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(claims.ID); err != nil || len(raw) < 16 {
		t.Errorf("jti %q is not 16+ random bytes, base64url", claims.ID)
	}
	return claims
}

// Keycloak's answer decides between a refusal, which the checker answers
// with a 401 and does not count as an outage, and an outage, which is a 503
// and trips the breaker. Neither error may carry the token, the assertion
// or the body.
func TestKeycloakTokensClassifiesAnswers(t *testing.T) {
	const secret = "SECRET-DESCRIPTION-91c2"
	cases := []struct {
		name     string
		status   int
		body     string
		refused  bool
		wantText string
	}{
		{"400 invalid_client", http.StatusBadRequest, `{"error":"invalid_client","error_description":"` + secret + `"}`, true, "keycloak error invalid_client"},
		{"401 unauthorized_client", http.StatusUnauthorized, `{"error":"unauthorized_client","error_description":"` + secret + `"}`, true, "HTTP 401"},
		{"401 without a body", http.StatusUnauthorized, "", true, "HTTP 401"},
		{"400 with an odd error code", http.StatusBadRequest, `{"error":"` + kcToken + `"}`, true, "HTTP 400"},
		{"403 HTML", http.StatusForbidden, "<html>" + secret + "</html>", true, "HTTP 403"},
		{"429", http.StatusTooManyRequests, `{"error":"` + secret + `"}`, false, "HTTP 429"},
		{"408", http.StatusRequestTimeout, "", false, "HTTP 408"},
		{"500", http.StatusInternalServerError, secret, false, "HTTP 500"},
		{"502", http.StatusBadGateway, secret, false, "HTTP 502"},
		{"503", http.StatusServiceUnavailable, secret, false, "HTTP 503"},
		{"200 without access_token", http.StatusOK, `{"token_type":"Bearer","error":"` + secret + `"}`, false, "without an access_token"},
		{"200 undecodable", http.StatusOK, `{"access_token":"` + kcToken + `",` + secret, false, "undecodable"},
		{"200 oversize", http.StatusOK, `{"access_token":"` + kcToken + `","pad":"` + strings.Repeat("A", 64<<10) + `"}`, false, "exceeds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kc := newKCKeycloak(t, tc.status, tc.body)
			got, err := kcMint(t.Context(), kcTokens(t, kc.endpoint(), kcKey(t), nil))
			if err == nil {
				t.Fatalf("Mint = %q, want an error", got)
			}
			if errors.Is(err, app.ErrTokenRefused) != tc.refused {
				t.Fatalf("Mint error %q: refused = %v, want %v", err, !tc.refused, tc.refused)
			}
			if !strings.Contains(err.Error(), tc.wantText) || !strings.Contains(err.Error(), kcClientID) {
				t.Errorf("Mint error %q does not say %q and name the client", err, tc.wantText)
			}
			kcAssertNoSecrets(t, err, kc, secret)
		})
	}
}

// kcAssertNoSecrets fails if err carries the token, the assertion sent, or
// the marker planted in the body.
func kcAssertNoSecrets(t *testing.T, err error, kc *kcKeycloak, marker string) {
	t.Helper()
	msg := err.Error()
	secrets := []string{kcToken, marker}
	for _, r := range kc.recorded() {
		secrets = append(secrets, r.form.Get("client_assertion"))
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(msg, s) {
			t.Fatalf("error %q carries a secret", msg)
		}
	}
}

// A redirect is never followed, whether the client is the default one or the
// caller's own: following it would send the assertion wherever it points.
func TestKeycloakTokensDoesNotFollowRedirects(t *testing.T) {
	elsewhere := newKCKeycloak(t, http.StatusOK, `{"access_token":"`+kcToken+`"}`)
	for name, client := range map[string]*http.Client{"default client": nil, "caller's client": {}} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, elsewhere.endpoint(), http.StatusTemporaryRedirect)
			}))
			t.Cleanup(srv.Close)
			_, err := kcMint(t.Context(), kcTokens(t, srv.URL+"/token", kcKey(t), client))
			if err == nil || errors.Is(err, app.ErrTokenRefused) {
				t.Fatalf("Mint error = %v, want an outage", err)
			}
			if n := len(elsewhere.recorded()); n != 0 {
				t.Fatalf("the redirect was followed: its target saw %d requests", n)
			}
		})
	}
}

func TestKeycloakTokensDeadlineIsAnOutage(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := kcMint(ctx, kcTokens(t, srv.URL+"/token", kcKey(t), nil))
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, app.ErrTokenRefused) {
		t.Fatalf("Mint error = %v, want a deadline outage", err)
	}
}

func TestKeycloakTokensUnreachableIsAnOutage(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	endpoint := srv.URL + "/token"
	srv.Close()
	_, err := kcMint(t.Context(), kcTokens(t, endpoint, kcKey(t), nil))
	if err == nil || errors.Is(err, app.ErrTokenRefused) {
		t.Fatalf("Mint error = %v, want an outage", err)
	}
}

// A body cut short is not a token, and costs a refusal only its error code.
func TestKeycloakTokensTruncatedBody(t *testing.T) {
	for status, refused := range map[int]bool{http.StatusOK: false, http.StatusUnauthorized: true} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "4096")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"access_token":"`+kcToken)
			}))
			t.Cleanup(srv.Close)
			_, err := kcMint(t.Context(), kcTokens(t, srv.URL+"/token", kcKey(t), nil))
			if err == nil || errors.Is(err, app.ErrTokenRefused) != refused {
				t.Fatalf("Mint error = %v, want refused = %v", err, refused)
			}
			if strings.Contains(err.Error(), kcToken) {
				t.Fatalf("error %q carries the token", err)
			}
		})
	}
}

func TestKeycloakTokensRefusesAnIdentityWithoutAClientID(t *testing.T) {
	kc := newKCKeycloak(t, http.StatusOK, `{"access_token":"`+kcToken+`"}`)
	_, err := kcTokens(t, kc.endpoint(), kcKey(t), nil).Mint(t.Context(), app.MachineIdentity{})
	if err == nil {
		t.Fatal("Mint accepted an identity without a client ID")
	}
	if n := len(kc.recorded()); n != 0 {
		t.Fatalf("Keycloak saw %d requests for an identity without a client ID", n)
	}
}

// With no clock configured the assertion is stamped with the time of the
// mint, so a real Keycloak accepts it.
func TestKeycloakTokensDefaultClock(t *testing.T) {
	kc := newKCKeycloak(t, http.StatusOK, `{"access_token":"`+kcToken+`"}`)
	key := kcKey(t)
	tokens, err := machine.NewKeycloakTokens(machine.KeycloakConfig{TokenEndpoint: kc.endpoint(), Key: key})
	if err != nil {
		t.Fatalf("NewKeycloakTokens: %v", err)
	}
	before := time.Now().Truncate(time.Second)
	if _, err := kcMint(t.Context(), tokens); err != nil {
		t.Fatalf("Mint: %v", err)
	}
	tok, err := jwt.ParseSigned(kc.recorded()[0].form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse assertion: %v", err)
	}
	var claims jwt.Claims
	if err := tok.Claims(kcPublicKey(t, key), &claims); err != nil {
		t.Fatalf("verify assertion: %v", err)
	}
	if iat := claims.IssuedAt.Time(); iat.Before(before) || iat.After(time.Now()) {
		t.Fatalf("iat %v is not the time of the mint", iat)
	}
}

func TestNewKeycloakTokensRefusesBadConfig(t *testing.T) {
	key := kcKey(t)
	cases := []struct {
		name     string
		endpoint string
		key      *machine.SigningKey
	}{
		{"relative endpoint", "/realms/acme/protocol/openid-connect/token", key},
		{"other scheme", "ftp://keycloak/token", key},
		{"no host", "https:///token", key},
		{"user info", "https://admin:hunter2@keycloak/token", key},
		{"query", "https://keycloak/token?x=1", key},
		{"empty query", "https://keycloak/token?", key},
		{"fragment", "https://keycloak/token#f", key},
		{"unparsable", "https://hunter2@[::1/token", key},
		{"empty", "", key},
		{"no key", "https://keycloak/token", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := machine.NewKeycloakTokens(machine.KeycloakConfig{TokenEndpoint: tc.endpoint, Key: tc.key})
			if err == nil {
				t.Fatal("NewKeycloakTokens accepted it")
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("error %q carries the endpoint's password", err)
			}
		})
	}
}
