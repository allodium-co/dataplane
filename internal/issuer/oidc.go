package issuer

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/allodium-co/dataplane/internal/authz/jwks"
)

const (
	upstreamHTTPTimeout   = 10 * time.Second
	upstreamMaxBodyBytes  = 1 << 20
	upstreamDiscoveryTTL  = 15 * time.Minute
	upstreamIDTokenLeeway = 30 * time.Second
	defaultUpstreamScopes = "openid profile email"
	upstreamAuthBasic     = "client_secret_basic"
	upstreamAuthPost      = "client_secret_post"
)

var (
	ErrUpstreamNonceMismatch = errors.New("issuer: upstream ID token nonce mismatch")
	ErrUpstreamTokenInvalid  = errors.New("issuer: upstream ID token verification failed")
	ErrUpstreamExchange      = errors.New("issuer: upstream token exchange failed")
	ErrUpstreamDiscovery     = errors.New("issuer: upstream OIDC discovery failed")
)

var upstreamIDTokenAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.EdDSA,
}

type IdPConfig struct {
	Issuer        string
	ClientID      string
	ClientSecret  string
	CAFile        string
	ProxyURL      string
	Preset        string
	HostedDomain  string
	SubjectClaim  string
	UsernameClaim string
	GroupsClaim   string
	Scopes        string
}

func (c IdPConfig) Enabled() bool {
	return strings.TrimSpace(c.Issuer) != ""
}

func (c IdPConfig) Validate() error {
	if !c.Enabled() {
		return nil
	}
	if err := validateHTTPSURL("ISSUER_IDP_ISSUER", c.Issuer); err != nil {
		return err
	}
	if strings.TrimSpace(c.ClientID) == "" {
		return errors.New("issuer: ISSUER_IDP_CLIENT_ID is required when ISSUER_IDP_ISSUER is set")
	}
	if strings.TrimSpace(c.ClientSecret) == "" {
		return errors.New("issuer: ISSUER_IDP_CLIENT_SECRET is required when ISSUER_IDP_ISSUER is set")
	}
	if c.ProxyURL != "" {
		if err := validateProxyURL(c.ProxyURL); err != nil {
			return err
		}
	}
	_, err := NewClaimExtractor(ClaimExtractorConfig{
		Preset:        c.Preset,
		HostedDomain:  c.HostedDomain,
		SubjectClaim:  c.SubjectClaim,
		UsernameClaim: c.UsernameClaim,
		GroupsClaim:   c.GroupsClaim,
	})
	return err
}

func validateHTTPSURL(name, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("issuer: %s must be an https:// URL", name)
	}
	return nil
}

func validateProxyURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("issuer: ISSUER_IDP_PROXY_URL must be an http:// or https:// URL")
	}
	return nil
}

type upstreamDiscoveryDoc struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

type upstreamMetadata struct {
	doc       upstreamDiscoveryDoc
	jwksSrc   *jwks.Source
	fetchedAt time.Time
}

type UpstreamOIDCClient struct {
	cfg       IdPConfig
	scopes    string
	extractor ClaimExtractor
	http      *http.Client
	now       func() time.Time

	mu   sync.Mutex
	meta *upstreamMetadata
}

func NewUpstreamOIDCClient(cfg IdPConfig, now func() time.Time) (*UpstreamOIDCClient, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	extractor, err := NewClaimExtractor(ClaimExtractorConfig{
		Preset:        cfg.Preset,
		HostedDomain:  cfg.HostedDomain,
		SubjectClaim:  cfg.SubjectClaim,
		UsernameClaim: cfg.UsernameClaim,
		GroupsClaim:   cfg.GroupsClaim,
	})
	if err != nil {
		return nil, err
	}
	httpClient, err := buildUpstreamHTTPClient(cfg.CAFile, cfg.ProxyURL)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	scopes := strings.TrimSpace(cfg.Scopes)
	if scopes == "" {
		scopes = defaultUpstreamScopes
	}
	return &UpstreamOIDCClient{
		cfg:       cfg,
		scopes:    scopes,
		extractor: extractor,
		http:      httpClient,
		now:       now,
	}, nil
}

func buildUpstreamHTTPClient(caFile, proxyURL string) (*http.Client, error) {
	caPEM, err := loadOptionalCAFile(caFile)
	if err != nil {
		return nil, err
	}
	client, err := jwks.NewHTTPClient(caPEM)
	if err != nil {
		return nil, fmt.Errorf("issuer: build upstream HTTP client: %w", err)
	}
	client.Timeout = upstreamHTTPTimeout
	client.CheckRedirect = refuseUpstreamRedirects
	if err := applyUpstreamProxy(client, proxyURL); err != nil {
		return nil, err
	}
	return client, nil
}

func refuseUpstreamRedirects(*http.Request, []*http.Request) error {
	return errors.New("issuer: upstream OIDC redirects are not allowed")
}

func loadOptionalCAFile(caFile string) ([]byte, error) {
	if strings.TrimSpace(caFile) == "" {
		return nil, nil
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("issuer: read upstream CA file: %w", err)
	}
	return caPEM, nil
}

func applyUpstreamProxy(client *http.Client, proxyURL string) error {
	trimmed := strings.TrimSpace(proxyURL)
	if trimmed == "" {
		return nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("issuer: parse proxy URL: %w", err)
	}
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.Proxy = http.ProxyURL(parsed)
	}
	return nil
}

func (c *UpstreamOIDCClient) AuthorizationURL(ctx context.Context, redirectURI, state, nonce, pkceChallenge string) (string, error) {
	meta, err := c.metadata(ctx)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(meta.doc.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("%w: invalid authorization_endpoint", ErrUpstreamDiscovery)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", c.scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", pkceChallenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (c *UpstreamOIDCClient) ExchangeAndVerify(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (UpstreamIdentity, error) {
	meta, err := c.metadata(ctx)
	if err != nil {
		return UpstreamIdentity{}, err
	}
	rawIDToken, err := c.exchangeCode(ctx, meta.doc, code, redirectURI, codeVerifier)
	if err != nil {
		return UpstreamIdentity{}, err
	}
	payload, err := c.verifyIDToken(ctx, meta.jwksSrc, rawIDToken, expectedNonce)
	if err != nil {
		return UpstreamIdentity{}, err
	}
	return c.extractor.Extract(payload)
}

func (c *UpstreamOIDCClient) metadata(ctx context.Context) (*upstreamMetadata, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.meta != nil && c.now().Sub(c.meta.fetchedAt) < upstreamDiscoveryTTL {
		return c.meta, nil
	}
	doc, err := c.fetchDiscovery(ctx)
	if err != nil {
		return nil, err
	}
	src, err := jwks.NewLive(doc.JWKSURI, c.http, c.now)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUpstreamDiscovery, err)
	}
	c.meta = &upstreamMetadata{
		doc:       doc,
		jwksSrc:   src,
		fetchedAt: c.now(),
	}
	return c.meta, nil
}

func (c *UpstreamOIDCClient) fetchDiscovery(ctx context.Context) (upstreamDiscoveryDoc, error) {
	discURL := strings.TrimRight(c.cfg.Issuer, "/") + PathDiscovery
	//nolint:gosec // G704: upstream OIDC issuer URL comes from operator config
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, http.NoBody)
	if err != nil {
		return upstreamDiscoveryDoc{}, fmt.Errorf("%w: %w", ErrUpstreamDiscovery, err)
	}
	req.Header.Set("Accept", "application/json")
	body, err := c.doJSONRequest(req, ErrUpstreamDiscovery)
	if err != nil {
		return upstreamDiscoveryDoc{}, err
	}
	var doc upstreamDiscoveryDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return upstreamDiscoveryDoc{}, fmt.Errorf("%w: decode discovery: %w", ErrUpstreamDiscovery, err)
	}
	if err := c.validateDiscovery(doc); err != nil {
		return upstreamDiscoveryDoc{}, err
	}
	return doc, nil
}

func (c *UpstreamOIDCClient) validateDiscovery(doc upstreamDiscoveryDoc) error {
	if doc.Issuer != c.cfg.Issuer {
		return fmt.Errorf("%w: issuer mismatch", ErrUpstreamDiscovery)
	}
	for _, pair := range []struct{ name, val string }{
		{"authorization_endpoint", doc.AuthorizationEndpoint},
		{"token_endpoint", doc.TokenEndpoint},
		{"jwks_uri", doc.JWKSURI},
	} {
		if err := validateHTTPSURL(pair.name, pair.val); err != nil {
			return fmt.Errorf("%w: %w", ErrUpstreamDiscovery, err)
		}
	}
	return nil
}

func (c *UpstreamOIDCClient) exchangeCode(ctx context.Context, doc upstreamDiscoveryDoc, code, redirectURI, codeVerifier string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", codeVerifier)
	usePostAuth := preferClientSecretPost(doc.TokenEndpointAuthMethodsSupported)
	if usePostAuth {
		form.Set("client_id", c.cfg.ClientID)
		form.Set("client_secret", c.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUpstreamExchange, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if !usePostAuth {
		req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.ClientSecret))
	}
	body, err := c.doJSONRequest(req, ErrUpstreamExchange)
	if err != nil {
		return "", err
	}
	var resp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || strings.TrimSpace(resp.IDToken) == "" {
		return "", fmt.Errorf("%w: missing id_token", ErrUpstreamExchange)
	}
	return resp.IDToken, nil
}

func preferClientSecretPost(methods []string) bool {
	if len(methods) == 0 {
		return false
	}
	return !slices.Contains(methods, upstreamAuthBasic) && slices.Contains(methods, upstreamAuthPost)
}

func (c *UpstreamOIDCClient) doJSONRequest(req *http.Request, sentinel error) ([]byte, error) {
	//nolint:gosec // G704: request target is validated upstream OIDC endpoint
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", sentinel, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, upstreamMaxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read body: %w", sentinel, err)
	}
	if len(body) > upstreamMaxBodyBytes {
		return nil, fmt.Errorf("%w: response too large", sentinel)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP %d", sentinel, resp.StatusCode)
	}
	return body, nil
}

func (c *UpstreamOIDCClient) verifyIDToken(ctx context.Context, src *jwks.Source, raw, expectedNonce string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(raw, upstreamIDTokenAlgs)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, fmt.Errorf("%w: malformed compact JWS", ErrUpstreamTokenInvalid)
	}
	payload, err := verifyWithLiveJWKS(ctx, src, jws)
	if err != nil {
		return nil, err
	}
	if err := c.validateIDTokenCoreClaims(payload, expectedNonce); err != nil {
		return nil, err
	}
	return payload, nil
}

func verifyWithLiveJWKS(ctx context.Context, src *jwks.Source, jws *jose.JSONWebSignature) ([]byte, error) {
	set, err := src.KeySet(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: fetch upstream JWKS: %w", ErrUpstreamTokenInvalid, err)
	}
	payload, foundKID, err := verifyJWSAgainstSet(jws, set)
	if err == nil {
		return payload, nil
	}
	if foundKID {
		return nil, err
	}
	refreshed, rErr := src.RefreshKeySet(ctx)
	if rErr != nil {
		return nil, err
	}
	payload, _, err = verifyJWSAgainstSet(jws, refreshed)
	return payload, err
}

func verifyJWSAgainstSet(jws *jose.JSONWebSignature, set jose.JSONWebKeySet) (payload []byte, foundKID bool, err error) {
	kid := jws.Signatures[0].Header.KeyID
	candidates := set.Key(kid)
	if len(candidates) == 0 && kid == "" {
		candidates = set.Keys
	}
	if len(candidates) == 0 {
		return nil, false, fmt.Errorf("%w: unknown key id", ErrUpstreamTokenInvalid)
	}
	for _, k := range candidates {
		if b, vErr := jws.Verify(k.Public()); vErr == nil {
			return b, true, nil
		}
	}
	return nil, true, fmt.Errorf("%w: signature verification failed", ErrUpstreamTokenInvalid)
}

type idTokenCoreClaims struct {
	Issuer    string           `json:"iss"`
	Audience  jwt.Audience     `json:"aud"`
	AZP       string           `json:"azp"`
	Expiry    *jwt.NumericDate `json:"exp"`
	NotBefore *jwt.NumericDate `json:"nbf"`
	Nonce     string           `json:"nonce"`
}

func (c *UpstreamOIDCClient) validateIDTokenCoreClaims(payload []byte, expectedNonce string) error {
	var core idTokenCoreClaims
	if err := json.Unmarshal(payload, &core); err != nil {
		return fmt.Errorf("%w: decode claims: %w", ErrUpstreamTokenInvalid, err)
	}
	if err := c.validateIDTokenIssAudTime(core); err != nil {
		return err
	}
	if expectedNonce == "" || subtle.ConstantTimeCompare([]byte(core.Nonce), []byte(expectedNonce)) != 1 {
		return ErrUpstreamNonceMismatch
	}
	return nil
}

func (c *UpstreamOIDCClient) validateIDTokenIssAudTime(core idTokenCoreClaims) error {
	if core.Issuer != c.cfg.Issuer {
		return fmt.Errorf("%w: issuer mismatch", ErrUpstreamTokenInvalid)
	}
	if !c.validAudience(core.Audience, core.AZP) {
		return fmt.Errorf("%w: audience mismatch", ErrUpstreamTokenInvalid)
	}
	if !validTokenWindow(core.Expiry, core.NotBefore, c.now()) {
		return fmt.Errorf("%w: token expired or not yet valid", ErrUpstreamTokenInvalid)
	}
	return nil
}

func (c *UpstreamOIDCClient) validAudience(aud jwt.Audience, azp string) bool {
	if !slices.Contains(aud, c.cfg.ClientID) {
		return false
	}
	if len(aud) > 1 && azp != c.cfg.ClientID {
		return false
	}
	return true
}

func validTokenWindow(exp, nbf *jwt.NumericDate, now time.Time) bool {
	if exp == nil || !now.Before(exp.Time().Add(upstreamIDTokenLeeway)) {
		return false
	}
	if nbf != nil && now.Add(upstreamIDTokenLeeway).Before(nbf.Time()) {
		return false
	}
	return true
}
