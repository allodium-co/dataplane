package machine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
)

const (
	serviceAccountSecretPrefix = "alm_svc_"
	serviceAccountSecretBody   = 43
	serviceAccountSecretCRC    = 6
	serviceAccountSecretLen    = len(serviceAccountSecretPrefix) + serviceAccountSecretBody + serviceAccountSecretCRC
	base62Digits               = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	maxClientIDLen             = 63
	maxResponseBytes           = 64 << 10
	defaultHTTPTimeout         = 10 * time.Second
	verifyTotalBudget          = 2 * time.Second
	verifyFirstAttemptBudget   = time.Second
)

var (
	clientIDPattern  = regexp.MustCompile(`^svc-[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	errorCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	errMalformedCred = fmt.Errorf("machine credentials malformed: %w", app.ErrCredentialRefused)
	errTokenFileRead = errors.New("read gateway service account token")
)

type IssuerConfig struct {
	TokenEndpoint string
	TokenFile     string
	HTTPClient    *http.Client
}

type IssuerTokens struct {
	endpoint    string
	tokenFile   string
	client      *http.Client
	freshClient *http.Client
}

var (
	_ app.CredentialVerifier = (*IssuerTokens)(nil)
	_ app.TokenSource        = (*IssuerTokens)(nil)
)

func NewIssuerTokens(cfg IssuerConfig) (*IssuerTokens, error) {
	if err := validateTokenEndpoint(cfg.TokenEndpoint); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.TokenFile) == "" {
		return nil, errors.New("machine tokens: service account token file is required")
	}
	client := tokenHTTPClient(cfg.HTTPClient)
	return &IssuerTokens{
		endpoint:    cfg.TokenEndpoint,
		tokenFile:   cfg.TokenFile,
		client:      client,
		freshClient: freshConnHTTPClient(client),
	}, nil
}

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

func tokenHTTPClient(c *http.Client) *http.Client {
	if c == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		c = &http.Client{Transport: transport, Timeout: defaultHTTPTimeout}
	}
	cp := *c
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cp.Jar = nil
	return &cp
}

func freshConnHTTPClient(base *http.Client) *http.Client {
	cp := *base
	if tr, ok := base.Transport.(*http.Transport); ok && tr != nil {
		fresh := tr.Clone()
		fresh.DisableKeepAlives = true
		cp.Transport = fresh
	}
	return &cp
}

func ValidServiceAccountClientID(id string) bool {
	return len(id) <= maxClientIDLen && clientIDPattern.MatchString(id)
}

func ValidServiceAccountSecret(secret string) bool {
	if len(secret) != serviceAccountSecretLen || !strings.HasPrefix(secret, serviceAccountSecretPrefix) {
		return false
	}
	for i := len(serviceAccountSecretPrefix); i < len(secret); i++ {
		if !isBase62(secret[i]) {
			return false
		}
	}
	split := len(secret) - serviceAccountSecretCRC
	return secretChecksum(secret[:split]) == secret[split:]
}

func secretChecksum(unchecked string) string {
	sum := crc32.ChecksumIEEE([]byte(unchecked))
	out := make([]byte, serviceAccountSecretCRC)
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = base62Digits[sum%62]
		sum /= 62
	}
	return string(out)
}

func isBase62(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

type issuerTokenRequest struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	VerifyOnly   bool   `json:"verify_only,omitempty"`
}

type issuerTokenResponse struct {
	AccessToken string `json:"access_token"`
	Verified    bool   `json:"verified"`
	Error       string `json:"error"`
}

func (t *IssuerTokens) Verify(ctx context.Context, c domain.ClientCredentials) (app.MachineIdentity, error) {
	secret := c.Secret()
	if !ValidServiceAccountClientID(c.ClientID) || !ValidServiceAccountSecret(secret) {
		return app.MachineIdentity{}, errMalformedCred
	}
	vctx, cancel := context.WithTimeout(ctx, verifyTotalBudget)
	defer cancel()
	status, body, readErr, err := t.postVerifyWithRetry(vctx, issuerTokenRequest{
		ClientID:     c.ClientID,
		ClientSecret: secret,
		VerifyOnly:   true,
	})
	if err != nil {
		return app.MachineIdentity{}, fmt.Errorf("machine verify: client %q: %w", c.ClientID, err)
	}
	if err := verifyFromStatusBody(status, body, readErr); err != nil {
		return app.MachineIdentity{}, fmt.Errorf("machine verify: client %q: %w", c.ClientID, err)
	}
	return app.NewMachineIdentity(c.ClientID, secret), nil
}

func (t *IssuerTokens) postVerifyWithRetry(ctx context.Context, payload issuerTokenRequest) (int, []byte, error, error) {
	status, body, readErr, err := t.verifyAttempt(ctx, t.client, verifyFirstAttemptBudget, payload, false)
	if err == nil {
		return status, body, readErr, nil
	}
	if ctx.Err() != nil || errors.Is(err, errTokenFileRead) {
		return 0, nil, nil, err
	}
	t.client.CloseIdleConnections()
	return t.verifyAttempt(ctx, t.freshClient, 0, payload, true)
}

func (t *IssuerTokens) verifyAttempt(ctx context.Context, client *http.Client, limit time.Duration, payload issuerTokenRequest, closeConn bool) (int, []byte, error, error) {
	attemptCtx := ctx
	if limit > 0 {
		var cancel context.CancelFunc
		attemptCtx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	resp, err := t.postWithClient(attemptCtx, client, payload, closeConn)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, readErr := readBounded(resp.Body)
	return resp.StatusCode, body, readErr, nil
}

func (t *IssuerTokens) Mint(ctx context.Context, id app.MachineIdentity) (string, error) {
	secret := id.Secret()
	if id.ClientID == "" || secret == "" {
		return "", errors.New("machine tokens: identity has no client ID or secret")
	}
	resp, err := t.post(ctx, issuerTokenRequest{
		ClientID:     id.ClientID,
		ClientSecret: secret,
	})
	if err != nil {
		return "", fmt.Errorf("machine tokens: client %q: %w", id.ClientID, err)
	}
	defer func() { _ = resp.Body.Close() }()
	tok, err := tokenFromResponse(resp)
	if err != nil {
		return "", fmt.Errorf("machine tokens: client %q: %w", id.ClientID, err)
	}
	return tok, nil
}

func (t *IssuerTokens) post(ctx context.Context, payload issuerTokenRequest) (*http.Response, error) {
	return t.postWithClient(ctx, t.client, payload, false)
}

func (t *IssuerTokens) postWithClient(ctx context.Context, client *http.Client, payload issuerTokenRequest, closeConn bool) (*http.Response, error) {
	saToken, err := readSAToken(t.tokenFile)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(payload) //nolint:gosec // G117: request sends service account secret to issuer
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build token request: %w", err)
	}
	req.Close = closeConn
	req.Header.Set("Authorization", "Bearer "+saToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return client.Do(req)
}

func readSAToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errTokenFileRead, err)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", fmt.Errorf("%w: file is empty", errTokenFileRead)
	}
	return tok, nil
}

func verifyFromStatusBody(status int, body []byte, readErr error) error {
	switch {
	case status == http.StatusOK:
		return verifiedOK(body, readErr)
	case isRefusal(status):
		return credentialRefusal(status, body)
	default:
		return fmt.Errorf("issuer endpoint answered HTTP %d", status)
	}
}

func verifiedOK(body []byte, readErr error) error {
	if readErr != nil {
		return fmt.Errorf("HTTP 200: %w", readErr)
	}
	var tr issuerTokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return errors.New("HTTP 200 with an undecodable body")
	}
	if !tr.Verified {
		return errors.New("HTTP 200 without verified confirmation")
	}
	return nil
}

func tokenFromResponse(resp *http.Response) (string, error) {
	body, readErr := readBounded(resp.Body)
	switch status := resp.StatusCode; {
	case status == http.StatusOK:
		return accessToken(body, readErr)
	case isRefusal(status):
		return "", tokenRefusal(status, body)
	default:
		return "", fmt.Errorf("issuer endpoint answered HTTP %d", status)
	}
}

func isRefusal(status int) bool {
	return status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests
}

func readBounded(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxResponseBytes+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("read issuer response: %w", err)
	case len(body) > maxResponseBytes:
		return nil, fmt.Errorf("issuer response exceeds %d bytes", maxResponseBytes)
	}
	return body, nil
}

func accessToken(body []byte, readErr error) (string, error) {
	if readErr != nil {
		return "", fmt.Errorf("HTTP 200: %w", readErr)
	}
	var tr issuerTokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", errors.New("HTTP 200 with an undecodable body")
	}
	if tr.AccessToken == "" {
		return "", errors.New("HTTP 200 without an access_token")
	}
	return tr.AccessToken, nil
}

func credentialRefusal(status int, body []byte) error {
	return formatRefusal(app.ErrCredentialRefused, status, body)
}

func tokenRefusal(status int, body []byte) error {
	return formatRefusal(app.ErrTokenRefused, status, body)
}

func formatRefusal(sentinel error, status int, body []byte) error {
	var tr issuerTokenResponse
	if json.Unmarshal(body, &tr) != nil || !errorCodePattern.MatchString(tr.Error) {
		return fmt.Errorf("%w: HTTP %d", sentinel, status)
	}
	return fmt.Errorf("%w: HTTP %d: issuer error %s", sentinel, status, tr.Error)
}
