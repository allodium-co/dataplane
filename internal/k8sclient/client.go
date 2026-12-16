// Package k8sclient provides a minimal in-cluster Kubernetes HTTP API client.
// It reads the service account token and CA bundle from the standard mount paths.
package k8sclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// serviceAccountTokenPath and serviceAccountCAPath are the standard in-cluster
// service account mount paths. Pulled into consts so newFromFiles can be
// exercised against temp files in tests while New() keeps reading the real
// mount.
const (
	serviceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // G101: a mount path, not a credential value
	serviceAccountCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

type WatchEvent struct {
	Type   string          `json:"type"`
	Object json.RawMessage `json:"object"`
}

type Client struct {
	baseURL     string
	token       string
	httpClient  *http.Client
	watchClient *http.Client // no timeout — used for long-lived watch streams
}

// New creates a Client from in-cluster service account credentials.
// Returns an error when running outside a cluster.
func New() (*Client, error) {
	return newFromFiles("https://kubernetes.default.svc", serviceAccountTokenPath, serviceAccountCAPath)
}

func NewFromFiles(baseURL, tokenPath, caPath string) (*Client, error) {
	return newFromFiles(baseURL, tokenPath, caPath)
}

// newFromFiles builds a Client from a base URL and the on-disk token/CA
// paths. New() calls this with the real in-cluster mount paths; tests call it
// with temp files so the service-account-reading behaviour stays covered
// without touching the filesystem layout a production pod sees.
func newFromFiles(baseURL, tokenPath, caPath string) (*Client, error) {
	tokenBytes, err := os.ReadFile(tokenPath)
	if err != nil {
		return nil, fmt.Errorf("read service account token: %w", err)
	}
	caBytes, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caBytes)

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	return &Client{
		baseURL: baseURL,
		token:   strings.TrimSpace(string(tokenBytes)),
		httpClient: &http.Client{
			Timeout:   15 * time.Second,
			Transport: transport,
		},
		watchClient: &http.Client{
			Transport: transport, // no Timeout — watch streams run until ctx cancel
		},
	}, nil
}

// NewWithBaseURL builds a Client against an arbitrary base URL and HTTP
// client. Intended for tests in other packages (an httptest.Server backing a
// SpecStore) and non-default API servers — production code uses New().
// The watch client shares httpClient's Transport but always has Timeout
// zeroed, matching New()'s long-lived-watch behaviour regardless of what the
// caller's client was configured with.
func NewWithBaseURL(baseURL, token string, httpClient *http.Client) *Client {
	watchClient := *httpClient
	watchClient.Timeout = 0
	return &Client{
		baseURL:     baseURL,
		token:       token,
		httpClient:  httpClient,
		watchClient: &watchClient,
	}
}

func (c *Client) setAuth(req *http.Request) {
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
}

func (c *Client) Get(ctx context.Context, path string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, 0, err
	}
	c.setAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return body, resp.StatusCode, err
}

func (c *Client) GetResponseDate(ctx context.Context, path string) (time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return time.Time{}, err
	}
	c.setAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return parseResponseDate(resp, path)
}

func parseResponseDate(resp *http.Response, path string) (time.Time, error) {
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return time.Time{}, fmt.Errorf("GET %s returned %d", path, resp.StatusCode)
	}
	raw := resp.Header.Get("Date")
	if raw == "" {
		return time.Time{}, fmt.Errorf("GET %s: response missing Date header", path)
	}
	parsed, err := http.ParseTime(raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("GET %s: parse Date header %q: %w", path, raw, err)
	}
	return parsed.UTC(), nil
}

func (c *Client) Post(ctx context.Context, path string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	c.setAuth(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

func (c *Client) Put(ctx context.Context, path string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	c.setAuth(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func (c *Client) send(ctx context.Context, method, path, contentType string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	c.setAuth(req)
	req.Header.Set("Content-Type", contentType)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	return raw, resp.StatusCode, err
}

func (c *Client) PostWithResponse(ctx context.Context, path string, body []byte) ([]byte, int, error) {
	return c.send(ctx, http.MethodPost, path, "application/json", body)
}

func (c *Client) PutWithResponse(ctx context.Context, path string, body []byte) ([]byte, int, error) {
	return c.send(ctx, http.MethodPut, path, "application/json", body)
}

type ApplyOptions struct {
	FieldManager string
	Force        bool
}

func (c *Client) ServerSideApply(ctx context.Context, path string, body []byte, opts ApplyOptions) ([]byte, int, error) {
	query := url.Values{}
	query.Set("fieldManager", opts.FieldManager)
	query.Set("force", strconv.FormatBool(opts.Force))
	return c.send(ctx, http.MethodPatch, path+"?"+query.Encode(), "application/apply-patch+yaml", body)
}

func (c *Client) JSONPatch(ctx context.Context, path string, body []byte, fieldManager string) ([]byte, int, error) {
	return c.sendJSONPatch(ctx, path, body, url.Values{"fieldManager": {fieldManager}})
}

func (c *Client) JSONPatchDryRun(ctx context.Context, path string, body []byte, fieldManager string) ([]byte, int, error) {
	return c.sendJSONPatch(ctx, path, body, url.Values{"dryRun": {"All"}, "fieldManager": {fieldManager}})
}

func (c *Client) sendJSONPatch(ctx context.Context, path string, body []byte, query url.Values) ([]byte, int, error) {
	return c.send(ctx, http.MethodPatch, path+"?"+query.Encode(), "application/json-patch+json", body)
}

type DeleteOptions struct {
	PropagationPolicy string
	UID               string
}

func (o DeleteOptions) body() ([]byte, error) {
	doc := map[string]any{"apiVersion": "v1", "kind": "DeleteOptions"}
	if o.PropagationPolicy != "" {
		doc["propagationPolicy"] = o.PropagationPolicy
	}
	if o.UID != "" {
		doc["preconditions"] = map[string]string{"uid": o.UID}
	}
	return json.Marshal(doc)
}

func (c *Client) DeleteWithOptions(ctx context.Context, path string, opts DeleteOptions) ([]byte, int, error) {
	body, err := opts.body()
	if err != nil {
		return nil, 0, err
	}
	return c.send(ctx, http.MethodDelete, path, "application/json", body)
}

func (c *Client) Delete(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	c.setAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted &&
		resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("DELETE %s returned %d", path, resp.StatusCode)
	}
	return nil
}

func (c *Client) Patch(ctx context.Context, path string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.setAuth(req)
	req.Header.Set("Content-Type", "application/merge-patch+json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("PATCH %s returned %d", path, resp.StatusCode)
	}
	return nil
}

// watchURL appends the watch=1 query parameter to path, using "&" when path
// already carries a query string and "?" otherwise. Split out of Watch so
// the branch doesn't add to Watch's own cyclomatic complexity.
func watchURL(base, path string) string {
	url := base + path
	if strings.Contains(url, "?") {
		return url + "&watch=1"
	}
	return url + "?watch=1"
}

// Watch opens a long-running watch stream on path and calls handler for each event.
// Blocks until ctx is cancelled, the stream closes, or handler returns an error.
func (c *Client) Watch(ctx context.Context, path string, handler func(WatchEvent) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, watchURL(c.baseURL, path), nil)
	if err != nil {
		return err
	}
	c.setAuth(req)
	req.Header.Set("Accept", "application/json")

	resp, err := c.watchClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("watch %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(b)))
	}

	dec := json.NewDecoder(resp.Body)
	for {
		var evt WatchEvent
		if err := dec.Decode(&evt); err != nil {
			return err
		}
		if err := handler(evt); err != nil {
			return err
		}
	}
}
