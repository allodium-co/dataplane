package initsecrets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	maxResponseBytes = 1 << 20
	requestTimeout   = 15 * time.Second
)

type KubeClientConfig struct {
	APIServer  string
	CAFile     string
	TokenFile  string
	HTTPClient *http.Client
}

type Client struct {
	apiServer string
	tokenFile string
	client    *http.Client
}

type Secret struct {
	APIVersion string            `json:"apiVersion,omitempty"`
	Kind       string            `json:"kind,omitempty"`
	Metadata   SecretMetadata    `json:"metadata"`
	Type       string            `json:"type,omitempty"`
	Data       map[string]string `json:"data,omitempty"`
}

type SecretMetadata struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

func InClusterAPIServer(getenv func(string) string) (string, error) {
	host := strings.TrimSpace(getenv("KUBERNETES_SERVICE_HOST"))
	portStr := strings.TrimSpace(getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || portStr == "" {
		return "", errors.New("initsecrets: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are required")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("initsecrets: invalid KUBERNETES_SERVICE_PORT %q", portStr)
	}
	return "https://" + net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func NewClient(cfg KubeClientConfig) (*Client, error) {
	if err := validateAPIServerURL(cfg.APIServer); err != nil {
		return nil, err
	}
	if cfg.TokenFile == "" {
		return nil, errors.New("initsecrets: TokenFile is required")
	}
	client := cfg.HTTPClient
	if client == nil {
		var err error
		client, err = newHTTPClient(cfg.CAFile)
		if err != nil {
			return nil, err
		}
	}
	return &Client{
		apiServer: strings.TrimSuffix(cfg.APIServer, "/"),
		tokenFile: cfg.TokenFile,
		client:    client,
	}, nil
}

func validateAPIServerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("initsecrets: APIServer %q must be an https URL", raw)
	}
	return nil
}

func newHTTPClient(caFile string) (*http.Client, error) {
	if caFile == "" {
		return nil, errors.New("initsecrets: CAFile is required")
	}
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("initsecrets: read Kubernetes CA bundle: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("initsecrets: Kubernetes CA bundle contains no PEM certificate")
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				MinVersion: tls.VersionTLS12,
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func (c *Client) GetSecret(ctx context.Context, namespace, name string) (*Secret, bool, error) {
	status, data, err := c.do(ctx, http.MethodGet, c.secretURL(namespace, name), "", nil)
	if err != nil {
		return nil, false, err
	}
	if status == http.StatusNotFound {
		return nil, false, nil
	}
	if status != http.StatusOK {
		return nil, false, fmt.Errorf("initsecrets: get secret %s/%s: HTTP %d", namespace, name, status)
	}
	var sec Secret
	if err := json.Unmarshal(data, &sec); err != nil {
		return nil, false, fmt.Errorf("initsecrets: decode secret %s/%s: %w", namespace, name, err)
	}
	return &sec, true, nil
}

func (c *Client) CreateSecret(ctx context.Context, sec Secret) (bool, error) {
	sec.APIVersion = "v1"
	sec.Kind = "Secret"
	body, err := json.Marshal(sec)
	if err != nil {
		return false, fmt.Errorf("initsecrets: encode secret %s/%s: %w", sec.Metadata.Namespace, sec.Metadata.Name, err)
	}
	status, _, err := c.do(ctx, http.MethodPost, c.secretsCollectionURL(sec.Metadata.Namespace), "application/json", body)
	if err != nil {
		return false, err
	}
	switch status {
	case http.StatusCreated, http.StatusOK:
		return true, nil
	case http.StatusConflict:
		return false, nil
	default:
		return false, fmt.Errorf("initsecrets: create secret %s/%s: HTTP %d", sec.Metadata.Namespace, sec.Metadata.Name, status)
	}
}

func (c *Client) PatchSecret(ctx context.Context, namespace, name string, payload map[string]any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("initsecrets: encode secret patch %s/%s: %w", namespace, name, err)
	}
	status, _, err := c.do(ctx, http.MethodPatch, c.secretURL(namespace, name), "application/strategic-merge-patch+json", body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("initsecrets: patch secret %s/%s: HTTP %d", namespace, name, status)
	}
	return nil
}

func (c *Client) PatchDeploymentAnnotations(ctx context.Context, namespace, name string, annotations map[string]string) (bool, error) {
	payload := map[string]any{
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": annotations,
				},
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Errorf("initsecrets: encode deployment patch %s/%s: %w", namespace, name, err)
	}
	status, _, err := c.do(ctx, http.MethodPatch, c.deploymentURL(namespace, name), "application/strategic-merge-patch+json", body)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		return false, nil
	}
	if status != http.StatusOK {
		return false, fmt.Errorf("initsecrets: patch deployment %s/%s: HTTP %d", namespace, name, status)
	}
	return true, nil
}

func (c *Client) do(ctx context.Context, method, endpoint, contentType string, body []byte) (int, []byte, error) {
	token, err := readToken(c.tokenFile)
	if err != nil {
		return 0, nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := buildRequest(rctx, method, endpoint, token, contentType, body)
	if err != nil {
		return 0, nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("initsecrets: Kubernetes API %s: %w", method, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("initsecrets: read Kubernetes API %s response: %w", method, err)
	}
	return resp.StatusCode, respBody, nil
}

func buildRequest(ctx context.Context, method, endpoint, token, contentType string, body []byte) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, fmt.Errorf("initsecrets: build Kubernetes API request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, nil
}

func readToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("initsecrets: read service account token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", errors.New("initsecrets: service account token is empty")
	}
	return token, nil
}

func (c *Client) secretsCollectionURL(namespace string) string {
	return c.apiServer + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/secrets"
}

func (c *Client) secretURL(namespace, name string) string {
	return c.secretsCollectionURL(namespace) + "/" + url.PathEscape(name)
}

func (c *Client) deploymentURL(namespace, name string) string {
	return c.apiServer + "/apis/apps/v1/namespaces/" + url.PathEscape(namespace) + "/deployments/" + url.PathEscape(name)
}
