package querylog

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	secretPasswordKey       = "password"
	generatedPasswordLength = 32
	passwordAlphabet        = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	maxSecretResponseBytes  = 1 << 20
	secretRequestTimeout    = 15 * time.Second
	managedByLabel          = "allodium-dataplane-postgres"
)

type RoleSecretsConfig struct {
	Namespace       string
	SecretNames     []string
	MirrorNamespace string
	MirrorNames     []string
}

type RoleSecretsResult struct {
	Created      int
	Kept         int
	Mirrored     int
	MirrorKept   int
	MirrorSynced int
}

type KubeClientConfig struct {
	APIServer  string
	CAFile     string
	TokenFile  string
	HTTPClient *http.Client
}

type SecretsClient struct {
	apiServer string
	tokenFile string
	client    *http.Client
}

type k8sSecret struct {
	APIVersion string            `json:"apiVersion,omitempty"`
	Kind       string            `json:"kind,omitempty"`
	Metadata   k8sSecretMetadata `json:"metadata"`
	Type       string            `json:"type,omitempty"`
	Data       map[string]string `json:"data,omitempty"`
}

type k8sSecretMetadata struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

type mirrorAction int

const (
	mirrorCreated mirrorAction = iota + 1
	mirrorKept
	mirrorSynced
)

func InClusterAPIServer(getenv func(string) string) (string, error) {
	host := strings.TrimSpace(getenv("KUBERNETES_SERVICE_HOST"))
	portStr := strings.TrimSpace(getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || portStr == "" {
		return "", errors.New("querylog: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are required")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("querylog: invalid KUBERNETES_SERVICE_PORT %q", portStr)
	}
	return "https://" + net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func NewSecretsClient(cfg KubeClientConfig) (*SecretsClient, error) {
	if err := validateAPIServerURL(cfg.APIServer); err != nil {
		return nil, err
	}
	if cfg.TokenFile == "" {
		return nil, errors.New("querylog: TokenFile is required")
	}
	client := cfg.HTTPClient
	if client == nil {
		var err error
		client, err = newKubeHTTPClient(cfg.CAFile)
		if err != nil {
			return nil, err
		}
	}
	return &SecretsClient{
		apiServer: strings.TrimSuffix(cfg.APIServer, "/"),
		tokenFile: cfg.TokenFile,
		client:    client,
	}, nil
}

func validateAPIServerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("querylog: APIServer %q must be an https URL", raw)
	}
	return nil
}

func newKubeHTTPClient(caFile string) (*http.Client, error) {
	if caFile == "" {
		return nil, errors.New("querylog: CAFile is required")
	}
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("querylog: read Kubernetes CA bundle: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("querylog: Kubernetes CA bundle contains no PEM certificate")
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

func EnsureRoleSecrets(ctx context.Context, client *SecretsClient, cfg RoleSecretsConfig) (RoleSecretsResult, error) {
	if err := cfg.validate(); err != nil {
		return RoleSecretsResult{}, err
	}
	var res RoleSecretsResult
	for _, name := range cfg.SecretNames {
		pw, created, err := ensureSourceSecret(ctx, client, cfg.Namespace, name)
		if err != nil {
			return res, err
		}
		recordSourceOutcome(&res, created)
		if cfg.MirrorNamespace == "" || !slices.Contains(cfg.MirrorNames, name) {
			continue
		}
		action, err := ensureMirrorSecret(ctx, client, cfg.MirrorNamespace, name, pw)
		if err != nil {
			return res, err
		}
		recordMirrorOutcome(&res, action)
	}
	return res, nil
}

func (c RoleSecretsConfig) validate() error {
	if strings.TrimSpace(c.Namespace) == "" {
		return errors.New("querylog: init-secrets: namespace is required")
	}
	if err := validateSecretNameList("secrets", c.SecretNames); err != nil {
		return err
	}
	return c.validateMirror()
}

func (c RoleSecretsConfig) validateMirror() error {
	if c.MirrorNamespace == "" {
		if len(c.MirrorNames) > 0 {
			return errors.New("querylog: init-secrets: mirror-namespace is required when mirror-secrets is set")
		}
		return nil
	}
	if c.MirrorNamespace == c.Namespace {
		return errors.New("querylog: init-secrets: mirror-namespace must differ from namespace")
	}
	if err := validateSecretNameList("mirror-secrets", c.MirrorNames); err != nil {
		return err
	}
	for _, name := range c.MirrorNames {
		if !slices.Contains(c.SecretNames, name) {
			return fmt.Errorf("querylog: init-secrets: mirror secret %q is not in secrets", name)
		}
	}
	return nil
}

func validateSecretNameList(label string, names []string) error {
	if len(names) == 0 {
		return fmt.Errorf("querylog: init-secrets: %s must not be empty", label)
	}
	seen := make(map[string]struct{}, len(names))
	for _, n := range names {
		if strings.TrimSpace(n) == "" {
			return fmt.Errorf("querylog: init-secrets: %s contains an empty name", label)
		}
		if _, dup := seen[n]; dup {
			return fmt.Errorf("querylog: init-secrets: %s contains duplicate name %q", label, n)
		}
		seen[n] = struct{}{}
	}
	return nil
}

func recordSourceOutcome(res *RoleSecretsResult, created bool) {
	if created {
		res.Created++
		return
	}
	res.Kept++
}

func recordMirrorOutcome(res *RoleSecretsResult, action mirrorAction) {
	switch action {
	case mirrorCreated:
		res.Mirrored++
	case mirrorKept:
		res.MirrorKept++
	case mirrorSynced:
		res.MirrorSynced++
	}
}

func ensureSourceSecret(ctx context.Context, client *SecretsClient, namespace, name string) (string, bool, error) {
	pw, found, err := client.getPassword(ctx, namespace, name)
	if err != nil {
		return "", false, err
	}
	if found {
		return pw, false, nil
	}
	return createOrLoadSourceSecret(ctx, client, namespace, name)
}

func createOrLoadSourceSecret(ctx context.Context, client *SecretsClient, namespace, name string) (string, bool, error) {
	generated, err := generatePassword(generatedPasswordLength)
	if err != nil {
		return "", false, err
	}
	created, err := client.createPasswordSecret(ctx, namespace, name, generated)
	if err != nil {
		return "", false, err
	}
	if created {
		return generated, true, nil
	}
	existing, found, err := client.getPassword(ctx, namespace, name)
	if err != nil {
		return "", false, err
	}
	if !found {
		return "", false, fmt.Errorf("querylog: secret %s/%s disappeared after conflict", namespace, name)
	}
	return existing, false, nil
}

func ensureMirrorSecret(ctx context.Context, client *SecretsClient, namespace, name, wantPassword string) (mirrorAction, error) {
	havePassword, found, err := client.getPassword(ctx, namespace, name)
	if err != nil {
		return 0, err
	}
	if !found {
		return createOrSyncMirrorSecret(ctx, client, namespace, name, wantPassword)
	}
	if havePassword == wantPassword {
		return mirrorKept, nil
	}
	if err := client.patchPasswordSecret(ctx, namespace, name, wantPassword); err != nil {
		return 0, err
	}
	return mirrorSynced, nil
}

func createOrSyncMirrorSecret(ctx context.Context, client *SecretsClient, namespace, name, wantPassword string) (mirrorAction, error) {
	created, err := client.createPasswordSecret(ctx, namespace, name, wantPassword)
	if err != nil {
		return 0, err
	}
	if created {
		return mirrorCreated, nil
	}
	havePassword, found, err := client.getPassword(ctx, namespace, name)
	if err != nil {
		return 0, err
	}
	if found && havePassword == wantPassword {
		return mirrorKept, nil
	}
	if err := client.patchPasswordSecret(ctx, namespace, name, wantPassword); err != nil {
		return 0, err
	}
	return mirrorSynced, nil
}

func generatePassword(length int) (string, error) {
	maxIdx := big.NewInt(int64(len(passwordAlphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", fmt.Errorf("querylog: generate password: %w", err)
		}
		out[i] = passwordAlphabet[n.Int64()]
	}
	return string(out), nil
}

func (c *SecretsClient) getPassword(ctx context.Context, namespace, name string) (string, bool, error) {
	endpoint := c.secretURL(namespace, name)
	resp, err := c.do(ctx, http.MethodGet, endpoint, "", nil)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return "", false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("querylog: get secret %s/%s: HTTP %d", namespace, name, resp.StatusCode)
	}
	pw, err := decodeSecretPassword(resp.Body, namespace, name)
	if err != nil {
		return "", false, err
	}
	return pw, true, nil
}

func decodeSecretPassword(r io.Reader, namespace, name string) (string, error) {
	var sec k8sSecret
	if err := json.NewDecoder(io.LimitReader(r, maxSecretResponseBytes)).Decode(&sec); err != nil {
		return "", fmt.Errorf("querylog: decode secret %s/%s: %w", namespace, name, err)
	}
	encoded := sec.Data[secretPasswordKey]
	if encoded == "" {
		return "", fmt.Errorf("querylog: secret %s/%s has no %q key", namespace, name, secretPasswordKey)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 {
		return "", fmt.Errorf("querylog: secret %s/%s has invalid %q data", namespace, name, secretPasswordKey)
	}
	return string(raw), nil
}

func (c *SecretsClient) createPasswordSecret(ctx context.Context, namespace, name, password string) (bool, error) {
	body, err := json.Marshal(k8sSecret{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata: k8sSecretMetadata{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": managedByLabel,
			},
		},
		Type: "Opaque",
		Data: map[string]string{
			secretPasswordKey: base64.StdEncoding.EncodeToString([]byte(password)),
		},
	})
	if err != nil {
		return false, fmt.Errorf("querylog: encode secret %s/%s: %w", namespace, name, err)
	}
	resp, err := c.do(ctx, http.MethodPost, c.secretsCollectionURL(namespace), "application/json", body)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusCreated, http.StatusOK:
		return true, nil
	case http.StatusConflict:
		return false, nil
	default:
		return false, fmt.Errorf("querylog: create secret %s/%s: HTTP %d", namespace, name, resp.StatusCode)
	}
}

func (c *SecretsClient) patchPasswordSecret(ctx context.Context, namespace, name, password string) error {
	payload := map[string]any{
		"data": map[string]string{
			secretPasswordKey: base64.StdEncoding.EncodeToString([]byte(password)),
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("querylog: encode secret patch %s/%s: %w", namespace, name, err)
	}
	resp, err := c.do(ctx, http.MethodPatch, c.secretURL(namespace, name), "application/strategic-merge-patch+json", body)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("querylog: patch secret %s/%s: HTTP %d", namespace, name, resp.StatusCode)
	}
	return nil
}

func (c *SecretsClient) do(ctx context.Context, method, endpoint, contentType string, body []byte) (*http.Response, error) {
	token, err := readServiceAccountToken(c.tokenFile)
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, secretRequestTimeout)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(rctx, method, endpoint, reader)
	if err != nil {
		return nil, fmt.Errorf("querylog: build Kubernetes API request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("querylog: Kubernetes API %s: %w", method, err)
	}
	return resp, nil
}

func readServiceAccountToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("querylog: read service account token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", errors.New("querylog: service account token is empty")
	}
	return token, nil
}

func (c *SecretsClient) secretsCollectionURL(namespace string) string {
	return c.apiServer + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/secrets"
}

func (c *SecretsClient) secretURL(namespace, name string) string {
	return c.secretsCollectionURL(namespace) + "/" + url.PathEscape(name)
}
