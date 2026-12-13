package issuer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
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
	defaultServiceAccountsSecretName = "issuer-service-accounts"
	serviceAccountsSecretDataKey     = "accounts.json"
	bootstrapSecretPrefix            = "issuer-sa-secret-"
	managedByIssuerLabel             = "allodium-dataplane-issuer"
	maxKubeResponseBytes             = 1 << 20
	kubeRequestTimeout               = 15 * time.Second
	defaultKubeAPICAFile             = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	//nolint:gosec // G101: standard Kubernetes mount path, not a credential
	defaultKubeAPITokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
)

type DesiredServiceAccount struct {
	Enabled   bool   `json:"enabled"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type ServiceAccountInitConfig struct {
	Namespace  string
	SecretName string
	Desired    map[string]DesiredServiceAccount
}

type ServiceAccountInitResult struct {
	Created int
	Kept    int
	Removed int
}

type KubeSecretsConfig struct {
	APIServer  string
	CAFile     string
	TokenFile  string
	HTTPClient *http.Client
}

type KubeSecretsClient struct {
	apiServer string
	tokenFile string
	client    *http.Client
}

type k8sSecretObject struct {
	APIVersion string            `json:"apiVersion,omitempty"`
	Kind       string            `json:"kind,omitempty"`
	Metadata   k8sSecretMetadata `json:"metadata"`
	Type       string            `json:"type,omitempty"`
	Data       map[string]string `json:"data,omitempty"`
}

type k8sSecretMetadata struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace,omitempty"`
	ResourceVersion string            `json:"resourceVersion,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
}

var (
	ErrSecretNotFound = errors.New("issuer: secret not found")
	ErrSecretConflict = errors.New("issuer: secret conflict")
)

type SecretRecord struct {
	Name            string
	Namespace       string
	ResourceVersion string
	Type            string
	Labels          map[string]string
	Annotations     map[string]string
	Data            map[string][]byte
}

func BootstrapSecretName(clientID string) string {
	return bootstrapSecretPrefix + clientID
}

func inClusterAPIServer(getenv func(string) string) (string, error) {
	host := strings.TrimSpace(getenv("KUBERNETES_SERVICE_HOST"))
	portStr := strings.TrimSpace(getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || portStr == "" {
		return "", errors.New("issuer: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are required")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("issuer: invalid KUBERNETES_SERVICE_PORT %q", portStr)
	}
	return "https://" + net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func NewKubeSecretsClient(cfg KubeSecretsConfig) (*KubeSecretsClient, error) {
	u, err := url.Parse(cfg.APIServer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("issuer: APIServer %q must be an https URL", cfg.APIServer)
	}
	if cfg.TokenFile == "" {
		return nil, errors.New("issuer: TokenFile is required")
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient, err = newKubeHTTPClient(cfg.CAFile)
		if err != nil {
			return nil, err
		}
	}
	return &KubeSecretsClient{
		apiServer: strings.TrimSuffix(cfg.APIServer, "/"),
		tokenFile: cfg.TokenFile,
		client:    httpClient,
	}, nil
}

func newKubeHTTPClient(caFile string) (*http.Client, error) {
	if caFile == "" {
		return nil, errors.New("issuer: CAFile is required")
	}
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("issuer: read Kubernetes CA bundle: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("issuer: Kubernetes CA bundle contains no PEM certificate")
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

func EnsureServiceAccountSecrets(ctx context.Context, client *KubeSecretsClient, cfg ServiceAccountInitConfig) (ServiceAccountInitResult, error) {
	if err := cfg.validate(); err != nil {
		return ServiceAccountInitResult{}, err
	}
	existing, found, err := client.getAccountsFile(ctx, cfg.Namespace, cfg.SecretName)
	if err != nil {
		return ServiceAccountInitResult{}, err
	}
	next, res, err := reconcileServiceAccounts(ctx, client, cfg, existing)
	if err != nil {
		return res, err
	}
	if err := persistAccountsSecret(ctx, client, cfg.Namespace, cfg.SecretName, next, found); err != nil {
		return res, err
	}
	return res, nil
}

func (c ServiceAccountInitConfig) validate() error {
	if strings.TrimSpace(c.Namespace) == "" {
		return errors.New("issuer: init-service-accounts: namespace is required")
	}
	if strings.TrimSpace(c.SecretName) == "" {
		return errors.New("issuer: init-service-accounts: secret name is required")
	}
	for clientID, spec := range c.Desired {
		if !ValidServiceAccountClientID(clientID) {
			return fmt.Errorf("issuer: init-service-accounts: invalid client id %q", clientID)
		}
		if _, err := parseOptionalRFC3339(spec.ExpiresAt); err != nil {
			return fmt.Errorf("issuer: init-service-accounts: %s expires_at: %w", clientID, err)
		}
	}
	return nil
}

func reconcileServiceAccounts(
	ctx context.Context,
	client *KubeSecretsClient,
	cfg ServiceAccountInitConfig,
	existing ServiceAccountsFile,
) (ServiceAccountsFile, ServiceAccountInitResult, error) {
	next := ServiceAccountsFile{Accounts: make(map[string]StoredServiceAccount, len(cfg.Desired))}
	var res ServiceAccountInitResult
	ids := sortedDesiredIDs(cfg.Desired)
	for _, id := range ids {
		spec := cfg.Desired[id]
		entry, created, err := reconcileOneAccount(ctx, client, cfg.Namespace, id, spec, existing.Accounts[id])
		if err != nil {
			return ServiceAccountsFile{}, res, err
		}
		next.Accounts[id] = entry
		if created {
			res.Created++
		} else {
			res.Kept++
		}
	}
	for id := range existing.Accounts {
		if _, ok := cfg.Desired[id]; !ok {
			res.Removed++
		}
	}
	return next, res, nil
}

func sortedDesiredIDs(m map[string]DesiredServiceAccount) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func reconcileOneAccount(
	ctx context.Context,
	client *KubeSecretsClient,
	namespace, clientID string,
	spec DesiredServiceAccount,
	prev StoredServiceAccount,
) (StoredServiceAccount, bool, error) {
	if hasValidSecretHashes(prev.Secrets) {
		return StoredServiceAccount{
			Enabled:   spec.Enabled,
			ExpiresAt: strings.TrimSpace(spec.ExpiresAt),
			Secrets:   prev.Secrets,
		}, false, nil
	}
	plain, err := NewServiceAccountSecret()
	if err != nil {
		return StoredServiceAccount{}, false, err
	}
	hashed, err := HashServiceAccountSecret(plain)
	if err != nil {
		return StoredServiceAccount{}, false, err
	}
	if err := client.createBootstrapSecret(ctx, namespace, clientID, plain); err != nil {
		return StoredServiceAccount{}, false, err
	}
	return StoredServiceAccount{
		Enabled:   spec.Enabled,
		ExpiresAt: strings.TrimSpace(spec.ExpiresAt),
		Secrets:   []ServiceAccountSecretHash{hashed},
	}, true, nil
}

func hasValidSecretHashes(secrets []ServiceAccountSecretHash) bool {
	if len(secrets) == 0 || len(secrets) > maxServiceAccountSecrets {
		return false
	}
	for _, s := range secrets {
		if s.validate() != nil {
			return false
		}
	}
	return true
}

func persistAccountsSecret(
	ctx context.Context,
	client *KubeSecretsClient,
	namespace, secretName string,
	doc ServiceAccountsFile,
	exists bool,
) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("issuer: encode accounts json: %w", err)
	}
	if exists {
		return client.patchAccountsSecret(ctx, namespace, secretName, raw)
	}
	created, err := client.createAccountsSecret(ctx, namespace, secretName, raw)
	if err != nil {
		return err
	}
	if created {
		return nil
	}
	return client.patchAccountsSecret(ctx, namespace, secretName, raw)
}

func (c *KubeSecretsClient) getAccountsFile(ctx context.Context, namespace, name string) (ServiceAccountsFile, bool, error) {
	status, respBody, err := c.do(ctx, http.MethodGet, c.secretURL(namespace, name), "", nil)
	if err != nil {
		return ServiceAccountsFile{}, false, err
	}
	if status == http.StatusNotFound {
		return ServiceAccountsFile{Accounts: map[string]StoredServiceAccount{}}, false, nil
	}
	if status != http.StatusOK {
		return ServiceAccountsFile{}, false, fmt.Errorf("issuer: get secret %s/%s: HTTP %d", namespace, name, status)
	}
	doc, err := decodeAccountsSecret(bytes.NewReader(respBody), namespace, name)
	if err != nil {
		return ServiceAccountsFile{}, false, err
	}
	return doc, true, nil
}

func decodeAccountsSecret(r io.Reader, namespace, name string) (ServiceAccountsFile, error) {
	var sec k8sSecretObject
	if err := json.NewDecoder(io.LimitReader(r, maxKubeResponseBytes)).Decode(&sec); err != nil {
		return ServiceAccountsFile{}, fmt.Errorf("issuer: decode secret %s/%s: %w", namespace, name, err)
	}
	encoded := sec.Data[serviceAccountsSecretDataKey]
	if encoded == "" {
		return ServiceAccountsFile{Accounts: map[string]StoredServiceAccount{}}, nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return ServiceAccountsFile{}, fmt.Errorf("issuer: decode secret %s/%s data: %w", namespace, name, err)
	}
	doc, err := decodeServiceAccountsJSON(raw)
	if err != nil {
		return ServiceAccountsFile{}, fmt.Errorf("issuer: parse secret %s/%s: %w", namespace, name, err)
	}
	if doc.Accounts == nil {
		doc.Accounts = map[string]StoredServiceAccount{}
	}
	return doc, nil
}

func (c *KubeSecretsClient) createAccountsSecret(ctx context.Context, namespace, name string, rawJSON []byte) (bool, error) {
	body, err := json.Marshal(k8sSecretObject{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata: k8sSecretMetadata{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/name":       "allodium-issuer",
				"app.kubernetes.io/component":  "service-accounts",
				"app.kubernetes.io/managed-by": managedByIssuerLabel,
			},
		},
		Type: "Opaque",
		Data: map[string]string{
			serviceAccountsSecretDataKey: base64.StdEncoding.EncodeToString(rawJSON),
		},
	})
	if err != nil {
		return false, fmt.Errorf("issuer: encode secret %s/%s: %w", namespace, name, err)
	}
	status, _, err := c.do(ctx, http.MethodPost, c.secretsCollectionURL(namespace), "application/json", body)
	if err != nil {
		return false, err
	}
	switch status {
	case http.StatusCreated, http.StatusOK:
		return true, nil
	case http.StatusConflict:
		return false, nil
	default:
		return false, fmt.Errorf("issuer: create secret %s/%s: HTTP %d", namespace, name, status)
	}
}

func (c *KubeSecretsClient) patchAccountsSecret(ctx context.Context, namespace, name string, rawJSON []byte) error {
	body, err := json.Marshal(map[string]any{
		"data": map[string]string{
			serviceAccountsSecretDataKey: base64.StdEncoding.EncodeToString(rawJSON),
		},
	})
	if err != nil {
		return fmt.Errorf("issuer: encode secret patch %s/%s: %w", namespace, name, err)
	}
	status, _, err := c.do(ctx, http.MethodPatch, c.secretURL(namespace, name), "application/strategic-merge-patch+json", body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("issuer: patch secret %s/%s: HTTP %d", namespace, name, status)
	}
	return nil
}

func (c *KubeSecretsClient) createBootstrapSecret(ctx context.Context, namespace, clientID, plainSecret string) error {
	name := BootstrapSecretName(clientID)
	body, err := json.Marshal(k8sSecretObject{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata: k8sSecretMetadata{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/name":       "allodium-issuer",
				"app.kubernetes.io/component":  "service-account-bootstrap",
				"app.kubernetes.io/managed-by": managedByIssuerLabel,
			},
			Annotations: map[string]string{
				"allodium.io/one-time-secret": "Read the secret key once and delete this Secret; only its salted hash is stored in issuer-service-accounts.",
			},
		},
		Type: "Opaque",
		Data: map[string]string{
			"client_id": base64.StdEncoding.EncodeToString([]byte(clientID)),
			"secret":    base64.StdEncoding.EncodeToString([]byte(plainSecret)),
		},
	})
	if err != nil {
		return fmt.Errorf("issuer: encode bootstrap secret %s/%s: %w", namespace, name, err)
	}
	status, _, err := c.do(ctx, http.MethodPost, c.secretsCollectionURL(namespace), "application/json", body)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusCreated, http.StatusOK:
		return nil
	case http.StatusConflict:
		return c.patchBootstrapSecret(ctx, namespace, name, clientID, plainSecret)
	default:
		return fmt.Errorf("issuer: create bootstrap secret %s/%s: HTTP %d", namespace, name, status)
	}
}

func (c *KubeSecretsClient) patchBootstrapSecret(ctx context.Context, namespace, name, clientID, plainSecret string) error {
	patchBody, err := json.Marshal(map[string]any{
		"data": map[string]string{
			"client_id": base64.StdEncoding.EncodeToString([]byte(clientID)),
			"secret":    base64.StdEncoding.EncodeToString([]byte(plainSecret)),
		},
	})
	if err != nil {
		return fmt.Errorf("issuer: encode bootstrap secret patch %s/%s: %w", namespace, name, err)
	}
	status, _, err := c.do(ctx, http.MethodPatch, c.secretURL(namespace, name), "application/merge-patch+json", patchBody)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("issuer: patch bootstrap secret %s/%s: HTTP %d", namespace, name, status)
	}
	return nil
}

func (c *KubeSecretsClient) do(ctx context.Context, method, endpoint, contentType string, body []byte) (int, []byte, error) {
	token, err := readTrimmedTokenFile(c.tokenFile)
	if err != nil {
		return 0, nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, kubeRequestTimeout)
	defer cancel()
	req, err := buildKubeRequest(rctx, method, endpoint, contentType, token, body)
	if err != nil {
		return 0, nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("issuer: Kubernetes API %s: %w", method, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxKubeResponseBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("issuer: read Kubernetes API %s response: %w", method, err)
	}
	return resp.StatusCode, respBody, nil
}

func buildKubeRequest(ctx context.Context, method, endpoint, contentType, token string, body []byte) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, fmt.Errorf("issuer: build Kubernetes API request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, nil
}

func (c *KubeSecretsClient) GetSecret(ctx context.Context, namespace, name string) (SecretRecord, error) {
	status, respBody, err := c.do(ctx, http.MethodGet, c.secretURL(namespace, name), "", nil)
	if err != nil {
		return SecretRecord{}, err
	}
	if status == http.StatusNotFound {
		return SecretRecord{}, ErrSecretNotFound
	}
	if status != http.StatusOK {
		return SecretRecord{}, fmt.Errorf("issuer: get secret %s/%s: HTTP %d", namespace, name, status)
	}
	return decodeSecretRecord(bytes.NewReader(respBody), namespace, name)
}

func decodeSecretRecord(r io.Reader, namespace, name string) (SecretRecord, error) {
	var sec k8sSecretObject
	if err := json.NewDecoder(io.LimitReader(r, maxKubeResponseBytes)).Decode(&sec); err != nil {
		return SecretRecord{}, fmt.Errorf("issuer: decode secret %s/%s: %w", namespace, name, err)
	}
	data := make(map[string][]byte, len(sec.Data))
	for k, v := range sec.Data {
		decoded, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return SecretRecord{}, fmt.Errorf("issuer: decode secret %s/%s key %q: %w", namespace, name, k, err)
		}
		data[k] = decoded
	}
	return SecretRecord{
		Name:            sec.Metadata.Name,
		Namespace:       sec.Metadata.Namespace,
		ResourceVersion: sec.Metadata.ResourceVersion,
		Type:            sec.Type,
		Labels:          sec.Metadata.Labels,
		Annotations:     sec.Metadata.Annotations,
		Data:            data,
	}, nil
}

func encodeSecretObject(rec SecretRecord) ([]byte, error) {
	encoded := make(map[string]string, len(rec.Data))
	for k, v := range rec.Data {
		encoded[k] = base64.StdEncoding.EncodeToString(v)
	}
	secretType := rec.Type
	if secretType == "" {
		secretType = "Opaque"
	}
	return json.Marshal(k8sSecretObject{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata: k8sSecretMetadata{
			Name:            rec.Name,
			Namespace:       rec.Namespace,
			ResourceVersion: rec.ResourceVersion,
			Labels:          rec.Labels,
			Annotations:     rec.Annotations,
		},
		Type: secretType,
		Data: encoded,
	})
}

func (c *KubeSecretsClient) CreateSecret(ctx context.Context, rec SecretRecord) (SecretRecord, error) {
	body, err := encodeSecretObject(rec)
	if err != nil {
		return SecretRecord{}, fmt.Errorf("issuer: encode secret %s/%s: %w", rec.Namespace, rec.Name, err)
	}
	status, respBody, err := c.do(ctx, http.MethodPost, c.secretsCollectionURL(rec.Namespace), "application/json", body)
	if err != nil {
		return SecretRecord{}, err
	}
	switch status {
	case http.StatusCreated, http.StatusOK:
		return decodeSecretRecord(bytes.NewReader(respBody), rec.Namespace, rec.Name)
	case http.StatusConflict:
		return SecretRecord{}, ErrSecretConflict
	default:
		return SecretRecord{}, fmt.Errorf("issuer: create secret %s/%s: HTTP %d", rec.Namespace, rec.Name, status)
	}
}

func (c *KubeSecretsClient) UpdateSecret(ctx context.Context, rec SecretRecord) (SecretRecord, error) {
	body, err := encodeSecretObject(rec)
	if err != nil {
		return SecretRecord{}, fmt.Errorf("issuer: encode secret %s/%s: %w", rec.Namespace, rec.Name, err)
	}
	status, respBody, err := c.do(ctx, http.MethodPut, c.secretURL(rec.Namespace, rec.Name), "application/json", body)
	if err != nil {
		return SecretRecord{}, err
	}
	switch status {
	case http.StatusOK:
		return decodeSecretRecord(bytes.NewReader(respBody), rec.Namespace, rec.Name)
	case http.StatusConflict:
		return SecretRecord{}, ErrSecretConflict
	case http.StatusNotFound:
		return SecretRecord{}, ErrSecretNotFound
	default:
		return SecretRecord{}, fmt.Errorf("issuer: update secret %s/%s: HTTP %d", rec.Namespace, rec.Name, status)
	}
}

func (c *KubeSecretsClient) PatchSecretData(ctx context.Context, namespace, name string, data map[string][]byte) error {
	encoded := make(map[string]string, len(data))
	for k, v := range data {
		encoded[k] = base64.StdEncoding.EncodeToString(v)
	}
	body, err := json.Marshal(map[string]any{"data": encoded})
	if err != nil {
		return fmt.Errorf("issuer: encode secret patch %s/%s: %w", namespace, name, err)
	}
	status, _, err := c.do(ctx, http.MethodPatch, c.secretURL(namespace, name), "application/strategic-merge-patch+json", body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("issuer: patch secret %s/%s: HTTP %d", namespace, name, status)
	}
	return nil
}

func (c *KubeSecretsClient) secretsCollectionURL(namespace string) string {
	return c.apiServer + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/secrets"
}

func (c *KubeSecretsClient) secretURL(namespace, name string) string {
	return c.secretsCollectionURL(namespace) + "/" + url.PathEscape(name)
}

func readTrimmedTokenFile(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: service account mount path
	if err != nil {
		return "", fmt.Errorf("issuer: read service account token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", errors.New("issuer: service account token file is empty")
	}
	return token, nil
}

func decodeDesiredServiceAccounts(raw string) (map[string]DesiredServiceAccount, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]DesiredServiceAccount{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var out map[string]DesiredServiceAccount
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("issuer: decode desired service accounts: %w", err)
	}
	if out == nil {
		out = map[string]DesiredServiceAccount{}
	}
	return out, nil
}

func InitServiceAccountsMain(ctx context.Context, args []string, getenv func(string) string) int {
	fs := flag.NewFlagSet("init-service-accounts", flag.ContinueOnError)
	ns := fs.String("namespace", "", "namespace for issuer service account Secrets")
	secretName := fs.String("secret", defaultServiceAccountsSecretName, "Secret name holding hashed service accounts")
	specRaw := fs.String("spec", "", "JSON object of desired service accounts")
	caFile := fs.String("ca-file", defaultKubeAPICAFile, "Kubernetes API CA file")
	tokenFile := fs.String("token-file", defaultKubeAPITokenFile, "Kubernetes API token file")
	if err := fs.Parse(args); err != nil {
		slog.Error("issuer: init-service-accounts: invalid flags", "err", err)
		return 2
	}
	spec := strings.TrimSpace(*specRaw)
	if spec == "" {
		spec = getenv("ISSUER_SERVICE_ACCOUNTS_SPEC")
	}
	desired, err := decodeDesiredServiceAccounts(spec)
	if err != nil {
		slog.Error("issuer: init-service-accounts: invalid spec", "err", err)
		return 2
	}
	return runInitServiceAccounts(ctx, getenv, *ns, *secretName, *caFile, *tokenFile, desired)
}

func runInitServiceAccounts(
	ctx context.Context,
	getenv func(string) string,
	namespace, secretName, caFile, tokenFile string,
	desired map[string]DesiredServiceAccount,
) int {
	apiServer, err := inClusterAPIServer(getenv)
	if err != nil {
		slog.Error("issuer: init-service-accounts: cluster config", "err", err)
		return 1
	}
	client, err := NewKubeSecretsClient(KubeSecretsConfig{
		APIServer: apiServer,
		CAFile:    caFile,
		TokenFile: tokenFile,
	})
	if err != nil {
		slog.Error("issuer: init-service-accounts: kube client", "err", err)
		return 1
	}
	res, err := EnsureServiceAccountSecrets(ctx, client, ServiceAccountInitConfig{
		Namespace:  namespace,
		SecretName: secretName,
		Desired:    desired,
	})
	if err != nil {
		slog.Error("issuer: init-service-accounts: failed", "err", err)
		return 1
	}
	slog.Info("issuer: init-service-accounts: reconciled",
		"namespace", namespace,
		"secret", secretName,
		"created", res.Created,
		"kept", res.Kept,
		"removed", res.Removed,
	)
	return 0
}
