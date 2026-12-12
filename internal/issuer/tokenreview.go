package issuer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultTokenReviewTimeout = 5 * time.Second
	defaultAcceptCacheTTL     = 60 * time.Second
	defaultAcceptCacheMax     = 1024
	tokenReviewPodNameExtra   = "authentication.kubernetes.io/pod-name"
	tokenReviewAPIPath        = "/apis/authentication.k8s.io/v1/tokenreviews"
)

var (
	ErrCallerTokenRefused    = errors.New("issuer: caller service account token refused")
	ErrCallerAuthUnavailable = errors.New("issuer: caller token review unavailable")
)

type MachineAuthenticator interface {
	Authenticate(ctx context.Context, authorization string) error
}

type TokenReviewer interface {
	Review(ctx context.Context, token string) (string, error)
}

type KubeReviewerConfig struct {
	APIServer      string
	CAFile         string
	TokenFile      string
	Audience       string
	ServiceAccount string
	Timeout        time.Duration
}

type KubeTokenReviewer struct {
	cfg    KubeReviewerConfig
	client *http.Client
}

func NewKubeTokenReviewer(cfg KubeReviewerConfig) *KubeTokenReviewer {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTokenReviewTimeout
	}
	return &KubeTokenReviewer{
		cfg: cfg,
		client: &http.Client{
			Timeout: cfg.Timeout,
			Transport: &http.Transport{
				DialTLSContext:  dialKubeVerified(cfg.CAFile),
				MaxIdleConns:    2,
				IdleConnTimeout: 90 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func dialKubeVerified(caFile string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		roots, err := loadKubeRoots(caFile)
		if err != nil {
			return nil, err
		}
		d := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}}
		return d.DialContext(ctx, network, addr)
	}
}

func loadKubeRoots(caFile string) (*x509.CertPool, error) {
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("issuer: read Kubernetes CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("issuer: Kubernetes CA file holds no PEM certificate")
	}
	return pool, nil
}

type k8sTokenReview struct {
	APIVersion string               `json:"apiVersion"`
	Kind       string               `json:"kind"`
	Spec       k8sTokenReviewSpec   `json:"spec"`
	Status     k8sTokenReviewStatus `json:"status"`
}

type k8sTokenReviewSpec struct {
	Token     string   `json:"token"`
	Audiences []string `json:"audiences"`
}

type k8sTokenReviewStatus struct {
	Authenticated bool     `json:"authenticated"`
	Audiences     []string `json:"audiences"`
	User          struct {
		Username string              `json:"username"`
		Extra    map[string][]string `json:"extra"`
	} `json:"user"`
}

func (r *KubeTokenReviewer) Review(ctx context.Context, token string) (string, error) {
	status, err := r.post(ctx, token)
	if err != nil {
		return "", err
	}
	return r.verdict(status)
}

func (r *KubeTokenReviewer) verdict(s k8sTokenReviewStatus) (string, error) {
	pod := firstNonEmptyString(s.User.Extra[tokenReviewPodNameExtra])
	switch {
	case !s.Authenticated:
		return "", fmt.Errorf("%w: not authenticated", ErrCallerTokenRefused)
	case !slices.Contains(s.Audiences, r.cfg.Audience):
		return "", fmt.Errorf("%w: wrong audience", ErrCallerTokenRefused)
	case s.User.Username != r.cfg.ServiceAccount:
		return "", fmt.Errorf("%w: wrong service account", ErrCallerTokenRefused)
	case pod == "":
		return "", fmt.Errorf("%w: not bound to a pod", ErrCallerTokenRefused)
	}
	return pod, nil
}

func firstNonEmptyString(vs []string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func (r *KubeTokenReviewer) post(ctx context.Context, token string) (k8sTokenReviewStatus, error) {
	req, err := r.buildRequest(ctx, token)
	if err != nil {
		return k8sTokenReviewStatus{}, err
	}
	resp, err := r.client.Do(req) //nolint:gosec // G704: Kubernetes API server URL from cluster env
	if err != nil {
		return k8sTokenReviewStatus{}, fmt.Errorf("issuer: token review: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return k8sTokenReviewStatus{}, fmt.Errorf("issuer: token review: API server answered %d", resp.StatusCode)
	}
	var out k8sTokenReview
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxKubeResponseBytes)).Decode(&out); err != nil {
		return k8sTokenReviewStatus{}, fmt.Errorf("issuer: token review: decode response: %w", err)
	}
	return out.Status, nil
}

func (r *KubeTokenReviewer) buildRequest(ctx context.Context, token string) (*http.Request, error) {
	own, err := readTrimmedTokenFile(r.cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(k8sTokenReview{
		APIVersion: "authentication.k8s.io/v1",
		Kind:       "TokenReview",
		Spec:       k8sTokenReviewSpec{Token: token, Audiences: []string{r.cfg.Audience}},
	})
	if err != nil {
		return nil, fmt.Errorf("issuer: token review: encode request: %w", err)
	}
	endpoint := strings.TrimSuffix(r.cfg.APIServer, "/") + tokenReviewAPIPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body)) //nolint:gosec // G704: Kubernetes API server URL
	if err != nil {
		return nil, fmt.Errorf("issuer: token review: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+own)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

type acceptedCaller struct {
	pod   string
	until time.Time
}

type CachedMachineAuthenticator struct {
	reviewer TokenReviewer
	now      func() time.Time
	ttl      time.Duration
	max      int
	log      *slog.Logger

	mu     sync.Mutex
	tokens map[[sha256.Size]byte]acceptedCaller
}

var _ MachineAuthenticator = (*CachedMachineAuthenticator)(nil)

func NewCachedMachineAuthenticator(reviewer TokenReviewer, now func() time.Time, logger *slog.Logger) *CachedMachineAuthenticator {
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &CachedMachineAuthenticator{
		reviewer: reviewer,
		now:      now,
		ttl:      defaultAcceptCacheTTL,
		max:      defaultAcceptCacheMax,
		log:      logger,
		tokens:   map[[sha256.Size]byte]acceptedCaller{},
	}
}

func (a *CachedMachineAuthenticator) Authenticate(ctx context.Context, authorization string) error {
	token, ok := parseBearerHeader(authorization)
	if !ok {
		return ErrCallerTokenRefused
	}
	digest := sha256.Sum256([]byte(token))
	if a.remembered(digest) {
		return nil
	}
	pod, err := a.reviewer.Review(ctx, token)
	switch {
	case errors.Is(err, ErrCallerTokenRefused):
		a.log.Warn("issuer: refused machine-token caller", "reason", err)
		return ErrCallerTokenRefused
	case err != nil:
		a.log.Warn("issuer: machine-token review unavailable", "err", err)
		return fmt.Errorf("%w: %w", ErrCallerAuthUnavailable, err)
	}
	a.remember(digest, pod)
	return nil
}

func parseBearerHeader(header string) (string, bool) {
	scheme, cred, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(cred) == "" {
		return "", false
	}
	return cred, true
}

func (a *CachedMachineAuthenticator) remembered(digest [sha256.Size]byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.tokens[digest]
	return ok && a.now().Before(entry.until)
}

func (a *CachedMachineAuthenticator) remember(digest [sha256.Size]byte, pod string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if len(a.tokens) >= a.max {
		a.evict(now)
	}
	a.tokens[digest] = acceptedCaller{pod: pod, until: now.Add(a.ttl)}
}

func (a *CachedMachineAuthenticator) evict(now time.Time) {
	for k, v := range a.tokens {
		if !now.Before(v.until) {
			delete(a.tokens, k)
		}
	}
	if len(a.tokens) >= a.max {
		clear(a.tokens)
	}
}
