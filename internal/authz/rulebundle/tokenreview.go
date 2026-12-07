package rulebundle

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

// The in-cluster defaults: where the kubelet mounts the pod's own
// ServiceAccount token and the cluster's CA, and how long one TokenReview
// may take before the bundle request it serves is answered with 503.
const (
	DefaultAPITokenFile  = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // a mount path, not a credential value
	DefaultAPICAFile     = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	DefaultReviewTimeout = 5 * time.Second

	// podNameExtra is where a TokenReview names the pod a token is bound
	// to. Only a token projected into a running pod carries it.
	podNameExtra = "authentication.kubernetes.io/pod-name"
	// tokenReviewPath is the TokenReview collection, which only creates.
	tokenReviewPath = "/apis/authentication.k8s.io/v1/tokenreviews"
	// maxReviewBytes caps a TokenReview answer: a few hundred bytes of user
	// info, never more than this.
	maxReviewBytes = 1 << 20
)

// ErrRefused is a review's verdict that the token is not a warehouse's:
// the request is answered 401. Any other review error means the verdict is
// unknown, and the request is answered 503.
var ErrRefused = errors.New("rulebundle: token refused")

// ReviewerConfig configures a Reviewer.
type ReviewerConfig struct {
	// APIServer is the Kubernetes API's base URL, https://host:port.
	APIServer string
	// CAFile is the PEM bundle the API server's certificate is verified
	// against, and nothing else; it is read for every new connection.
	CAFile string
	// TokenFile is the verifier's own ServiceAccount token, read for every
	// review, since the kubelet rotates it in place.
	TokenFile string
	// Audience is the audience a warehouse's token must be issued for.
	Audience string
	// ServiceAccount is the full username a warehouse's token must belong
	// to, system:serviceaccount:<namespace>:<name>.
	ServiceAccount string
	// Timeout bounds one review; zero means DefaultReviewTimeout.
	Timeout time.Duration
}

// Reviewer asks the Kubernetes API whether a bearer token is a warehouse
// coordinator's, by a TokenReview: the API server checks the signature,
// expiry, audience and that the pod it is bound to still exists, which a
// shared secret could not.
type Reviewer struct {
	cfg    ReviewerConfig
	client *http.Client
}

// NewReviewer returns a Reviewer for cfg. It reads no file and dials
// nothing until the first review.
func NewReviewer(cfg ReviewerConfig) *Reviewer {
	cfg.Timeout = orDefault(cfg.Timeout, DefaultReviewTimeout)
	return &Reviewer{
		cfg: cfg,
		client: &http.Client{
			Timeout: cfg.Timeout,
			Transport: &http.Transport{
				DialTLSContext:  dialVerified(cfg.CAFile),
				MaxIdleConns:    2,
				IdleConnTimeout: 90 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// dialVerified dials TLS verifying the server against only the certificates
// in caFile, read afresh for each connection so a rotated CA needs no
// restart.
func dialVerified(caFile string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		roots, err := loadRoots(caFile)
		if err != nil {
			return nil, err
		}
		d := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}}
		return d.DialContext(ctx, network, addr)
	}
}

func loadRoots(caFile string) (*x509.CertPool, error) {
	b, err := os.ReadFile(caFile) //nolint:gosec // the path is the pod's own mount, not request input
	if err != nil {
		return nil, fmt.Errorf("rulebundle: read the API server's CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("rulebundle: the API server's CA file holds no PEM certificate")
	}
	return pool, nil
}

// tokenReview is the part of authentication.k8s.io/v1 TokenReview sent and
// read.
type tokenReview struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Spec       tokenReviewSpec   `json:"spec"`
	Status     tokenReviewStatus `json:"status"`
}

type tokenReviewSpec struct {
	Token     string   `json:"token"`
	Audiences []string `json:"audiences"`
}

type tokenReviewStatus struct {
	Authenticated bool     `json:"authenticated"`
	Audiences     []string `json:"audiences"`
	User          struct {
		Username string              `json:"username"`
		Extra    map[string][]string `json:"extra"`
	} `json:"user"`
}

// Review returns the name of the pod token is bound to when the API server
// authenticates it for the audience as the warehouses' ServiceAccount, and
// ErrRefused when it does not. Any other error leaves the verdict unknown.
// Neither the token nor the verifier's own appears in an error.
func (r *Reviewer) Review(ctx context.Context, token string) (string, error) {
	status, err := r.post(ctx, token)
	if err != nil {
		return "", err
	}
	return r.verdict(status)
}

// verdict reads a review's status: authenticated, for the audience, as
// the ServiceAccount, and bound to a pod.
func (r *Reviewer) verdict(s tokenReviewStatus) (string, error) {
	pod := firstNonEmpty(s.User.Extra[podNameExtra])
	switch {
	case !s.Authenticated:
		return "", fmt.Errorf("%w: not authenticated", ErrRefused)
	case !slices.Contains(s.Audiences, r.cfg.Audience):
		return "", fmt.Errorf("%w: not issued for the rule bundle's audience", ErrRefused)
	case s.User.Username != r.cfg.ServiceAccount:
		return "", fmt.Errorf("%w: not the warehouses' service account", ErrRefused)
	case pod == "":
		return "", fmt.Errorf("%w: not bound to a pod", ErrRefused)
	}
	return pod, nil
}

func firstNonEmpty(vs []string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

// post creates the TokenReview and returns its status.
func (r *Reviewer) post(ctx context.Context, token string) (tokenReviewStatus, error) {
	req, err := r.request(ctx, token)
	if err != nil {
		return tokenReviewStatus{}, err
	}
	resp, err := r.client.Do(req) //nolint:gosec // the URL is the API server the kubelet names, never request input
	if err != nil {
		return tokenReviewStatus{}, fmt.Errorf("rulebundle: token review: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return tokenReviewStatus{}, fmt.Errorf("rulebundle: token review: the API server answered %d", resp.StatusCode)
	}
	var out tokenReview
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReviewBytes)).Decode(&out); err != nil {
		return tokenReviewStatus{}, fmt.Errorf("rulebundle: token review: unreadable answer: %w", err)
	}
	return out.Status, nil
}

// request is the TokenReview creation, authenticated with the verifier's
// own token as it is on disk now.
func (r *Reviewer) request(ctx context.Context, token string) (*http.Request, error) {
	own, err := readToken(r.cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(tokenReview{
		APIVersion: "authentication.k8s.io/v1",
		Kind:       "TokenReview",
		Spec:       tokenReviewSpec{Token: token, Audiences: []string{r.cfg.Audience}},
	})
	if err != nil {
		return nil, fmt.Errorf("rulebundle: token review: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.APIServer+tokenReviewPath, bytes.NewReader(body)) //nolint:gosec // the URL is the API server the kubelet names, never request input
	if err != nil {
		return nil, fmt.Errorf("rulebundle: token review: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+own)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// readToken reads the verifier's own token without surrounding whitespace.
func readToken(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the path is the pod's own mount, not request input
	if pe := (*fs.PathError)(nil); errors.As(err, &pe) {
		return "", fmt.Errorf("rulebundle: read the verifier's service account token: %w", pe.Err)
	}
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", errors.New("rulebundle: the verifier's service account token file is empty")
	}
	return t, nil
}
