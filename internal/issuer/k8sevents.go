package issuer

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
	"os"
	"strings"
	"time"
)

const (
	//nolint:gosec // G101: Kubernetes ServiceAccount mount path, not a secret
	DefaultK8sTokenFile   = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	DefaultK8sCAFile      = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	defaultK8sEventPeriod = 5 * time.Second
	maxK8sEventMessageLen = 1024
	k8sEventComponent     = "allodium-issuer"
)

type EventRecorder interface {
	RecordBreakGlassEvent(ctx context.Context, ev BreakGlassAuditEvent) error
}

type K8sEventConfig struct {
	APIServer string
	CAFile    string
	TokenFile string
	Namespace string
	PodName   string
	Timeout   time.Duration
}

type K8sEventRecorder struct {
	cfg    K8sEventConfig
	client *http.Client
	now    func() time.Time
}

func NewK8sEventRecorder(cfg K8sEventConfig, now func() time.Time) *K8sEventRecorder {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultK8sEventPeriod
	}
	if cfg.TokenFile == "" {
		cfg.TokenFile = DefaultK8sTokenFile
	}
	if cfg.CAFile == "" {
		cfg.CAFile = DefaultK8sCAFile
	}
	if now == nil {
		now = time.Now
	}
	return &K8sEventRecorder{
		cfg: cfg,
		now: now,
		client: &http.Client{
			Timeout: cfg.Timeout,
			Transport: &http.Transport{
				DialTLSContext:  dialK8sVerified(cfg.CAFile),
				MaxIdleConns:    2,
				IdleConnTimeout: 90 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func dialK8sVerified(caFile string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		roots, err := loadK8sRoots(caFile)
		if err != nil {
			return nil, err
		}
		d := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}}
		return d.DialContext(ctx, network, addr)
	}
}

func loadK8sRoots(caFile string) (*x509.CertPool, error) {
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("issuer: read k8s CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("issuer: k8s CA file holds no PEM certificate")
	}
	return pool, nil
}

type k8sEventObject struct {
	APIVersion     string             `json:"apiVersion"`
	Kind           string             `json:"kind"`
	Metadata       k8sEventMetadata   `json:"metadata"`
	InvolvedObject k8sObjectReference `json:"involvedObject"`
	Reason         string             `json:"reason"`
	Message        string             `json:"message"`
	Type           string             `json:"type"`
	FirstTimestamp string             `json:"firstTimestamp"`
	LastTimestamp  string             `json:"lastTimestamp"`
	Source         k8sEventSource     `json:"source"`
	Count          int32              `json:"count"`
}

type k8sEventMetadata struct {
	GenerateName string `json:"generateName"`
	Namespace    string `json:"namespace"`
}

type k8sObjectReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Namespace  string `json:"namespace"`
}

type k8sEventSource struct {
	Component string `json:"component"`
	Host      string `json:"host,omitempty"`
}

func (r *K8sEventRecorder) RecordBreakGlassEvent(ctx context.Context, ev BreakGlassAuditEvent) error {
	req, err := r.buildEventRequest(ctx, ev)
	if err != nil {
		return err
	}
	//nolint:gosec // G704: URL is configured in-cluster Kubernetes API server
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("issuer: post k8s event: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("issuer: k8s event API returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (r *K8sEventRecorder) buildEventRequest(ctx context.Context, ev BreakGlassAuditEvent) (*http.Request, error) {
	token, err := readK8sToken(r.cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(r.formatEvent(ev))
	if err != nil {
		return nil, fmt.Errorf("issuer: marshal k8s event: %w", err)
	}
	endpoint := strings.TrimRight(r.cfg.APIServer, "/") + "/api/v1/namespaces/" + r.cfg.Namespace + "/events"
	//nolint:gosec // G704: URL is configured in-cluster Kubernetes API server
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("issuer: build k8s event request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func (r *K8sEventRecorder) formatEvent(ev BreakGlassAuditEvent) k8sEventObject {
	ts := r.now().UTC().Format(time.RFC3339)
	return k8sEventObject{
		APIVersion: "v1",
		Kind:       "Event",
		Metadata: k8sEventMetadata{
			GenerateName: "issuer-break-glass-",
			Namespace:    r.cfg.Namespace,
		},
		InvolvedObject: k8sObjectReference{
			APIVersion: "apps/v1",
			Kind:       "Deployment",
			Name:       "issuer",
			Namespace:  r.cfg.Namespace,
		},
		Reason:         k8sEventReason(ev.Action),
		Message:        truncateEventMessage(formatBreakGlassEventMessage(ev)),
		Type:           "Warning",
		FirstTimestamp: ts,
		LastTimestamp:  ts,
		Source: k8sEventSource{
			Component: k8sEventComponent,
			Host:      r.cfg.PodName,
		},
		Count: max(ev.EventCount, 1),
	}
}

func k8sEventReason(action BreakGlassAction) string {
	switch action {
	case BreakGlassActionMinted:
		return "BreakGlassMinted"
	case BreakGlassActionRedeemed:
		return "BreakGlassRedeemed"
	default:
		return "BreakGlassRefused"
	}
}

func formatBreakGlassEventMessage(ev BreakGlassAuditEvent) string {
	parts := []string{"break-glass " + string(ev.Action)}
	parts = appendNonEmptyField(parts, "operator", ev.Operator)
	parts = appendNonEmptyField(parts, "invocation", ev.InvocationID)
	parts = appendNonEmptyField(parts, "subject", ev.Subject)
	parts = appendNonEmptyField(parts, "reason", ev.Reason)
	parts = appendNonEmptyField(parts, "refusal", ev.RefusalReason)
	parts = appendNonEmptyField(parts, "addr", ev.RedeemingAddr)
	parts = appendNonEmptyField(parts, "expires", ev.ExpiresAt)
	if len(ev.Roles) > 0 {
		parts = append(parts, "roles="+strings.Join(ev.Roles, ","))
	}
	if ev.EventCount > 1 {
		parts = append(parts, fmt.Sprintf("count=%d", ev.EventCount))
	}
	return strings.Join(parts, " ")
}

func appendNonEmptyField(parts []string, key, val string) []string {
	if val == "" {
		return parts
	}
	return append(parts, key+"="+val)
}

func truncateEventMessage(msg string) string {
	if len(msg) <= maxK8sEventMessageLen {
		return msg
	}
	return msg[:maxK8sEventMessageLen]
}

func readK8sToken(path string) (string, error) {
	//nolint:gosec // G703: Kubernetes ServiceAccount token mount path
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("issuer: read k8s service account token: %w", err)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", errors.New("issuer: k8s service account token file is empty")
	}
	return tok, nil
}
