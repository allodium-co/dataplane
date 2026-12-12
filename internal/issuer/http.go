package issuer

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/dataplane/internal/signing"
)

const (
	PathDiscovery = "/.well-known/openid-configuration"
	//nolint:gosec // G101: HTTP route path, not a credential
	PathToken                = "/oauth/token"
	PathAuthorize            = "/oauth/authorize"
	PathJWKS                 = "/jwks.json"
	PathInternalMachineToken = "/internal/machine-token"
	PathHealthz              = "/healthz"
	PathReadyz               = "/readyz"
	PathMetrics              = "/metrics"
)

type JWKSProvider interface {
	PublicJWKS() jose.JSONWebKeySet
}

type PublicConfig struct {
	IssuerURL       string
	WorkspaceOrigin string
	OAuth           *OAuthService
}

type DiscoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	DPoPSigningAlgValuesSupported     []string `json:"dpop_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

func BuildDiscoveryDocument(issuerURL string) DiscoveryDocument {
	base := strings.TrimRight(issuerURL, "/")
	return DiscoveryDocument{
		Issuer:                            base,
		AuthorizationEndpoint:             base + PathAuthorize,
		TokenEndpoint:                     base + PathToken,
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		IDTokenSigningAlgValuesSupported:  []string{signing.AlgES256},
		DPoPSigningAlgValuesSupported:     []string{signing.AlgES256},
		TokenEndpointAuthMethodsSupported: []string{"none"},
	}
}

func NewPublicHandler(cfg PublicConfig) http.Handler {
	doc := BuildDiscoveryDocument(cfg.IssuerURL)
	docJSON, _ := json.Marshal(doc)

	mux := http.NewServeMux()
	mux.HandleFunc(PathDiscovery, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, OPTIONS")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(docJSON)
	})
	registerOAuthRoutes(mux, cfg.OAuth)

	return securityHeaders(corsMiddleware(cfg.WorkspaceOrigin, mux))
}

func registerOAuthRoutes(mux *http.ServeMux, oauth *OAuthService) {
	if oauth != nil {
		mux.HandleFunc(PathAuthorize, oauth.HandleAuthorize)
		mux.HandleFunc(PathOIDCCallback, oauth.HandleOIDCCallback)
		mux.HandleFunc(PathToken, oauth.HandleToken)
		mux.HandleFunc(PathBreakGlass, oauth.HandleBreakGlass)
		return
	}
	unconfigured := func(w http.ResponseWriter, _ *http.Request) {
		setNoStoreHeaders(w)
		writeOAuthError(w, http.StatusServiceUnavailable, oauthErrTemporarilyUnavail, "upstream identity provider is not configured")
	}
	mux.HandleFunc(PathAuthorize, unconfigured)
	mux.HandleFunc(PathOIDCCallback, unconfigured)
	mux.HandleFunc(PathToken, unconfigured)
	mux.HandleFunc(PathBreakGlass, unconfigured)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func corsMethodsForPath(path string) (string, bool) {
	switch path {
	case PathDiscovery:
		return "GET, OPTIONS", true
	case PathToken:
		return "POST, OPTIONS", true
	default:
		return "", false
	}
}

func corsMiddleware(allowedOrigin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods, corsEnabled := corsMethodsForPath(r.URL.Path)
		if corsEnabled {
			applyCORSHeaders(w, r, allowedOrigin, methods)
			if r.Method == http.MethodOptions {
				writePreflight(w, r, allowedOrigin)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func applyCORSHeaders(w http.ResponseWriter, r *http.Request, allowedOrigin, methods string) {
	w.Header().Add("Vary", "Origin")
	origin := r.Header.Get("Origin")
	if allowedOrigin == "" || origin != allowedOrigin {
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", allowedOrigin)
	h.Set("Access-Control-Allow-Credentials", "false")
	h.Set("Access-Control-Allow-Methods", methods)
	h.Set("Access-Control-Allow-Headers", "Content-Type, DPoP")
	h.Set("Access-Control-Expose-Headers", "DPoP-Nonce, Retry-After")
}

func writePreflight(w http.ResponseWriter, r *http.Request, allowedOrigin string) {
	if allowedOrigin == "" || r.Header.Get("Origin") != allowedOrigin {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func NewJWKSHandler(provider JWKSProvider) http.Handler {
	return NewInternalHandler(provider, nil, nil)
}

func NewInternalHandler(provider JWKSProvider, oauth *OAuthService, machine http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(PathJWKS, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		set := provider.PublicJWKS()
		pubKeys := make([]jose.JSONWebKey, 0, len(set.Keys))
		for _, k := range set.Keys {
			pubKeys = append(pubKeys, k.Public())
		}
		body, err := json.Marshal(jose.JSONWebKeySet{Keys: pubKeys})
		if err != nil {
			http.Error(w, "marshal jwks failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(body)
	})
	registerInternalOAuthRoutes(mux, oauth)
	registerInternalMachineRoutes(mux, machine)
	return mux
}

func registerInternalMachineRoutes(mux *http.ServeMux, machine http.Handler) {
	if machine != nil {
		mux.Handle(PathInternalMachineToken, machine)
		return
	}
	mux.HandleFunc(PathInternalMachineToken, func(w http.ResponseWriter, _ *http.Request) {
		setNoStoreHeaders(w)
		writeMachineJSON(w, http.StatusServiceUnavailable, map[string]string{"error": oauthErrTemporarilyUnavail})
	})
}

func registerInternalOAuthRoutes(mux *http.ServeMux, oauth *OAuthService) {
	if oauth != nil {
		mux.HandleFunc(PathToken, oauth.HandleInternalToken)
		return
	}
	mux.HandleFunc(PathToken, func(w http.ResponseWriter, _ *http.Request) {
		setNoStoreHeaders(w)
		writeOAuthError(w, http.StatusServiceUnavailable, oauthErrTemporarilyUnavail, "upstream identity provider is not configured")
	})
}

func withDrainCloseHeader(draining *atomic.Bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if draining != nil && draining.Load() {
			w.Header().Set("Connection", "close")
		}
		next.ServeHTTP(w, r)
	})
}

func NewHealthHandler(ready func(context.Context) bool, metrics *Metrics) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(PathHealthz, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc(PathReadyz, func(w http.ResponseWriter, r *http.Request) {
		if ready != nil && !ready(r.Context()) {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc(PathMetrics, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if metrics != nil {
			metrics.WritePrometheus(w)
		}
	})
	return mux
}
