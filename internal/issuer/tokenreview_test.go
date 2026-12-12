package issuer

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestKubeTokenReviewerAndCache(t *testing.T) {
	var reviewCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != tokenReviewAPIPath || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer issuer-own-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		reviewCalls.Add(1)
		var req k8sTokenReview
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		var out k8sTokenReview
		switch req.Spec.Token {
		case "valid-gw-token":
			out.Status.Authenticated = true
			out.Status.Audiences = []string{"allodium-issuer-machine"}
			out.Status.User.Username = "system:serviceaccount:compute:gateway"
			out.Status.User.Extra = map[string][]string{tokenReviewPodNameExtra: {"gateway-0"}}
		case "wrong-sa-token":
			out.Status.Authenticated = true
			out.Status.Audiences = []string{"allodium-issuer-machine"}
			out.Status.User.Username = "system:serviceaccount:compute:agent"
			out.Status.User.Extra = map[string][]string{tokenReviewPodNameExtra: {"agent-0"}}
		case "wrong-aud-token":
			out.Status.Authenticated = true
			out.Status.Audiences = []string{"other-aud"}
			out.Status.User.Username = "system:serviceaccount:compute:gateway"
			out.Status.User.Extra = map[string][]string{tokenReviewPodNameExtra: {"gateway-0"}}
		case "no-pod-token":
			out.Status.Authenticated = true
			out.Status.Audiences = []string{"allodium-issuer-machine"}
			out.Status.User.Username = "system:serviceaccount:compute:gateway"
		case "server-error-token":
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		default:
			out.Status.Authenticated = false
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("issuer-own-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	reviewer := NewKubeTokenReviewer(KubeReviewerConfig{
		APIServer:      srv.URL,
		CAFile:         caFile,
		TokenFile:      tokenFile,
		Audience:       "allodium-issuer-machine",
		ServiceAccount: "system:serviceaccount:compute:gateway",
	})
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	auth := NewCachedMachineAuthenticator(reviewer, func() time.Time { return now }, nil)

	if err := auth.Authenticate(context.Background(), "Bearer valid-gw-token"); err != nil {
		t.Fatalf("valid token refused: %v", err)
	}
	if err := auth.Authenticate(context.Background(), "Bearer valid-gw-token"); err != nil {
		t.Fatalf("cached valid token refused: %v", err)
	}
	if got := reviewCalls.Load(); got != 1 {
		t.Fatalf("reviewCalls = %d, want 1 (cached)", got)
	}
	now = now.Add(2 * time.Minute)
	if err := auth.Authenticate(context.Background(), "Bearer valid-gw-token"); err != nil {
		t.Fatalf("re-reviewed valid token refused: %v", err)
	}
	if got := reviewCalls.Load(); got != 2 {
		t.Fatalf("reviewCalls after TTL = %d, want 2", got)
	}

	refusedCases := []string{
		"",
		"Basic abc",
		"Bearer ",
		"Bearer unauthenticated",
		"Bearer wrong-sa-token",
		"Bearer wrong-aud-token",
		"Bearer no-pod-token",
	}
	for _, hdr := range refusedCases {
		if err := auth.Authenticate(context.Background(), hdr); !errors.Is(err, ErrCallerTokenRefused) {
			t.Fatalf("header %q: err = %v, want ErrCallerTokenRefused", hdr, err)
		}
	}
	if err := auth.Authenticate(context.Background(), "Bearer server-error-token"); !errors.Is(err, ErrCallerAuthUnavailable) {
		t.Fatalf("server error: err = %v, want ErrCallerAuthUnavailable", err)
	}
}

func TestCachedMachineAuthenticatorEviction(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var calls int
	reviewer := funcReviewer(func(context.Context, string) (string, error) {
		calls++
		return "gateway-pod-0", nil
	})
	auth := NewCachedMachineAuthenticator(reviewer, func() time.Time { return now }, nil)
	auth.max = 2
	if err := auth.Authenticate(context.Background(), "Bearer tok-1"); err != nil {
		t.Fatal(err)
	}
	if err := auth.Authenticate(context.Background(), "Bearer tok-2"); err != nil {
		t.Fatal(err)
	}
	if err := auth.Authenticate(context.Background(), "Bearer tok-3"); err != nil {
		t.Fatal(err)
	}
	if len(auth.tokens) != 1 {
		t.Fatalf("cache size after overflow clear = %d, want 1", len(auth.tokens))
	}
	now = now.Add(2 * time.Minute)
	if err := auth.Authenticate(context.Background(), "Bearer tok-4"); err != nil {
		t.Fatal(err)
	}
	if err := auth.Authenticate(context.Background(), "Bearer tok-5"); err != nil {
		t.Fatal(err)
	}
	if len(auth.tokens) != 2 {
		t.Fatalf("cache size after expired eviction = %d, want 2", len(auth.tokens))
	}
	if calls != 5 {
		t.Fatalf("calls = %d, want 5", calls)
	}
}

type funcReviewer func(context.Context, string) (string, error)

func (f funcReviewer) Review(ctx context.Context, token string) (string, error) {
	return f(ctx, token)
}
