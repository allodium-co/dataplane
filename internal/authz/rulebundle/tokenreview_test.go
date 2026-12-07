package rulebundle

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAudience       = "allodium-rule-bundle"
	testServiceAccount = "system:serviceaccount:allodium-compute:allodium-warehouse"
	testWarehouseToken = "warehouse-token-9c1e" //nolint:gosec // a test fixture, not a credential
	testOwnToken       = "verifier-token-4b2d"  //nolint:gosec // a test fixture, not a credential
)

// fakeAPIServer is a Kubernetes API server that answers TokenReviews with
// status for any token, or with code when it is set, and records what it
// was sent.
type fakeAPIServer struct {
	srv *httptest.Server

	mu       sync.Mutex
	code     int
	status   map[string]any
	reviews  int
	bearers  []string
	lastSpec tokenReviewSpec
}

func newFakeAPIServer(t *testing.T) *fakeAPIServer {
	t.Helper()
	f := &fakeAPIServer{status: acceptedStatus("coordinator-0")}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func acceptedStatus(pod string) map[string]any {
	return map[string]any{
		"authenticated": true,
		"audiences":     []string{testAudience},
		"user": map[string]any{
			"username": testServiceAccount,
			"uid":      "f1d0",
			"groups":   []string{"system:serviceaccounts", "system:authenticated"},
			"extra": map[string][]string{
				"authentication.kubernetes.io/pod-name": {pod},
				"authentication.kubernetes.io/pod-uid":  {"0a1b"},
			},
		},
	}
}

func (f *fakeAPIServer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reviews++
	f.bearers = append(f.bearers, r.Header.Get("Authorization"))
	if r.Method != http.MethodPost || r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "unexpected request", http.StatusBadRequest)
		return
	}
	var in tokenReview
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.APIVersion != "authentication.k8s.io/v1" || in.Kind != "TokenReview" {
		http.Error(w, "bad review", http.StatusBadRequest)
		return
	}
	f.lastSpec = in.Spec
	if f.code != 0 {
		http.Error(w, "boom", f.code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "status": f.status})
}

func (f *fakeAPIServer) set(code int, status map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.code, f.status = code, status
}

func (f *fakeAPIServer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reviews
}

// caFile writes the server's certificate as a PEM CA file.
func (f *fakeAPIServer) caFile(t *testing.T) string {
	t.Helper()
	return writeTemp(t, "ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw})))
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *fakeAPIServer) reviewer(t *testing.T) *Reviewer {
	t.Helper()
	return NewReviewer(ReviewerConfig{
		APIServer:      f.srv.URL,
		CAFile:         f.caFile(t),
		TokenFile:      writeTemp(t, "token", testOwnToken+"\n"),
		Audience:       testAudience,
		ServiceAccount: testServiceAccount,
	})
}

func TestReviewer(t *testing.T) {
	withUser := func(edit func(s map[string]any)) map[string]any {
		s := acceptedStatus("coordinator-0")
		edit(s)
		return s
	}
	tests := []struct {
		name    string
		code    int
		status  map[string]any
		wantPod string
		refused bool
	}{
		{name: "accepted", status: acceptedStatus("coordinator-0"), wantPod: "coordinator-0"},
		{
			name: "another service account", refused: true,
			status: withUser(func(s map[string]any) {
				s["user"].(map[string]any)["username"] = "system:serviceaccount:allodium-compute:default"
			}),
		},
		{
			name: "another namespace's warehouse account", refused: true,
			status: withUser(func(s map[string]any) {
				s["user"].(map[string]any)["username"] = "system:serviceaccount:other:allodium-warehouse"
			}),
		},
		{name: "another audience", refused: true, status: withUser(func(s map[string]any) { s["audiences"] = []string{"https://kubernetes.default.svc"} })},
		{name: "no audience", refused: true, status: withUser(func(s map[string]any) { delete(s, "audiences") })},
		{name: "not authenticated", refused: true, status: map[string]any{"authenticated": false, "error": "token expired"}},
		{name: "authenticated false with a user", refused: true, status: withUser(func(s map[string]any) { s["authenticated"] = false })},
		{
			name: "not bound to a pod", refused: true,
			status: withUser(func(s map[string]any) {
				delete(s["user"].(map[string]any)["extra"].(map[string][]string), "authentication.kubernetes.io/pod-name")
			}),
		},
		{
			name: "an empty pod name", refused: true,
			status: withUser(func(s map[string]any) {
				s["user"].(map[string]any)["extra"].(map[string][]string)["authentication.kubernetes.io/pod-name"] = []string{""}
			}),
		},
		{name: "the API server fails", code: http.StatusInternalServerError},
		{name: "the verifier may not review", code: http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeAPIServer(t)
			api.set(tc.code, tc.status)
			pod, err := api.reviewer(t).Review(t.Context(), testWarehouseToken)
			switch {
			case tc.wantPod != "":
				if err != nil || pod != tc.wantPod {
					t.Fatalf("Review = %q, %v; want %q", pod, err, tc.wantPod)
				}
			case tc.refused:
				if !errors.Is(err, ErrRefused) {
					t.Fatalf("Review = %q, %v; want ErrRefused", pod, err)
				}
			default:
				if err == nil || errors.Is(err, ErrRefused) {
					t.Fatalf("Review = %q, %v; want an error that is not a refusal", pod, err)
				}
			}
			if err != nil && strings.Contains(err.Error(), testWarehouseToken) || err != nil && strings.Contains(err.Error(), testOwnToken) {
				t.Fatalf("error %q carries a token", err)
			}
			if api.lastSpec.Token != testWarehouseToken || len(api.lastSpec.Audiences) != 1 || api.lastSpec.Audiences[0] != testAudience {
				t.Fatalf("review spec = %+v", api.lastSpec)
			}
		})
	}
}

// The verifier's own token is read for every review, since the kubelet
// rotates it in place, and a missing one fails the review, not open.
func TestReviewerRereadsItsOwnToken(t *testing.T) {
	api := newFakeAPIServer(t)
	tokenFile := writeTemp(t, "token", "first-token")
	r := NewReviewer(ReviewerConfig{APIServer: api.srv.URL, CAFile: api.caFile(t), TokenFile: tokenFile, Audience: testAudience, ServiceAccount: testServiceAccount})
	if _, err := r.Review(t.Context(), testWarehouseToken); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("rotated-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Review(t.Context(), testWarehouseToken); err != nil {
		t.Fatal(err)
	}
	api.mu.Lock()
	bearers := append([]string(nil), api.bearers...)
	api.mu.Unlock()
	if len(bearers) != 2 || bearers[0] != "Bearer first-token" || bearers[1] != "Bearer rotated-token" {
		t.Fatalf("the API server saw %q", bearers)
	}

	for name, content := range map[string]*string{"empty": new(string), "missing": nil} {
		t.Run(name, func(t *testing.T) {
			if content == nil {
				_ = os.Remove(tokenFile)
			} else if err := os.WriteFile(tokenFile, []byte(*content), 0o600); err != nil {
				t.Fatal(err)
			}
			before := api.count()
			_, err := r.Review(t.Context(), testWarehouseToken)
			if err == nil || errors.Is(err, ErrRefused) || api.count() != before {
				t.Fatalf("Review = %v after %d calls; want an unknown verdict without calling", err, api.count()-before)
			}
			if strings.Contains(err.Error(), filepath.Dir(tokenFile)) {
				t.Fatalf("error %q names the path", err)
			}
		})
	}
}

// Only the CA file vouches for the API server: a server it did not sign is
// never sent the token.
func TestReviewerTrustsOnlyItsCAFile(t *testing.T) {
	api := newFakeAPIServer(t)
	for name, ca := range map[string]string{
		"another CA":   writeTemp(t, "ca.crt", selfSignedPEM(t)),
		"no PEM":       writeTemp(t, "ca.crt", "not a certificate"),
		"missing file": filepath.Join(t.TempDir(), "ca.crt"),
	} {
		t.Run(name, func(t *testing.T) {
			r := NewReviewer(ReviewerConfig{APIServer: api.srv.URL, CAFile: ca, TokenFile: writeTemp(t, "token", testOwnToken), Audience: testAudience, ServiceAccount: testServiceAccount})
			_, err := r.Review(t.Context(), testWarehouseToken)
			if err == nil || errors.Is(err, ErrRefused) {
				t.Fatalf("Review = %v, want an unknown verdict", err)
			}
			if api.count() != 0 {
				t.Fatal("the token reached a server the CA does not vouch for")
			}
		})
	}
}

// selfSignedPEM is a CA certificate that signed nothing the tests serve:
// every httptest server shares one built-in certificate.
func selfSignedPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "another CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// A review is bounded, so a hung API server costs a 503, not a hung poll.
func TestReviewerTimesOut(t *testing.T) {
	release := make(chan struct{})
	hung := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer hung.Close()
	defer close(release)
	ca := writeTemp(t, "ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hung.Certificate().Raw})))
	r := NewReviewer(ReviewerConfig{APIServer: hung.URL, CAFile: ca, TokenFile: writeTemp(t, "token", testOwnToken), Audience: testAudience, ServiceAccount: testServiceAccount, Timeout: 50 * time.Millisecond})
	start := time.Now()
	_, err := r.Review(t.Context(), testWarehouseToken)
	if err == nil || errors.Is(err, ErrRefused) || time.Since(start) > 5*time.Second {
		t.Fatalf("Review = %v after %s, want an unknown verdict within the timeout", err, time.Since(start))
	}
}

// Through the handler: a token the API server accepts gets the bundle, a
// refused one 401, an API server failure 503, and an accepted token is not
// reviewed again within the TTL while a refused one is reviewed each time.
func TestHandlerAuthenticatesByTokenReview(t *testing.T) {
	api := newFakeAPIServer(t)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	auth := NewAuthenticator(api.reviewer(t), AuthenticatorConfig{Log: log})
	h := NewHandler(HandlerConfig{Cache: builtCache(t, &fakeSource{recs: euFilter}), Auth: auth, Log: log})
	bearer := map[string]string{"Authorization": "Bearer " + testWarehouseToken}

	for range 3 {
		if rec := get(t, h, "GET", Path, bearer); rec.Code != http.StatusOK {
			t.Fatalf("accepted token = %d, want 200", rec.Code)
		}
	}
	if api.count() != 1 {
		t.Fatalf("%d reviews for three polls with one token, want 1", api.count())
	}

	api.set(0, map[string]any{"authenticated": false})
	other := map[string]string{"Authorization": "Bearer another-token"}
	for range 2 {
		if rec := get(t, h, "GET", Path, other); rec.Code != http.StatusUnauthorized {
			t.Fatalf("refused token = %d, want 401", rec.Code)
		}
	}
	if api.count() != 3 {
		t.Fatalf("%d reviews, want each refusal reviewed afresh", api.count())
	}

	api.set(http.StatusInternalServerError, nil)
	if rec := get(t, h, "GET", Path, map[string]string{"Authorization": "Bearer third-token"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("API server failing = %d, want 503", rec.Code)
	}
	if rec := get(t, h, "GET", Path, bearer); rec.Code != http.StatusOK {
		t.Fatalf("a remembered token while the API server fails = %d, want 200", rec.Code)
	}
	for _, s := range []string{testWarehouseToken, "another-token", "third-token", testOwnToken} {
		if strings.Contains(logs.String(), s) {
			t.Fatalf("logs carry a token: %s", logs.String())
		}
	}
	if strings.Count(logs.String(), "pod=coordinator-0") != 1 {
		t.Fatalf("the accepted pod is not logged exactly once: %s", logs.String())
	}
}
