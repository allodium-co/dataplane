package run

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/allodium-co/dataplane/internal/authz/activityapi"
	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
	"github.com/allodium-co/dataplane/internal/authz/catalogapi"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/netcanary"
	"github.com/allodium-co/dataplane/internal/authz/polaris"
	"github.com/allodium-co/dataplane/internal/authz/rulebundle"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
	"github.com/allodium-co/dataplane/internal/authz/sparkgate"
	"github.com/allodium-co/dataplane/internal/authz/trinodryrun"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls/valkeytlstest"
)

type fakeReady bool

func (f fakeReady) Ready() bool { return bool(f) }

type fakePinger struct{ err error }

func (f fakePinger) Ping(context.Context) error { return f.err }

func TestHealthHandlers(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		ready      bool
		pingErr    error
		wantStatus int
	}{
		{name: "healthz ignores dependencies", path: "/healthz", ready: false, pingErr: errors.New("down"), wantStatus: http.StatusOK},
		{name: "ready", path: "/readyz", ready: true, wantStatus: http.StatusOK},
		{name: "keys not ready", path: "/readyz", ready: false, wantStatus: http.StatusServiceUnavailable},
		{name: "valkey down", path: "/readyz", ready: true, pingErr: errors.New("down"), wantStatus: http.StatusServiceUnavailable},
		{name: "unknown path", path: "/metrics", ready: true, wantStatus: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mux := newHealthMux(fakeReady(tc.ready), fakePinger{err: tc.pingErr})
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, http.NoBody))
			if rec.Code != tc.wantStatus {
				t.Fatalf("GET %s = %d, want %d", tc.path, rec.Code, tc.wantStatus)
			}
		})
	}
}

// denyAll is a checker that denies every request with a fixed reason.
type denyAll struct{}

func (denyAll) Check(context.Context, domain.Request) domain.Decision {
	return domain.Decision{Status: http.StatusUnauthorized, Reason: domain.ReasonMissingToken}
}

func localListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func httpGet(t *testing.T, url string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestServeAnswersAndShutsDown(t *testing.T) {
	ls := listeners{
		grpc: localListener(t), health: localListener(t), activity: localListener(t),
		catalogs: localListener(t), kernelIdP: localListener(t), ruleBundle: localListener(t),
	}
	ping := &fakePinger{}
	catalogs := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	kernelIdP := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	activity := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNonAuthoritativeInfo) })
	ruleBundle := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusPartialContent) })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, ls, denyAll{}, fakeReady(true), ping, catalogs, kernelIdP, activity, ruleBundle)
	}()

	conn, err := grpc.NewClient(ls.grpc.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	resp, err := authv3.NewAuthorizationClient(conn).Check(t.Context(), &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
			Http: &authv3.AttributeContext_HttpRequest{Method: "GET", Host: "wh-1.example.com", Path: "/"},
		}},
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if resp.GetDeniedResponse().GetBody() != string(domain.ReasonMissingToken) {
		t.Fatalf("response = %v", resp)
	}

	base := "http://" + ls.health.Addr().String()
	if got := httpGet(t, base+"/healthz"); got != http.StatusOK {
		t.Fatalf("/healthz = %d", got)
	}
	if got := httpGet(t, base+"/readyz"); got != http.StatusOK {
		t.Fatalf("/readyz = %d", got)
	}
	if got := httpGet(t, "http://"+ls.catalogs.Addr().String()+"/"); got != http.StatusTeapot {
		t.Fatalf("catalog list server = %d, want the catalogs handler's answer", got)
	}
	if got := httpGet(t, "http://"+ls.kernelIdP.Addr().String()+"/token"); got != http.StatusAccepted {
		t.Fatalf("kernel IdP server = %d, want the kernel IdP handler's answer", got)
	}
	if got := httpGet(t, "http://"+ls.activity.Addr().String()+activityapi.Path); got != http.StatusNonAuthoritativeInfo {
		t.Fatalf("activity server = %d, want the activity handler's answer", got)
	}
	if got := httpGet(t, "http://"+ls.ruleBundle.Addr().String()+rulebundle.Path); got != http.StatusPartialContent {
		t.Fatalf("rule bundle server = %d, want the rule bundle handler's answer", got)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve after cancel = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

func TestServeReturnsServerFailure(t *testing.T) {
	health := localListener(t)
	_ = health.Close() // Serve fails at once on a closed listener
	ls := listeners{grpc: localListener(t), health: health, activity: localListener(t)}
	err := serve(t.Context(), ls, denyAll{}, fakeReady(true), fakePinger{}, nil, nil, http.NotFoundHandler(), nil)
	if err == nil {
		t.Fatal("serve must return the failed server's error")
	}
}

func TestServeWithoutTheCatalogList(t *testing.T) {
	ls := listeners{grpc: localListener(t), health: localListener(t), activity: localListener(t)}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := serve(ctx, ls, denyAll{}, fakeReady(true), fakePinger{}, nil, nil, http.NotFoundHandler(), nil); err != nil {
		t.Fatalf("serve = %v, want nil", err)
	}
}

// runEnv is a full environment on a Valkey that serves TLS only, as the
// chart runs it, with the CA that signs its certificate mounted.
func runEnv(t *testing.T) map[string]string {
	t.Helper()
	ca := valkeytlstest.NewCA(t, "valkey-ca")
	mr := valkeytlstest.Run(t, ca)
	env := baseEnv()
	env["AUTHZ_VALKEY_ADDR"] = mr.Addr()
	env["AUTHZ_VALKEY_CA_FILE"] = ca.WriteFile(t)
	env["AUTHZ_GRPC_ADDR"] = "127.0.0.1:0"
	env["AUTHZ_HEALTH_ADDR"] = "127.0.0.1:0"
	env["AUTHZ_ACTIVITY_ADDR"] = "127.0.0.1:0"
	return env
}

func TestMainExitCode(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()

	t.Run("runs and stops cleanly", func(t *testing.T) {
		if code := Main(cancelled, getenvFrom(runEnv(t))); code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
	})
	t.Run("invalid config", func(t *testing.T) {
		if code := Main(cancelled, getenvFrom(map[string]string{})); code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
	})
	t.Run("port cannot be bound", func(t *testing.T) {
		env := runEnv(t)
		env["AUTHZ_GRPC_ADDR"] = "256.0.0.1:1"
		if code := Main(cancelled, getenvFrom(env)); code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
	})
}

func TestRunWiringErrors(t *testing.T) {
	valid, err := LoadConfig(getenvFrom(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	valid.ValkeyCAFile = valkeytlstest.NewCA(t, "valkey-ca").WriteFile(t)
	tests := []struct {
		name string
		edit func(cfg *Config)
		want string
	}{
		{name: "unusable static keys", edit: func(cfg *Config) { cfg.JWKSJSON = `{"keys":[]}` }, want: "AUTHZ_JWKS_JSON"},
		{
			name: "valkey CA file missing",
			edit: func(cfg *Config) { cfg.ValkeyCAFile = filepath.Join(t.TempDir(), "nope") },
			want: "AUTHZ_VALKEY_CA_FILE",
		},
		{
			name: "valkey CA file without a certificate",
			edit: func(cfg *Config) { cfg.ValkeyCAFile = writeFile(t, "not a certificate\n") },
			want: "AUTHZ_VALKEY_CA_FILE",
		},
		{name: "invalid policy", edit: func(cfg *Config) { cfg.Policy.Issuer = "" }, want: "issuer is required"},
		{
			name: "invalid catalog host",
			edit: func(cfg *Config) {
				cfg.IdentitySync = IdentitySyncConfig{CatalogHost: "Catalog:443", PolarisURL: "http://polaris:8181", CredentialFile: "/c"}
			},
			want: "AUTHZ_CATALOG_HOST",
		},
		{
			name: "health port cannot be bound",
			edit: func(cfg *Config) { cfg.GRPCAddr, cfg.HealthAddr = "127.0.0.1:0", "256.0.0.1:1" },
			want: "AUTHZ_HEALTH_ADDR",
		},
		{
			name: "activity port cannot be bound",
			edit: func(cfg *Config) {
				cfg.GRPCAddr, cfg.HealthAddr, cfg.ActivityAddr = "127.0.0.1:0", "127.0.0.1:0", "256.0.0.1:1"
			},
			want: "AUTHZ_ACTIVITY_ADDR",
		},
		{
			name: "catalog list port cannot be bound",
			edit: func(cfg *Config) {
				cfg.GRPCAddr, cfg.HealthAddr = "127.0.0.1:0", "127.0.0.1:0"
				cfg.IdentitySync = IdentitySyncConfig{
					CatalogHost: "catalog.acme.internal", PolarisURL: "http://polaris:8181", CredentialFile: "/c",
					CatalogsAddr: "256.0.0.1:1",
				}
			},
			want: "AUTHZ_CATALOGS_ADDR",
		},
		{
			name: "kernel IdP port cannot be bound",
			edit: func(cfg *Config) {
				cfg.GRPCAddr, cfg.HealthAddr = "127.0.0.1:0", "127.0.0.1:0"
				cfg.KernelIdP = testKernelIdP("256.0.0.1:1")
			},
			want: "AUTHZ_KERNEL_IDP_ADDR",
		},
		{
			name: "kernel IdP port cannot be bound with the catalog list",
			edit: func(cfg *Config) {
				cfg.GRPCAddr, cfg.HealthAddr = "127.0.0.1:0", "127.0.0.1:0"
				cfg.IdentitySync = IdentitySyncConfig{
					CatalogHost: "catalog.acme.internal", PolarisURL: "http://polaris:8181", CredentialFile: "/c",
					CatalogsAddr: "127.0.0.1:0",
				}
				cfg.KernelIdP = testKernelIdP("256.0.0.1:1")
			},
			want: "AUTHZ_KERNEL_IDP_ADDR",
		},
		{
			name: "rule bundle port cannot be bound",
			edit: func(cfg *Config) {
				cfg.GRPCAddr, cfg.HealthAddr = "127.0.0.1:0", "127.0.0.1:0"
				cfg.KernelIdP = testKernelIdP("127.0.0.1:0")
				cfg.RuleBundle = testRuleBundle(t, "256.0.0.1:1")
			},
			want: "AUTHZ_RULE_BUNDLE_ADDR",
		},
		{
			name: "kernel IdP CA file missing",
			edit: func(cfg *Config) {
				cfg.JWKSCAFile = filepath.Join(t.TempDir(), "nope")
				cfg.KernelIdP = testKernelIdP("127.0.0.1:0")
			},
			want: "AUTHZ_JWKS_CA_FILE",
		},
		{
			name: "rule bundle salt key file missing",
			edit: func(cfg *Config) {
				cfg.RuleBundle = testRuleBundle(t, "127.0.0.1:0")
				cfg.RuleBundle.SaltKeyFile = filepath.Join(t.TempDir(), "nope")
			},
			want: "AUTHZ_RULE_BUNDLE_SALT_KEY_FILE",
		},
		{
			name: "rule bundle salt key file empty",
			edit: func(cfg *Config) {
				cfg.RuleBundle = testRuleBundle(t, "127.0.0.1:0")
				cfg.RuleBundle.SaltKeyFile = writeFile(t, " \n")
			},
			want: "AUTHZ_RULE_BUNDLE_SALT_KEY_FILE",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			cfg.ActivityAddr = "127.0.0.1:0"
			tc.edit(&cfg)
			if err := Run(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Run err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

// Both stores reach Valkey over TLS when the CA file holds the CA that
// signs its certificate, and neither does when it holds another.
func TestNewValkeyStores(t *testing.T) {
	ca := valkeytlstest.NewCA(t, "valkey-ca")
	mr := valkeytlstest.Run(t, ca)
	tests := []struct {
		name   string
		caFile string
		wantOK bool
	}{
		{name: "the signing CA", caFile: ca.WriteFile(t), wantOK: true},
		{name: "another CA", caFile: valkeytlstest.NewCA(t, "valkey-ca").WriteFile(t)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stores, err := newValkeyStores(Config{ValkeyAddr: mr.Addr(), ValkeyCAFile: tc.caFile})
			if err != nil {
				t.Fatalf("newValkeyStores: %v", err)
			}
			defer stores.close()
			for name, p := range map[string]pinger{"replay": stores.replay, "tools": stores.tools} {
				if err := p.Ping(t.Context()); (err == nil) != tc.wantOK {
					t.Errorf("%s store ping: err = %v, want ok %v", name, err, tc.wantOK)
				}
			}
		})
	}
}

func TestNewKeySourceLive(t *testing.T) {
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(testJWKS))
	}))
	defer idp.Close()
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, pemCert(idp), 0o600); err != nil {
		t.Fatal(err)
	}

	src, err := newKeySource(Config{JWKSURI: idp.URL, JWKSCAFile: caFile}, os.ReadFile)
	if err != nil {
		t.Fatalf("newKeySource: %v", err)
	}
	if _, err := src.KeySet(t.Context()); err != nil {
		t.Fatalf("live fetch through the CA bundle: %v", err)
	}
	if !src.Ready() {
		t.Fatal("ready after a good fetch")
	}

	if _, err := newKeySource(Config{JWKSURI: idp.URL}, os.ReadFile); err != nil {
		t.Fatalf("system roots: %v", err)
	}

	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{name: "missing CA file", cfg: Config{JWKSURI: idp.URL, JWKSCAFile: filepath.Join(t.TempDir(), "nope")}, want: "AUTHZ_JWKS_CA_FILE"},
		{name: "CA file without PEM", cfg: Config{JWKSURI: idp.URL, JWKSCAFile: writeFile(t, "garbage")}, want: "AUTHZ_JWKS_CA_FILE"},
		{name: "bad uri", cfg: Config{JWKSURI: "http://idp"}, want: "AUTHZ_JWKS_URI"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newKeySource(tc.cfg, os.ReadFile); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func pemCert(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// recordingTarget records EnableIdentitySync calls.
type recordingTarget struct {
	calls []string
	sync  *app.IdentitySync
	err   error
}

func (r *recordingTarget) EnableIdentitySync(host string, sync *app.IdentitySync) error {
	r.calls = append(r.calls, host)
	r.sync = sync
	return r.err
}

func TestEnableIdentitySync(t *testing.T) {
	enabled := IdentitySyncConfig{
		CatalogHost:    "catalog.lakehouse.acme.internal",
		PolarisURL:     "http://polaris:8181",
		CredentialFile: filepath.Join(t.TempDir(), "not-yet-written"),
	}

	t.Run("disabled when not configured", func(t *testing.T) {
		target := &recordingTarget{}
		catalogs, err := enableIdentitySync(target, IdentitySyncConfig{}, noTokens{}, http.NotFoundHandler(), rulesSetup{})
		if err != nil {
			t.Fatal(err)
		}
		if len(target.calls) != 0 || catalogs != nil {
			t.Fatalf("EnableIdentitySync called %v, catalogs handler %v", target.calls, catalogs)
		}
	})
	t.Run("enabled when configured, before the credential exists", func(t *testing.T) {
		target := &recordingTarget{}
		catalogs, err := enableIdentitySync(target, enabled, noTokens{}, http.NotFoundHandler(), rulesSetup{})
		if err != nil {
			t.Fatal(err)
		}
		if len(target.calls) != 1 || target.calls[0] != enabled.CatalogHost || target.sync == nil {
			t.Fatalf("calls = %v, sync = %v", target.calls, target.sync)
		}
		if catalogs == nil {
			t.Fatal("no catalog list handler")
		}
	})
	t.Run("accepted by the real checker", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(baseEnv()))
		if err != nil {
			t.Fatal(err)
		}
		keys, err := newKeySource(cfg, os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		checker, err := app.NewChecker(cfg.Policy, keys, fakeReplay{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := enableIdentitySync(checker, enabled, noTokens{}, http.NotFoundHandler(), rulesSetup{}); err != nil {
			t.Fatal(err)
		}
	})

	tests := []struct {
		name   string
		edit   func(cfg *IdentitySyncConfig)
		target *recordingTarget
		want   string
	}{
		{name: "bad url", edit: func(cfg *IdentitySyncConfig) { cfg.PolarisURL = "ftp://polaris" }, target: &recordingTarget{}, want: "AUTHZ_POLARIS_URL"},
		{name: "negative ttl", edit: func(cfg *IdentitySyncConfig) { cfg.TTL = -time.Second }, target: &recordingTarget{}, want: "AUTHZ_IDENTITY_SYNC_TTL"},
		{name: "host refused", edit: func(*IdentitySyncConfig) {}, target: &recordingTarget{err: errors.New("bad host")}, want: "AUTHZ_CATALOG_HOST: bad host"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := enabled
			tc.edit(&cfg)
			if _, err := enableIdentitySync(tc.target, cfg, noTokens{}, http.NotFoundHandler(), rulesSetup{}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

// noTokens verifies no token.
type noTokens struct{}

func (noTokens) AdminClaims(context.Context, string) (catalogapi.AdminClaims, error) {
	return catalogapi.AdminClaims{}, catalogapi.ErrInvalidToken
}

func (noTokens) Identity(context.Context, string) (string, string, error) {
	return "", "", catalogapi.ErrInvalidToken
}

type fakeReplay struct{}

// fakeArmer counts Arm calls and answers each with left and err.
type fakeArmer struct {
	mu    sync.Mutex
	calls int
	ttls  []time.Duration
	left  time.Duration
	err   error
}

func (f *fakeArmer) Arm(_ context.Context, ttl time.Duration) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.ttls = append(f.ttls, ttl)
	return f.left, f.err
}

func (f *fakeArmer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// Arming starts at once, repeats every interval with the replay TTL, and
// stop returns only once it has stopped calling the store, so the store can
// be closed after.
func TestStartArming(t *testing.T) {
	store := &fakeArmer{}
	stop := startArming(t.Context(), store, 2*time.Minute, time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
	deadline := time.Now().Add(5 * time.Second)
	for store.count() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("Arm called %d times in 5s, want it repeated", store.count())
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	after := store.count()
	time.Sleep(10 * time.Millisecond)
	if store.count() != after {
		t.Fatal("Arm called after stop returned")
	}
	if store.ttls[0] != 2*time.Minute {
		t.Fatalf("Arm ttl = %v, want the replay TTL", store.ttls[0])
	}
}

// Arming stops with the context it was started with, without logging the
// cancellation as a failure.
func TestKeepArmedStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var buf bytes.Buffer
	store := &fakeArmer{err: context.Canceled}
	keepArmed(ctx, store, time.Minute, time.Hour, slog.New(slog.NewTextHandler(&buf, nil)))
	if store.count() != 1 || buf.Len() != 0 {
		t.Fatalf("calls = %d, log = %q; want one call and no log", store.count(), buf.String())
	}
}

// Arming logs what changes, not every tick: the first of a run of
// failures, and the start of a warming window.
func TestArmWatchLogsChanges(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var w armWatch
	steps := []struct {
		left time.Duration
		err  error
		want string // "" means no line
	}{
		{left: 0},
		{err: errors.New("replay: arm: i/o timeout"), want: "cannot arm the replay store"},
		{err: errors.New("replay: arm: i/o timeout")},
		{left: 125 * time.Second, want: "replay store is warming"},
		{left: 120 * time.Second},
		{err: errors.New("replay: arm: i/o timeout"), want: "cannot arm the replay store"},
		{left: 100 * time.Second},
		{left: 0},
		{left: 125 * time.Second, want: "replay store is warming"},
	}
	for i, s := range steps {
		buf.Reset()
		w.observe(log, s.left, s.err)
		if got := buf.String(); (s.want == "") != (got == "") || !strings.Contains(got, s.want) {
			t.Fatalf("step %d: log = %q, want %q", i, got, s.want)
		}
	}
}

func (fakeReplay) Claim(context.Context, string, string, time.Duration, int) (domain.ProofClaim, error) {
	return domain.ProofClaim{Outcome: domain.ClaimFirstUse}, nil
}

func TestMainStartsWithIdentitySyncBeforeTheCredentialExists(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	env := runEnv(t)
	env["AUTHZ_CATALOG_HOST"] = "catalog.lakehouse.acme.internal"
	env["AUTHZ_POLARIS_URL"] = "http://127.0.0.1:1"
	env["AUTHZ_POLARIS_CREDENTIAL_FILE"] = filepath.Join(t.TempDir(), "missing")
	env["AUTHZ_CATALOGS_ADDR"] = "127.0.0.1:0"
	if code := Main(cancelled, getenvFrom(env)); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
}

// fakePolarisCatalogs issues a service token and answers the catalog listing
// with code and body.
func fakePolarisCatalogs(t *testing.T, code int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/catalog/v1/oauth/tokens" {
			_, _ = w.Write([]byte(`{"access_token":"svc","expires_in":3600}`))
			return
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCatalogDirectory(t *testing.T) {
	cred := writeFile(t, "id:secret")
	t.Run("converts the listing", func(t *testing.T) {
		srv := fakePolarisCatalogs(t, http.StatusOK, `{"catalogs":[{"name":"sales","type":"INTERNAL","properties":{"k":"v"},"storageConfigInfo":{}}]}`)
		client, err := polaris.New(srv.URL, cred, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := catalogDirectory{client}.ListCatalogs(t.Context())
		want := []app.Catalog{{Name: "sales", Type: "INTERNAL", Properties: map[string]string{"k": "v"}}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("ListCatalogs = %#v, %v; want %#v", got, err, want)
		}
	})
	t.Run("passes the error on", func(t *testing.T) {
		srv := fakePolarisCatalogs(t, http.StatusInternalServerError, "")
		client, err := polaris.New(srv.URL, cred, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := (catalogDirectory{client}).ListCatalogs(t.Context()); err == nil || got != nil {
			t.Fatalf("ListCatalogs = %v, %v; want an error", got, err)
		}
	})
}

// fakePolarisRoles issues a service token, answers a role create with
// create and a role read with read and readBody.
func fakePolarisRoles(t *testing.T, create, read int, readBody string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/catalog/v1/oauth/tokens":
			_, _ = w.Write([]byte(`{"access_token":"svc","expires_in":3600}`))
		case r.Method == http.MethodPost:
			w.WriteHeader(create)
		default:
			w.WriteHeader(read)
			_, _ = w.Write([]byte(readBody))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGroupDirectory(t *testing.T) {
	cred := writeFile(t, "id:secret")
	tests := []struct {
		name        string
		srv         *httptest.Server
		wantCreated bool
		wantErr     func(error) bool
	}{
		{
			name:        "created",
			srv:         fakePolarisRoles(t, http.StatusCreated, 0, ""),
			wantCreated: true,
			wantErr:     func(err error) bool { return err == nil },
		},
		{
			name:    "not managed becomes the handler's error",
			srv:     fakePolarisRoles(t, http.StatusConflict, http.StatusOK, `{"name":"analysts","properties":{}}`),
			wantErr: func(err error) bool { return errors.Is(err, catalogapi.ErrRoleNotManaged) },
		},
		{
			name: "other errors pass on",
			srv:  fakePolarisRoles(t, http.StatusInternalServerError, 0, ""),
			wantErr: func(err error) bool {
				return err != nil && !errors.Is(err, catalogapi.ErrRoleNotManaged)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, err := polaris.New(tc.srv.URL, cred, nil)
			if err != nil {
				t.Fatal(err)
			}
			created, err := groupDirectory{client}.CreateManagedRole(t.Context(), "analysts")
			if created != tc.wantCreated || !tc.wantErr(err) {
				t.Fatalf("CreateManagedRole = %v, %v", created, err)
			}
		})
	}
}

func TestIdentityStoreCreateManagedRole(t *testing.T) {
	cred := writeFile(t, "id:secret")
	tests := []struct {
		name        string
		srv         *httptest.Server
		wantCreated bool
		wantErr     func(error) bool
	}{
		{
			name:        "created",
			srv:         fakePolarisRoles(t, http.StatusCreated, 0, ""),
			wantCreated: true,
			wantErr:     func(err error) bool { return err == nil },
		},
		{
			name:    "exists marked",
			srv:     fakePolarisRoles(t, http.StatusConflict, http.StatusOK, `{"name":"analysts","properties":{"allodium.idp-group":"true"}}`),
			wantErr: func(err error) bool { return err == nil },
		},
		{
			name:    "not managed becomes the sync's error",
			srv:     fakePolarisRoles(t, http.StatusConflict, http.StatusOK, `{"name":"analysts","properties":{}}`),
			wantErr: func(err error) bool { return errors.Is(err, app.ErrRoleNotManaged) },
		},
		{
			name: "other errors pass on",
			srv:  fakePolarisRoles(t, http.StatusInternalServerError, 0, ""),
			wantErr: func(err error) bool {
				return err != nil && !errors.Is(err, app.ErrRoleNotManaged)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, err := polaris.New(tc.srv.URL, cred, nil)
			if err != nil {
				t.Fatal(err)
			}
			created, err := identityStore{client}.CreateManagedRole(t.Context(), "analysts")
			if created != tc.wantCreated || !tc.wantErr(err) {
				t.Fatalf("CreateManagedRole = %v, %v", created, err)
			}
		})
	}
}

type pathCase struct {
	path, want string
	code       int
}

func serveGET(t *testing.T, h http.Handler, tests []pathCase) {
	t.Helper()
	for _, tc := range tests {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, http.NoBody))
		if rec.Code != tc.code || (tc.want != "" && rec.Body.String() != tc.want) {
			t.Errorf("GET %s = %d %q, want %d %q", tc.path, rec.Code, rec.Body, tc.code, tc.want)
		}
	}
}

func answer(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
}

var rulesPaths = []string{catalogapi.RulesPath, catalogapi.RulesExportPath, catalogapi.RulesImportPath, catalogapi.RulesHistoryPath, catalogapi.RulesStatusPath}

func TestGatewayAPIRoutesEachPath(t *testing.T) {
	tests := []pathCase{
		{path: catalogapi.Path, want: "catalogs", code: http.StatusOK},
		{path: catalogapi.GroupsPath, want: "groups", code: http.StatusOK},
		{path: catalogapi.SignInPath, want: "sign-in", code: http.StatusOK},
		{path: catalogapi.GroupsPath + "/x", code: http.StatusNotFound},
		{path: catalogapi.SignInPath + "/x", code: http.StatusNotFound},
		{path: catalogapi.RulesPath + "/x", code: http.StatusNotFound},
		{path: catalogapi.RulesPath + "/", code: http.StatusNotFound},
		{path: "/api/allodium/v1/", code: http.StatusNotFound},
		{path: "/healthz", code: http.StatusNotFound},
	}
	t.Run("with the rules API", func(t *testing.T) {
		withRules := slices.Clone(tests)
		for _, p := range rulesPaths {
			withRules = append(withRules, pathCase{path: p, want: "rules", code: http.StatusOK})
		}
		serveGET(t, gatewayAPI(answer("catalogs"), answer("groups"), answer("sign-in"), answer("rules")), withRules)
	})
	t.Run("without it the rules paths are 404", func(t *testing.T) {
		withoutRules := slices.Clone(tests)
		for _, p := range rulesPaths {
			withoutRules = append(withoutRules, pathCase{path: p, code: http.StatusNotFound})
		}
		serveGET(t, gatewayAPI(answer("catalogs"), answer("groups"), answer("sign-in"), nil), withoutRules)
	})
}

func TestEnableIdentitySyncServesGroups(t *testing.T) {
	cfg := IdentitySyncConfig{
		CatalogHost:       "catalog.lakehouse.acme.internal",
		PolarisURL:        "http://127.0.0.1:1",
		CredentialFile:    filepath.Join(t.TempDir(), "not-yet-written"),
		CatalogAdminGroup: "lakehouse-admins",
	}
	signIn := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	h, err := enableIdentitySync(&recordingTarget{}, cfg, noTokens{}, signIn, rulesSetup{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, catalogapi.GroupsPath, http.NoBody)
	req.Header.Set("Authorization", "Bearer forged")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET groups with a token that does not verify = %d, want 401", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, catalogapi.SignInPath, http.NoBody))
	if rec.Code != http.StatusTeapot {
		t.Fatalf("POST sign-in = %d, want the sign-in handler's answer", rec.Code)
	}
	for _, p := range rulesPaths {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, p, http.NoBody))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s with the rules API off = %d, want 404", p, rec.Code)
		}
	}
}

// fakeToolStore stores sign-in codes in memory; nothing else is used here.
type fakeToolStore struct {
	app.ToolSessionStore
	codes map[string]domain.ToolGrant
}

func (f *fakeToolStore) PutCode(_ context.Context, code string, g domain.ToolGrant, _ time.Duration) error {
	f.codes[code] = g
	return nil
}

// Tool sessions are enabled whatever else is configured: a tool host
// depends on neither the identity sync nor the catalog.
func TestNewCheckerEnablesToolSessions(t *testing.T) {
	cfg, err := LoadConfig(getenvFrom(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := newKeySource(cfg, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	tools := &fakeToolStore{codes: map[string]domain.ToolGrant{}}
	checker, err := newChecker(cfg.Policy, keys, fakeReplay{}, tools)
	if err != nil {
		t.Fatal(err)
	}
	code, err := checker.IssueSignInCode(t.Context(), "alice", "nb-7f3a", false)
	if err != nil {
		t.Fatalf("IssueSignInCode = %v", err)
	}
	if got := tools.codes[code]; got != (domain.ToolGrant{SessionID: "nb-7f3a", Subject: "alice"}) {
		t.Fatalf("stored grant = %+v", got)
	}

	if _, err := newChecker(cfg.Policy, keys, fakeReplay{}, nil); err == nil {
		t.Fatal("newChecker accepted no tool session store")
	}
	cfg.Policy.Issuer = ""
	if _, err := newChecker(cfg.Policy, keys, fakeReplay{}, tools); err == nil {
		t.Fatal("newChecker accepted an invalid policy")
	}
}

func testKernelIdP(addr string) KernelIdPConfig {
	return KernelIdPConfig{ //nolint:gosec // a public client ID and an endpoint, not credentials
		ClientID:      "dataplane-kernel-ws-7f3a",
		TokenEndpoint: "https://idp.acme.internal/realms/acme/protocol/openid-connect/token",
		Addr:          addr,
	}
}

// The route's port is bound only when the route is enabled, so a gateway
// without it has nothing listening there.
func TestListenBindsTheKernelIdPPortOnlyWhenEnabled(t *testing.T) {
	cfg := Config{GRPCAddr: "127.0.0.1:0", HealthAddr: "127.0.0.1:0", ActivityAddr: "127.0.0.1:0"}
	ls, err := listen(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	closeAll(ls.grpc, ls.health, ls.activity, ls.catalogs, ls.kernelIdP)
	if ls.kernelIdP != nil {
		t.Fatalf("kernel IdP listener %v bound while the route is off", ls.kernelIdP.Addr())
	}

	cfg.KernelIdP = testKernelIdP("127.0.0.1:0")
	ls, err = listen(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(ls.grpc, ls.health, ls.activity, ls.catalogs, ls.kernelIdP)
	if ls.kernelIdP == nil {
		t.Fatal("no kernel IdP listener while the route is on")
	}
	if ls.catalogs != nil {
		t.Fatal("catalog list listener bound without the identity sync")
	}
}

func TestHTTPServersBoundTheKernelIdPServer(t *testing.T) {
	ls := listeners{health: localListener(t), activity: localListener(t), kernelIdP: localListener(t)}
	defer closeAll(ls.health, ls.activity, ls.kernelIdP)
	servers := httpServers(ls, http.NotFoundHandler(), http.NotFoundHandler(), nil, http.NotFoundHandler(), nil)
	if len(servers) != 3 || servers[2].ln != ls.kernelIdP {
		t.Fatalf("servers = %+v, want health, the activity and the kernel IdP route", servers)
	}
	s := servers[2].srv
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 {
		t.Fatalf("kernel IdP server unbounded: %+v", s)
	}
	if s.WriteTimeout <= kernelUpstreamTimeout {
		t.Fatalf("write timeout %s must outlast the upstream timeout %s", s.WriteTimeout, kernelUpstreamTimeout)
	}
}

// The activity is always served, with every phase of a connection bounded:
// its port is on the pod network.
func TestHTTPServersAlwaysServeTheBoundedActivity(t *testing.T) {
	ls := listeners{health: localListener(t), activity: localListener(t)}
	defer closeAll(ls.health, ls.activity)
	servers := httpServers(ls, http.NotFoundHandler(), http.NotFoundHandler(), nil, nil, nil)
	if len(servers) != 2 || servers[1].ln != ls.activity {
		t.Fatalf("servers = %+v, want health and the activity", servers)
	}
	s := servers[1].srv
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 {
		t.Fatalf("activity server unbounded: %+v", s)
	}
}

func TestNewKernelIdP(t *testing.T) {
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("DPoP") != "proof" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at"}`))
	}))
	defer idp.Close()
	caFile := writeFile(t, string(pemCert(idp)))

	t.Run("off", func(t *testing.T) {
		h, err := newKernelIdP(Config{}, os.ReadFile)
		if err != nil || h != nil {
			t.Fatalf("newKernelIdP = %v, %v; want nil, nil", h, err)
		}
	})
	t.Run("relays through the CA bundle", func(t *testing.T) {
		cfg := Config{JWKSCAFile: caFile, KernelIdP: KernelIdPConfig{ClientID: "dataplane-kernel-ws", TokenEndpoint: idp.URL + "/token"}}
		h, err := newKernelIdP(cfg, os.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token",
			strings.NewReader("grant_type=refresh_token&client_id=dataplane-kernel-ws&refresh_token=rt"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", "proof")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"access_token":"at"`) {
			t.Fatalf("relay = %d %q, want the IdP's token", rec.Code, rec.Body)
		}
	})

	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{name: "CA file without PEM", cfg: Config{JWKSCAFile: writeFile(t, "garbage"), KernelIdP: testKernelIdP("")}, want: "AUTHZ_JWKS_CA_FILE"},
		{name: "missing CA file", cfg: Config{JWKSCAFile: filepath.Join(t.TempDir(), "nope"), KernelIdP: testKernelIdP("")}, want: "AUTHZ_JWKS_CA_FILE"},
		{
			name: "bad client id",
			cfg:  Config{KernelIdP: KernelIdPConfig{ClientID: "workspace-ui", TokenEndpoint: idp.URL}},
			want: "kernel IdP route",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newKernelIdP(tc.cfg, os.ReadFile); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestMainStartsWithTheKernelIdPRoute(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	env := runEnv(t)
	env["AUTHZ_KERNEL_CLIENT_ID"] = "dataplane-kernel-ws-7f3a"
	env["AUTHZ_KERNEL_TOKEN_ENDPOINT"] = "https://127.0.0.1:1/token"
	env["AUTHZ_KERNEL_IDP_ADDR"] = "127.0.0.1:0"
	if code := Main(cancelled, getenvFrom(env)); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
}

// rulesConfig is an enabled rules API on db, with its password file
// written and no warehouses to dry-run on.
func rulesConfig(t *testing.T, db string) RulesConfig {
	t.Helper()
	host, port, err := net.SplitHostPort(db)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return RulesConfig{DB: rulestore.Config{
		Host: host, Port: n, Database: rulestore.Database, User: rulestore.VerifierRole,
		PasswordFile: writeFile(t, "pw\n"),
	}}
}

func TestOpenRuleStore(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		store, closeStore, err := openRuleStore(RulesConfig{})
		if err != nil || store != nil {
			t.Fatalf("openRuleStore = %v, %v; want no store", store, err)
		}
		closeStore()
	})
	t.Run("on, without dialling", func(t *testing.T) {
		db := newRefusingDB(t)
		store, closeStore, err := openRuleStore(rulesConfig(t, db.addr()))
		if err != nil || store == nil {
			t.Fatalf("openRuleStore = %v, %v; want a store", store, err)
		}
		closeStore()
		if n := db.count(); n != 0 {
			t.Fatalf("opening the store dialled Postgres %d times, want none", n)
		}
	})
	t.Run("unusable config names the variables, not the password file", func(t *testing.T) {
		cfg := rulesConfig(t, "127.0.0.1:5432")
		cfg.DB.Port = 0
		_, _, err := openRuleStore(cfg)
		if err == nil || !strings.Contains(err.Error(), "AUTHZ_RULES_DB_") || strings.Contains(err.Error(), cfg.DB.PasswordFile) {
			t.Fatalf("err = %v, want one naming the variables and not the password file", err)
		}
	})
}

func TestNewDryRunner(t *testing.T) {
	t.Run("without warehouses every dry run is warehouse_unavailable", func(t *testing.T) {
		r, err := newDryRunner(RulesConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.DryRun(t.Context(), ruleapp.DryRunRequest{Warehouse: "w1", Catalog: "lakehouse"}); !errors.Is(err, ruleapp.ErrWarehouseUnavailable) {
			t.Fatalf("DryRun err = %v, want ErrWarehouseUnavailable", err)
		}
	})
	t.Run("with warehouses, Trino's", func(t *testing.T) {
		r, err := newDryRunner(RulesConfig{WarehouseNamespace: "acme-compute", WarehouseCatalog: "lakehouse"})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := r.(*trinodryrun.Runner); !ok {
			t.Fatalf("dry runner = %T, want *trinodryrun.Runner", r)
		}
	})
	t.Run("bad namespace", func(t *testing.T) {
		if _, err := newDryRunner(RulesConfig{WarehouseNamespace: "Acme_Compute", WarehouseCatalog: "lakehouse"}); err == nil ||
			!strings.Contains(err.Error(), "AUTHZ_WAREHOUSE_NAMESPACE") {
			t.Fatalf("err = %v, want one naming AUTHZ_WAREHOUSE_NAMESPACE", err)
		}
	})
}

func TestEnableIdentitySyncWiringErrorFromTheRulesAPI(t *testing.T) {
	cfg := IdentitySyncConfig{
		CatalogHost: "catalog.lakehouse.acme.internal", PolarisURL: "http://127.0.0.1:1",
		CredentialFile: filepath.Join(t.TempDir(), "not-yet-written"),
	}
	rules := rulesSetup{
		cfg:   RulesConfig{WarehouseNamespace: "Acme_Compute", WarehouseCatalog: "lakehouse"},
		store: fakeRuleStore{},
	}
	if _, err := enableIdentitySync(&recordingTarget{}, cfg, noTokens{}, http.NotFoundHandler(), rules); err == nil ||
		!strings.Contains(err.Error(), "AUTHZ_WAREHOUSE_NAMESPACE") {
		t.Fatalf("err = %v, want the dry runner's", err)
	}
}

// fakeRuleStore stands in for the store where nothing reaches it.
type fakeRuleStore struct{ ruleapp.Store }

// refusingDB is a "Postgres" that accepts connections, counts them and
// closes them at once: an outage, and a witness of every dial.
type refusingDB struct {
	ln net.Listener
	n  atomic.Int64
}

func newRefusingDB(t *testing.T) *refusingDB {
	t.Helper()
	db := &refusingDB{ln: localListener(t)}
	t.Cleanup(func() { _ = db.ln.Close() })
	go func() {
		for {
			c, err := db.ln.Accept()
			if err != nil {
				return
			}
			db.n.Add(1)
			_ = c.Close()
		}
	}()
	return db
}

func (db *refusingDB) addr() string { return db.ln.Addr().String() }
func (db *refusingDB) count() int64 { return db.n.Load() }

// freeAddr is a loopback address nothing listens on, for a listener Run
// binds itself.
func freeAddr(t *testing.T) string {
	t.Helper()
	l := localListener(t)
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// issuer is a signing key whose public half is the gateway's static key
// set, for tokens the verifier accepts.
type issuer struct {
	key  *ecdsa.PrivateKey
	jwks string
}

func newIssuer(t *testing.T) issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}}
	b, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return issuer{key: key, jwks: string(b)}
}

// token is a DPoP access token for baseEnv's issuer and audience.
func (i issuer) token(t *testing.T) string {
	t.Helper()
	env := baseEnv()
	payload, err := json.Marshal(map[string]any{
		"iss": env["AUTHZ_ISSUER"], "aud": env["AUTHZ_AUDIENCE"], "sub": "alice", "preferred_username": "alice",
		"exp": time.Now().Add(5 * time.Minute).Unix(), "typ": "DPoP", "cnf": map[string]any{"jkt": "browser-key-thumbprint"},
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: i.key},
		(&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "k1"))
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fakePolarisAdmin lets every caller manage access on every catalog.
func fakePolarisAdmin(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/catalog/v1/oauth/tokens" {
			_, _ = w.Write([]byte(`{"access_token":"svc","expires_in":3600}`))
			return
		}
		_, _ = w.Write([]byte(`{"roles":[]}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// waitReady polls url until it answers 200, or fails after a few seconds.
func waitReady(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never answered 200: %v", url, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The verifier is the ext_authz of every browser request, so the rules
// API's Postgres must never gate it: with Postgres down from the start the
// gateway starts, is ready and decides checks without ever dialling it,
// and only a rules request reaches it and fails, with 503.
func TestRunServesWithTheRulesDatabaseDown(t *testing.T) {
	db := newRefusingDB(t)
	iss := newIssuer(t)
	env := runEnv(t)
	env["AUTHZ_JWKS_JSON"] = iss.jwks
	env["AUTHZ_GRPC_ADDR"] = freeAddr(t)
	env["AUTHZ_HEALTH_ADDR"] = freeAddr(t)
	env["AUTHZ_CATALOG_HOST"] = "catalog.lakehouse.acme.internal"
	env["AUTHZ_POLARIS_URL"] = fakePolarisAdmin(t).URL
	env["AUTHZ_POLARIS_CREDENTIAL_FILE"] = writeFile(t, "id:secret")
	env["AUTHZ_CATALOGS_ADDR"] = freeAddr(t)
	dbHost, dbPort, _ := net.SplitHostPort(db.addr())
	env["AUTHZ_RULES_DB_HOST"] = dbHost
	env["AUTHZ_RULES_DB_PORT"] = dbPort
	env["AUTHZ_RULES_DB_PASSWORD_FILE"] = writeFile(t, "pw\n")
	env["AUTHZ_NETPOL_CANARY_URL"] = "http://" + freeAddr(t) + "/probe"
	cfg, err := LoadConfig(getenvFrom(env))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()

	waitReady(t, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz")
	if n := db.count(); n != 0 {
		t.Fatalf("Postgres dialled %d times to start and be ready, want none", n)
	}
	assertChecksDecide(t, env["AUTHZ_GRPC_ADDR"])
	if n := db.count(); n != 0 {
		t.Fatalf("Postgres dialled %d times by a check, want none", n)
	}

	code, body := getRules(t, "http://"+env["AUTHZ_CATALOGS_ADDR"], iss.token(t))
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "rules_unavailable") {
		t.Fatalf("GET rules = %d %s, want 503 rules_unavailable", code, body)
	}
	if db.count() == 0 {
		t.Fatal("the rules request never reached Postgres; its 503 came from elsewhere")
	}
	if got := httpGet(t, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz"); got != http.StatusOK {
		t.Fatalf("/readyz after a failed rules request = %d, want 200", got)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run after cancel = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not shut down")
	}
}

// assertChecksDecide sends a check without a token and wants the checker's
// own refusal, not a 503.
func assertChecksDecide(t *testing.T, addr string) {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	resp, err := authv3.NewAuthorizationClient(conn).Check(t.Context(), &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
			Http: &authv3.AttributeContext_HttpRequest{Method: "GET", Host: "catalog.lakehouse.acme.internal", Path: "/api/catalog/v1/config"},
		}},
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got := resp.GetDeniedResponse().GetStatus().GetCode(); got != typev3.StatusCode_Unauthorized {
		t.Fatalf("check without a token = %v, want 401", resp)
	}
}

// getRules lists one table's rules with token and returns the answer.
func getRules(t *testing.T, base, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		base+catalogapi.RulesPath+"?catalog=lakehouse&namespace=sales&table=orders", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET rules: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const (
	testBundleToken   = "bundle-token-7f3a"   //nolint:gosec // a test fixture, not a credential
	testVerifierToken = "verifier-token-21c8" //nolint:gosec // a test fixture, not a credential
)

// fakeKubeAPI is a Kubernetes API server that, asked by the verifier with
// its own token, accepts testBundleToken in a TokenReview as a warehouse
// coordinator's and refuses every other token.
type fakeKubeAPI struct {
	srv     *httptest.Server
	reviews atomic.Int64
}

func newFakeKubeAPI(t *testing.T) *fakeKubeAPI {
	t.Helper()
	f := &fakeKubeAPI{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.review))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeKubeAPI) review(w http.ResponseWriter, r *http.Request) {
	f.reviews.Add(1)
	var in struct {
		Spec struct {
			Token     string   `json:"token"`
			Audiences []string `json:"audiences"`
		} `json:"spec"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	status := map[string]any{"authenticated": false}
	if in.Spec.Token == testBundleToken && r.Header.Get("Authorization") == "Bearer "+testVerifierToken {
		status = map[string]any{
			"authenticated": true,
			"audiences":     in.Spec.Audiences,
			"user": map[string]any{
				"username": testBundleSA,
				"extra":    map[string][]string{"authentication.kubernetes.io/pod-name": {"coordinator-0"}},
			},
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status})
}

// use points cfg at f, with the verifier's own CA and token files.
func (f *fakeKubeAPI) use(t *testing.T, cfg *RuleBundleConfig) {
	t.Helper()
	cfg.APIServer = f.srv.URL
	cfg.APICAFile = writeFile(t, string(pemCert(f.srv)))
	cfg.APITokenFile = writeFile(t, testVerifierToken+"\n")
}

// env sets the variables the kubelet sets to reach f.
func (f *fakeKubeAPI) env(env map[string]string) {
	host, port, _ := net.SplitHostPort(f.srv.Listener.Addr().String())
	env["KUBERNETES_SERVICE_HOST"], env["KUBERNETES_SERVICE_PORT"] = host, port
}

// testRuleBundle is an enabled rule bundle on addr, with a salt key; its
// API server is nothing until a fakeKubeAPI is put in its place.
func testRuleBundle(t *testing.T, addr string) RuleBundleConfig {
	t.Helper()
	return RuleBundleConfig{
		Addr:           addr,
		Catalog:        "lakehouse",
		SaltKeyFile:    writeFile(t, "salt-secret\n"),
		Audience:       testBundleAudience,
		ServiceAccount: testBundleSA,
		APIServer:      "https://127.0.0.1:1",
		APICAFile:      filepath.Join(t.TempDir(), "ca.crt"),
		APITokenFile:   filepath.Join(t.TempDir(), "token"),
	}
}

// ruleBundleRunEnv is the environment of a gateway serving the rule bundle
// on a free port, its API server api.
func ruleBundleRunEnv(t *testing.T, api *fakeKubeAPI) map[string]string {
	t.Helper()
	env := runEnv(t)
	env["AUTHZ_GRPC_ADDR"] = freeAddr(t)
	env["AUTHZ_HEALTH_ADDR"] = freeAddr(t)
	env["AUTHZ_RULE_BUNDLE_ADDR"] = freeAddr(t)
	env["AUTHZ_RULE_BUNDLE_CATALOG"] = "lakehouse"
	env["AUTHZ_RULE_BUNDLE_SALT_KEY_FILE"] = writeFile(t, "salt-secret\n")
	env["AUTHZ_RULE_BUNDLE_AUDIENCE"] = testBundleAudience
	env["AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"] = testBundleSA
	api.env(env)
	return env
}

// getBundle polls the rule bundle as a sidecar does, with token, and
// returns the status and body.
func getBundle(t *testing.T, base, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+rulebundle.Path, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET rule bundle: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// The bundle's port is bound only when it is enabled, so a gateway without
// it has nothing listening there.
func TestListenBindsTheRuleBundlePortOnlyWhenEnabled(t *testing.T) {
	cfg := Config{GRPCAddr: "127.0.0.1:0", HealthAddr: "127.0.0.1:0", ActivityAddr: "127.0.0.1:0"}
	ls, err := listen(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	closeAll(ls.grpc, ls.health, ls.activity, ls.catalogs, ls.kernelIdP, ls.ruleBundle)
	if ls.ruleBundle != nil {
		t.Fatalf("rule bundle listener %v bound while it is off", ls.ruleBundle.Addr())
	}

	cfg.RuleBundle = testRuleBundle(t, "127.0.0.1:0")
	ls, err = listen(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(ls.grpc, ls.health, ls.activity, ls.catalogs, ls.kernelIdP, ls.ruleBundle)
	if ls.ruleBundle == nil {
		t.Fatal("no rule bundle listener while it is on")
	}
}

// The bundle listens on the pod network, so every phase of a connection is
// bounded, and long enough for the longest long poll, after a review, to
// be answered.
func TestHTTPServersBoundTheRuleBundleServer(t *testing.T) {
	ls := listeners{health: localListener(t), activity: localListener(t), ruleBundle: localListener(t)}
	defer closeAll(ls.health, ls.activity, ls.ruleBundle)
	servers := httpServers(ls, http.NotFoundHandler(), http.NotFoundHandler(), nil, nil, http.NotFoundHandler())
	if len(servers) != 3 || servers[2].ln != ls.ruleBundle {
		t.Fatalf("servers = %+v, want health, the activity and the rule bundle", servers)
	}
	s := servers[2].srv
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 {
		t.Fatalf("rule bundle server unbounded: %+v", s)
	}
	if ruleBundleTimeout <= rulebundle.MaxWait+rulebundle.DefaultReviewTimeout {
		t.Fatalf("handler timeout %s must outlast the longest hold %s and a review %s", ruleBundleTimeout, rulebundle.MaxWait, rulebundle.DefaultReviewTimeout)
	}
	if s.WriteTimeout <= ruleBundleTimeout {
		t.Fatalf("write timeout %s must outlast the handler timeout %s", s.WriteTimeout, ruleBundleTimeout)
	}
}

// A long poll is held past the server's read timeout and answered when its
// wait ends: reading the request is bounded, holding it is not cut short.
func TestRuleBundleServerHoldsALongPollPastTheReadTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("holds a poll for longer than the read timeout")
	}
	hold := ruleBundleReadTimeout + time.Second
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(hold):
			w.WriteHeader(http.StatusNotModified)
		case <-r.Context().Done():
			w.WriteHeader(http.StatusGatewayTimeout)
		}
	})
	ln := localListener(t)
	srv := newRuleBundleServer(h)
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	if got := httpGet(t, "http://"+ln.Addr().String()+rulebundle.Path); got != http.StatusNotModified {
		t.Fatalf("held poll = %d, want 304 after %s", got, hold)
	}
}

func TestNewRuleBundle(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		b, err := newRuleBundle(RuleBundleConfig{}, nil)
		if err != nil || b.handler != nil || b.cache != nil {
			t.Fatalf("rule bundle = %+v, %v; want none", b, err)
		}
		b.start(t.Context())()
	})
	t.Run("an unusable salt key file", func(t *testing.T) {
		for name, file := range map[string]string{
			"missing": filepath.Join(t.TempDir(), "salt-xyzzy"),
			"empty":   writeFile(t, "\n"),
		} {
			cfg := testRuleBundle(t, "127.0.0.1:0")
			cfg.SaltKeyFile = file
			_, err := newRuleBundle(cfg, nil)
			if err == nil || !strings.Contains(err.Error(), "AUTHZ_RULE_BUNDLE_SALT_KEY_FILE") || strings.Contains(err.Error(), file) {
				t.Fatalf("%s: err = %v, want one naming the variable, not the path", name, err)
			}
		}
	})
	t.Run("without a rule store, 503 to a warehouse", func(t *testing.T) {
		api := newFakeKubeAPI(t)
		cfg := testRuleBundle(t, "127.0.0.1:0")
		api.use(t, &cfg)
		b, err := newRuleBundle(cfg, nil)
		if err != nil || b.cache != nil {
			t.Fatalf("rule bundle = %+v, %v", b, err)
		}
		srv := httptest.NewServer(b.handler)
		defer srv.Close()
		if code, body := getBundle(t, srv.URL, testBundleToken); code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d %s, want 503, never an empty bundle", code, body)
		}
		if code, _ := getBundle(t, srv.URL, "not-a-warehouse"); code != http.StatusUnauthorized {
			t.Fatalf("a refused token = %d, want 401", code)
		}
	})
	t.Run("with a rule store, read by the refresher alone", func(t *testing.T) {
		db := newRefusingDB(t)
		store, closeStore, err := openRuleStore(rulesConfig(t, db.addr()))
		if err != nil {
			t.Fatal(err)
		}
		defer closeStore()
		api := newFakeKubeAPI(t)
		cfg := testRuleBundle(t, "127.0.0.1:0")
		api.use(t, &cfg)
		b, err := newRuleBundle(cfg, store)
		if err != nil || b.cache == nil {
			t.Fatalf("rule bundle = %+v, %v", b, err)
		}
		srv := httptest.NewServer(b.handler)
		defer srv.Close()
		if code, _ := getBundle(t, srv.URL, testBundleToken); code != http.StatusServiceUnavailable || db.count() != 0 {
			t.Fatalf("before the refresher = %d after %d dials, want 503 without one", code, db.count())
		}
		if api.reviews.Load() == 0 {
			t.Fatal("the request was not reviewed")
		}
		stop := b.start(t.Context())
		waitFor(t, "the refresher to read the store", func() bool { return b.cache.Failures() > 0 })
		if code, _ := getBundle(t, srv.URL, testBundleToken); code != http.StatusServiceUnavailable {
			t.Fatalf("with Postgres down from the start = %d, want 503", code)
		}
		stop()
		if db.count() == 0 {
			t.Fatal("the refresher never dialled Postgres")
		}
	})
}

// waitFor polls cond for up to 10 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A gateway with the rule bundle but without its rule store starts and
// serves browser checks, and refuses warehouses the bundle with 503 rather
// than an empty one.
func TestRunServesTheRuleBundleWithoutARuleStore(t *testing.T) {
	api := newFakeKubeAPI(t)
	env := ruleBundleRunEnv(t, api)
	cfg, err := LoadConfig(getenvFrom(env))
	if err != nil {
		t.Fatal(err)
	}
	api.use(t, &cfg.RuleBundle)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()

	waitReady(t, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz")
	if n := api.reviews.Load(); n != 0 {
		t.Fatalf("the API server was asked %d times to start and be ready, want none", n)
	}
	base := "http://" + env["AUTHZ_RULE_BUNDLE_ADDR"]
	if code, _ := getBundle(t, base, testBundleToken); code != http.StatusServiceUnavailable {
		t.Fatalf("GET rule bundle = %d, want 503", code)
	}
	if code, _ := getBundle(t, base, "not-the-token"); code != http.StatusUnauthorized {
		t.Fatalf("GET rule bundle with a refused token = %d, want 401", code)
	}
	assertChecksDecide(t, env["AUTHZ_GRPC_ADDR"])
	stopRun(t, cancel, done)
}

func stopRun(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run after cancel = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not shut down")
	}
}

// With Postgres down from the start, and the Kubernetes API too, the
// gateway starts, is ready and decides browser checks: neither gates the
// ext_authz of every browser request. Warehouses are refused the bundle
// with 503 until the refresher has read the rules once.
func TestRunServesTheRuleBundleWithItsDependenciesDown(t *testing.T) {
	db := newRefusingDB(t)
	iss := newIssuer(t)
	api := newFakeKubeAPI(t)
	env := ruleBundleRunEnv(t, api)
	env["AUTHZ_JWKS_JSON"] = iss.jwks
	env["AUTHZ_CATALOG_HOST"] = "catalog.lakehouse.acme.internal"
	env["AUTHZ_POLARIS_URL"] = fakePolarisAdmin(t).URL
	env["AUTHZ_POLARIS_CREDENTIAL_FILE"] = writeFile(t, "id:secret")
	env["AUTHZ_CATALOGS_ADDR"] = freeAddr(t)
	dbHost, dbPort, _ := net.SplitHostPort(db.addr())
	env["AUTHZ_RULES_DB_HOST"] = dbHost
	env["AUTHZ_RULES_DB_PORT"] = dbPort
	env["AUTHZ_RULES_DB_PASSWORD_FILE"] = writeFile(t, "pw\n")
	env["AUTHZ_NETPOL_CANARY_URL"] = "http://" + freeAddr(t) + "/probe"
	cfg, err := LoadConfig(getenvFrom(env))
	if err != nil {
		t.Fatal(err)
	}
	api.use(t, &cfg.RuleBundle)
	api.srv.Close() // the Kubernetes API is down too
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()

	waitReady(t, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz")
	assertChecksDecide(t, env["AUTHZ_GRPC_ADDR"])
	waitFor(t, "the refresher to dial Postgres", func() bool { return db.count() > 0 })

	if code, _ := getBundle(t, "http://"+env["AUTHZ_RULE_BUNDLE_ADDR"], testBundleToken); code != http.StatusServiceUnavailable {
		t.Fatalf("GET rule bundle = %d, want 503", code)
	}
	if got := httpGet(t, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz"); got != http.StatusOK {
		t.Fatalf("/readyz with Postgres and the API server down = %d, want 200", got)
	}
	assertChecksDecide(t, env["AUTHZ_GRPC_ADDR"])
	stopRun(t, cancel, done)
}

// netpolCanary is a NetworkPolicy canary that answers every probe with
// result, and counts the probes.
type netpolCanary struct {
	srv    *httptest.Server
	probes atomic.Int64
}

func newNetpolCanary(t *testing.T, result netcanary.Result) *netpolCanary {
	t.Helper()
	c := &netpolCanary{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c.probes.Add(1)
		_, _ = w.Write([]byte(`{"target":"` + string(result) + `"}`))
	}))
	t.Cleanup(c.srv.Close)
	return c
}

// postRule creates a row filter on lakehouse with token and returns the
// answer.
func postRule(t *testing.T, base, token string) (int, string) {
	t.Helper()
	body := `{"namespace":["sales"],"table":"orders","kind":"row_filter","all_readers":true,"groups":null,"filter":"region = 'eu'"}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+catalogapi.RulesPath+"?catalog=lakehouse", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST rules: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// A catalog admin cannot create a rule while the canary does not confirm
// that the cluster enforces NetworkPolicy: a canary that reached Polaris,
// or one that does not answer, refuses the create with 409 before the
// rule store is touched. A canary that is blocked while the verifier
// reaches Polaris lets it through, and so does the override for test
// stacks, whatever the canary says. The verifier is ready throughout.
func TestRunRefusesNewRulesUntilTheCanaryConfirmsEnforcement(t *testing.T) {
	tests := []struct {
		name     string
		canary   netcanary.Result // "" is a canary that is not there
		override string
		refused  bool
	}{
		{name: "canary reached Polaris", canary: netcanary.Reached, refused: true},
		{name: "canary not there", refused: true},
		{name: "canary blocked", canary: netcanary.Blocked},
		{name: "canary reached Polaris, override", canary: netcanary.Reached, override: "true"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := newRefusingDB(t)
			iss := newIssuer(t)
			env := runEnv(t)
			env["AUTHZ_JWKS_JSON"] = iss.jwks
			env["AUTHZ_GRPC_ADDR"] = freeAddr(t)
			env["AUTHZ_HEALTH_ADDR"] = freeAddr(t)
			env["AUTHZ_CATALOG_HOST"] = "catalog.lakehouse.acme.internal"
			// Spark off and its principal gone, so the Spark gate is open and
			// the canary alone decides.
			polarisSrv, _ := fakePolarisSpark(t, http.StatusNotFound)
			env["AUTHZ_POLARIS_URL"] = polarisSrv.URL
			env["AUTHZ_SPARK_ENABLED"] = "false"
			env["AUTHZ_POLARIS_CREDENTIAL_FILE"] = writeFile(t, "id:secret")
			env["AUTHZ_CATALOGS_ADDR"] = freeAddr(t)
			dbHost, dbPort, _ := net.SplitHostPort(db.addr())
			env["AUTHZ_RULES_DB_HOST"] = dbHost
			env["AUTHZ_RULES_DB_PORT"] = dbPort
			env["AUTHZ_RULES_DB_PASSWORD_FILE"] = writeFile(t, "pw\n")
			env["AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY"] = tc.override
			probed := func() bool { return true }
			if tc.canary == "" {
				env["AUTHZ_NETPOL_CANARY_URL"] = "http://" + freeAddr(t) + "/probe"
			} else {
				canary := newNetpolCanary(t, tc.canary)
				env["AUTHZ_NETPOL_CANARY_URL"] = canary.srv.URL + "/probe"
				probed = func() bool { return canary.probes.Load() > 0 }
			}
			cfg, err := LoadConfig(getenvFrom(env))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- Run(ctx, cfg) }()

			waitReady(t, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz")
			waitFor(t, "the monitor to ask the canary", probed)
			base := "http://" + env["AUTHZ_CATALOGS_ADDR"]
			if tc.refused {
				// Long enough for the first round to have finished.
				time.Sleep(100 * time.Millisecond)
				code, body := postRule(t, base, iss.token(t))
				if code != http.StatusConflict || !strings.Contains(body, `"error":"network_policy_not_enforced"`) ||
					!strings.Contains(body, "An operator must install a network plugin that enforces NetworkPolicy.") {
					t.Fatalf("POST rules = %d %s, want 409 network_policy_not_enforced", code, body)
				}
				if n := db.count(); n != 0 {
					t.Fatalf("a refused create dialled Postgres %d times, want none", n)
				}
			} else {
				waitFor(t, "a create to get past the canary", func() bool {
					code, _ := postRule(t, base, iss.token(t))
					return code != http.StatusConflict
				})
			}
			if got := httpGet(t, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz"); got != http.StatusOK {
				t.Fatalf("/readyz = %d, want 200 whatever the canary says", got)
			}
			stopRun(t, cancel, done)
		})
	}
}

func TestControlAddr(t *testing.T) {
	tests := map[string]string{
		"http://polaris:8181":                  "polaris:8181",
		"http://polaris:8181/api/catalog":      "polaris:8181",
		"http://polaris":                       "polaris:80",
		"https://polaris.acme.svc":             "polaris.acme.svc:443",
		"http://[fd00::7]:8181":                "[fd00::7]:8181",
		"http://allodium-polaris.acme.svc:181": "allodium-polaris.acme.svc:181",
	}
	for in, want := range tests {
		if got, err := controlAddr(in); err != nil || got != want {
			t.Errorf("controlAddr(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "polaris:8181", "http://[::1"} {
		if got, err := controlAddr(bad); err == nil {
			t.Errorf("controlAddr(%q) = %q, want an error", bad, got)
		}
	}
}

// fakeEnforced answers err as a monitor's Enforced does.
type fakeEnforced struct{ err error }

func (f fakeEnforced) Enforced() error { return f.err }

func TestNetpolGate(t *testing.T) {
	red := &netcanary.NotEnforcedError{Cause: netcanary.CauseCanaryReachedTarget}
	tests := []struct {
		name    string
		monitor enforcementSource
		allow   bool
		want    error // nil: accepted
		warns   bool
	}{
		{name: "confirmed", monitor: fakeEnforced{}},
		{name: "not confirmed", monitor: fakeEnforced{err: red}, want: netcanary.ErrNotEnforced},
		{name: "not confirmed, override", monitor: fakeEnforced{err: red}, allow: true, warns: true},
		{name: "confirmed, override", monitor: fakeEnforced{}, allow: true},
		{name: "no canary", want: netcanary.ErrNotEnforced},
		{name: "no canary, override", allow: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			g := &netpolGate{monitor: tc.monitor, allowUnenforced: tc.allow, log: slog.New(slog.NewTextHandler(&logs, nil)), now: time.Now}
			err := g.NetworkPolicyEnforced(t.Context())
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("NetworkPolicyEnforced = %v, want %v", err, tc.want)
			}
			if warned := strings.Contains(logs.String(), "level=WARN"); warned != tc.warns {
				t.Fatalf("warned = %v, want %v: %s", warned, tc.warns, logs.String())
			}
		})
	}
}

// With the override, a cluster that does not enforce NetworkPolicy is
// warned about at most once a minute, however many rules are created.
func TestNetpolGateWarnsAtMostOnceAMinute(t *testing.T) {
	var logs bytes.Buffer
	now := time.Unix(1_800_000_000, 0)
	g := &netpolGate{
		monitor:         fakeEnforced{err: &netcanary.NotEnforcedError{Cause: netcanary.CauseStale}},
		allowUnenforced: true,
		log:             slog.New(slog.NewTextHandler(&logs, nil)),
		now:             func() time.Time { return now },
	}
	for _, step := range []time.Duration{0, time.Second, 58 * time.Second, time.Second, time.Second} {
		now = now.Add(step)
		if err := g.NetworkPolicyEnforced(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 2 || !strings.Contains(logs.String(), "stale") {
		t.Fatalf("warned %d times, want 2 (at 0 s and 60 s), naming the cause:\n%s", n, logs.String())
	}
}

func TestNewNetpolGuard(t *testing.T) {
	idSync := IdentitySyncConfig{CatalogHost: "catalog.lakehouse.acme.internal", PolarisURL: "http://polaris:8181", CredentialFile: "/c"}
	rules := RulesConfig{DB: rulestore.Config{Host: "postgres", PasswordFile: "/p"}}
	t.Run("off without the rules API", func(t *testing.T) {
		g, err := newNetpolGuard(Config{IdentitySync: idSync})
		if err != nil || g.port() != nil || g.monitor != nil {
			t.Fatalf("guard = %+v, %v; want none", g, err)
		}
		g.start(t.Context())()
	})
	t.Run("a canary refuses until its first round", func(t *testing.T) {
		r := rules
		r.NetpolCanaryURL = "http://canary:9197/probe"
		g, err := newNetpolGuard(Config{IdentitySync: idSync, Rules: r})
		if err != nil || g.monitor == nil {
			t.Fatalf("guard = %+v, %v; want a monitor", g, err)
		}
		var ne *netcanary.NotEnforcedError
		if err := g.port().NetworkPolicyEnforced(t.Context()); !errors.As(err, &ne) || ne.Cause != netcanary.CauseUnmeasured {
			t.Fatalf("NetworkPolicyEnforced = %v, want unmeasured", err)
		}
	})
	t.Run("the override without a canary accepts", func(t *testing.T) {
		r := rules
		r.AllowUnenforcedNetworkPolicy = true
		g, err := newNetpolGuard(Config{IdentitySync: idSync, Rules: r})
		if err != nil || g.monitor != nil || g.port().NetworkPolicyEnforced(t.Context()) != nil {
			t.Fatalf("guard = %+v, %v; want one that accepts without a monitor", g, err)
		}
		g.start(t.Context())()
	})
	t.Run("neither refuses", func(t *testing.T) {
		g, err := newNetpolGuard(Config{IdentitySync: idSync, Rules: rules})
		if err != nil || !errors.Is(g.port().NetworkPolicyEnforced(t.Context()), netcanary.ErrNotEnforced) {
			t.Fatalf("guard = %+v, %v; want one that refuses", g, err)
		}
	})
	t.Run("no Polaris host for the control", func(t *testing.T) {
		r := rules
		r.NetpolCanaryURL = "http://canary:9197/probe"
		if _, err := newNetpolGuard(Config{Rules: r}); err == nil || !strings.Contains(err.Error(), "AUTHZ_POLARIS_URL") {
			t.Fatalf("err = %v, want AUTHZ_POLARIS_URL named", err)
		}
	})
}

// The rules API is not built without its Enforcement port.
func TestNewRulesHandlerNeedsEnforcement(t *testing.T) {
	client, err := polaris.New("http://127.0.0.1:1", filepath.Join(t.TempDir(), "cred"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newRulesHandler(rulesSetup{store: fakeRuleStore{}}, client, noTokens{}); err == nil {
		t.Fatal("newRulesHandler built the rules API without an Enforcement port")
	}
	h, err := newRulesHandler(rulesSetup{store: fakeRuleStore{}, enforcement: &netpolGate{allowUnenforced: true}, spark: SparkConfig{Enabled: true}}, client, noTokens{})
	if err != nil || h == nil {
		t.Fatalf("newRulesHandler = %v, %v; want the rules API", h, err)
	}
}

// fakeRuleCounter answers HasAnyRule with has and err, and records whether
// the context it got had a deadline within the admission's timeout.
type fakeRuleCounter struct {
	has      bool
	err      error
	asked    int
	deadline time.Duration
}

func (f *fakeRuleCounter) HasAnyRule(ctx context.Context) (bool, error) {
	f.asked++
	if d, ok := ctx.Deadline(); ok {
		f.deadline = time.Until(d)
	}
	return f.has, f.err
}

// Spark is admitted only when it is switched on and no rule exists; the
// store is read only with Spark on, within the timeout, and a store that
// cannot be read is an error, never a yes.
func TestSparkAdmission(t *testing.T) {
	down := errors.New("rulestore: has any rule: connection refused")
	tests := []struct {
		name      string
		enabled   bool
		rules     *fakeRuleCounter
		want      bool
		wantErr   bool
		wantAsked int
	}{
		{name: "on, no rules API", enabled: true, want: true},
		{name: "off, no rules API", enabled: false, want: false},
		{name: "on, no rule", enabled: true, rules: &fakeRuleCounter{}, want: true, wantAsked: 1},
		{name: "on, a rule", enabled: true, rules: &fakeRuleCounter{has: true}, want: false, wantAsked: 1},
		{name: "on, store down", enabled: true, rules: &fakeRuleCounter{err: down}, want: false, wantErr: true, wantAsked: 1},
		{name: "off, no rule, store not read", enabled: false, rules: &fakeRuleCounter{}, want: false},
		{name: "off, store down, not read", enabled: false, rules: &fakeRuleCounter{err: down}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			a := sparkAdmission{enabled: tc.enabled, timeout: sparkAdmissionTimeout, log: slog.New(slog.NewTextHandler(&logs, nil))}
			if tc.rules != nil {
				a.rules = tc.rules
			}
			got, err := a.SparkAdmission(t.Context())
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("SparkAdmission = %v, %v; want %v, error %v", got, err, tc.want, tc.wantErr)
			}
			if tc.wantErr != (logs.Len() > 0) {
				t.Fatalf("logged %q, want a log line exactly on an error", logs.String())
			}
			if tc.rules == nil {
				return
			}
			if tc.rules.asked != tc.wantAsked {
				t.Fatalf("store read %d times, want %d", tc.rules.asked, tc.wantAsked)
			}
			if tc.wantAsked > 0 && (tc.rules.deadline <= 0 || tc.rules.deadline > sparkAdmissionTimeout) {
				t.Fatalf("store read with %v left, want a deadline within %v", tc.rules.deadline, sparkAdmissionTimeout)
			}
		})
	}
	if sparkAdmissionTimeout >= activityWriteTimeout {
		t.Fatalf("the admission's timeout %v must stay inside the activity server's write timeout %v", sparkAdmissionTimeout, activityWriteTimeout)
	}
}

// Without a rule store the admission reads none, rather than a nil store
// behind a non-nil interface.
func TestNewSparkAdmissionWithoutAStore(t *testing.T) {
	a := newSparkAdmission(true, nil)
	if a.rules != nil {
		t.Fatalf("rules = %#v, want nil", a.rules)
	}
	if got, err := a.SparkAdmission(t.Context()); !got || err != nil {
		t.Fatalf("SparkAdmission = %v, %v; want true", got, err)
	}
}

// fakePolarisSpark lets every caller manage access on every catalog and
// answers the read of a principal with principalStatus, counting those
// reads.
func fakePolarisSpark(t *testing.T, principalStatus int) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var reads atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/catalog/v1/oauth/tokens":
			_, _ = w.Write([]byte(`{"access_token":"svc","expires_in":3600}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/management/v1/principals/"):
			reads.Add(1)
			w.WriteHeader(principalStatus)
		default:
			_, _ = w.Write([]byte(`{"roles":[]}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &reads
}

// The gate is built from the Spark config, asking Polaris through the
// identity sync's client for the principal the config names.
func TestNewSparkGate(t *testing.T) {
	tests := []struct {
		name      string
		cfg       SparkConfig
		principal int
		want      string // the closed gate's code, empty when open
		wantReads int64
	}{
		{name: "spark on", cfg: SparkConfig{Enabled: true, Principal: "spark"}, principal: http.StatusNotFound, want: ruleapp.CodeSparkEnabled},
		{name: "spark off, principal gone", cfg: SparkConfig{Principal: "spark"}, principal: http.StatusNotFound, wantReads: 1},
		{name: "spark off, principal present", cfg: SparkConfig{Principal: "spark"}, principal: http.StatusOK, want: ruleapp.CodeSparkPrincipalPresent, wantReads: 1},
		{name: "spark off, Polaris failing", cfg: SparkConfig{Principal: "spark"}, principal: http.StatusInternalServerError, want: ruleapp.CodeSparkCheckFailed, wantReads: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, reads := fakePolarisSpark(t, tc.principal)
			client, err := polaris.New(srv.URL, writeFile(t, "id:secret"), nil)
			if err != nil {
				t.Fatal(err)
			}
			gate, err := newSparkGate(tc.cfg, client)
			if err != nil {
				t.Fatalf("newSparkGate: %v", err)
			}
			err = gate.RulesAllowed(t.Context())
			var closed *ruleapp.UnavailableError
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("RulesAllowed = %v, want open", err)
			case tc.want != "" && (!errors.As(err, &closed) || closed.Code != tc.want):
				t.Fatalf("RulesAllowed = %v, want closed with %s", err, tc.want)
			}
			if got := reads.Load(); got != tc.wantReads {
				t.Fatalf("principal read %d times, want %d", got, tc.wantReads)
			}
		})
	}
	t.Run("a retired key the gate refuses", func(t *testing.T) {
		cfg := SparkConfig{Principal: "spark", RetiredKey: &sparkgate.RetiredKey{Endpoint: "ftp://x", Region: "r", Bucket: "acme-lakehouse", Dir: "/k"}}
		if _, err := newSparkGate(cfg, &polaris.Client{}); err == nil || !strings.HasPrefix(err.Error(), "rules API: ") {
			t.Fatalf("newSparkGate = %v, want the gate's error", err)
		}
	})
}

// sparkRunEnv is a gateway with the rules API on a refusing Postgres, its
// catalog list and activity listener on known addresses, and Polaris
// answering the read of Spark's principal with principalStatus.
func sparkRunEnv(t *testing.T, db *refusingDB, iss issuer, principalStatus int) map[string]string {
	t.Helper()
	polarisSrv, _ := fakePolarisSpark(t, principalStatus)
	env := runEnv(t)
	env["AUTHZ_JWKS_JSON"] = iss.jwks
	env["AUTHZ_GRPC_ADDR"] = freeAddr(t)
	env["AUTHZ_HEALTH_ADDR"] = freeAddr(t)
	env["AUTHZ_ACTIVITY_ADDR"] = freeAddr(t)
	env["AUTHZ_CATALOG_HOST"] = "catalog.lakehouse.acme.internal"
	env["AUTHZ_POLARIS_URL"] = polarisSrv.URL
	env["AUTHZ_POLARIS_CREDENTIAL_FILE"] = writeFile(t, "id:secret")
	env["AUTHZ_CATALOGS_ADDR"] = freeAddr(t)
	dbHost, dbPort, _ := net.SplitHostPort(db.addr())
	env["AUTHZ_RULES_DB_HOST"] = dbHost
	env["AUTHZ_RULES_DB_PORT"] = dbPort
	env["AUTHZ_RULES_DB_PASSWORD_FILE"] = writeFile(t, "pw\n")
	// The canary is another gate on rule creation; this test is about the
	// Spark switch alone.
	env["AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY"] = "true"
	return env
}

// get GETs url, with token as a bearer when set, and returns the answer.
func get(t *testing.T, url, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The switch reaches both of its readers: the rules API's status, through
// the gate built on the identity sync's Polaris client, and the agent's
// Spark admission on the activity listener, which reads the rule store only
// with Spark on.
func TestRunWiresTheSparkSwitch(t *testing.T) {
	tests := []struct {
		name          string
		enabled       string // AUTHZ_SPARK_ENABLED, unset when empty
		principal     int
		wantStatus    string
		wantAdmission int
		wantBody      string
		wantDB        bool
	}{
		{
			name: "unset counts as on", principal: http.StatusNotFound,
			wantStatus:    `{"spark":"on","rulesAllowed":false,"reason":"spark_enabled"}`,
			wantAdmission: http.StatusServiceUnavailable, wantBody: "", wantDB: true,
		},
		{
			name: "off, principal gone", enabled: "false", principal: http.StatusNotFound,
			wantStatus:    `{"spark":"off","rulesAllowed":true,"reason":""}`,
			wantAdmission: http.StatusOK, wantBody: `{"allowed":false}`,
		},
		{
			name: "off, principal still there", enabled: "false", principal: http.StatusOK,
			wantStatus:    `{"spark":"off","rulesAllowed":false,"reason":"spark_principal_present"}`,
			wantAdmission: http.StatusOK, wantBody: `{"allowed":false}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := newRefusingDB(t)
			iss := newIssuer(t)
			env := sparkRunEnv(t, db, iss, tc.principal)
			if tc.enabled != "" {
				env["AUTHZ_SPARK_ENABLED"] = tc.enabled
			}
			cfg, err := LoadConfig(getenvFrom(env))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- Run(ctx, cfg) }()
			waitReady(t, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz")

			code, body := get(t, "http://"+env["AUTHZ_CATALOGS_ADDR"]+catalogapi.RulesStatusPath+"?catalog=lakehouse", iss.token(t))
			if code != http.StatusOK || strings.TrimSpace(body) != tc.wantStatus {
				t.Fatalf("GET rules status = %d %s, want 200 %s", code, body, tc.wantStatus)
			}
			code, body = get(t, "http://"+env["AUTHZ_ACTIVITY_ADDR"]+activityapi.AdmissionPath, "")
			if code != tc.wantAdmission || body != tc.wantBody {
				t.Fatalf("GET spark admission = %d %q, want %d %q", code, body, tc.wantAdmission, tc.wantBody)
			}
			if dialled := db.count() > 0; dialled != tc.wantDB {
				t.Fatalf("Postgres dialled = %v, want %v", dialled, tc.wantDB)
			}
			stopRun(t, cancel, done)
		})
	}
}
