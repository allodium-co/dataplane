package symptom

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc/codes"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/contract/tokenclaims"
	agentapp "github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/authz/app"
	authzdomain "github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/extauthz"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	agentdomain "github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/signing"
)

type symptomKernelEnv struct {
	rt               *issuer.Runtime
	idp              *symptomStubOIDC
	caPEM            []byte
	issuerURL        string
	dataplaneDomain  string
	toolsDomain      string
	workspaceOrigin  string
	workspaceID      string
	audience         string
	kernelClientID   string
	internalTokenURL string
	publicClient     *http.Client
	internalClient   *http.Client
	liveJWKS         *jwks.Source
	gateway          *extauthz.Server
}

func startSymptomKernelEnv(t *testing.T, mappingJSON string) *symptomKernelEnv {
	t.Helper()
	const (
		dataplaneDomain = "lakehouse.example.com"
		toolsDomain     = "lakehouse-tools.example.net"
		issuerURL       = "https://login." + dataplaneDomain
		workspaceOrigin = "https://acme.app.allodium.io"
		workspaceID     = "ws-kernel-symptom"
	)
	keyDir := t.TempDir()
	tlsDir := t.TempDir()
	mappingFile := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(mappingFile, []byte(mappingJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	_, privPEM, _ := issuerTestKeyPEMs(t)
	if err := os.WriteFile(filepath.Join(keyDir, signing.DefaultActiveKeyFile), privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	caPEM, leafCertPEM, leafKeyPEM := issuerTestPrivateCA(t)
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.crt"), leafCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.key"), leafKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	mr := miniredis.RunT(t)
	mr.RequireAuth("vk-pw")
	plainDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	idp := newSymptomStubOIDC(t, "dp-client", "dp-secret", map[string]any{
		"sub":                "stable-user-sub-42",
		"preferred_username": "alice@acme.example",
		"groups":             []string{"idp-admins", "idp-analysts"},
	})
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	internalTokenURL := "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443" + issuer.PathToken
	rt, err := issuer.NewRuntime(ctx, issuer.Config{
		IssuerURL:        issuerURL,
		WorkspaceOrigin:  workspaceOrigin,
		WorkspaceID:      workspaceID,
		ToolsDomain:      toolsDomain,
		InternalTokenURL: internalTokenURL,
		SigningKeyDir:    keyDir,
		SigningKeyFile:   signing.DefaultActiveKeyFile,
		JWKSTLSDir:       tlsDir,
		MappingFile:      mappingFile,
		PublicAddr:       "127.0.0.1:0",
		JWKSAddr:         "127.0.0.1:0",
		HealthAddr:       "127.0.0.1:0",
		ReloadInterval:   20 * time.Millisecond,
		ValkeyAddr:       mr.Addr(),
		ValkeyPassword:   "vk-pw",
		ValkeyDial:       plainDial,
		IdP: issuer.IdPConfig{
			Issuer:       idp.server.URL,
			ClientID:     "dp-client",
			ClientSecret: "dp-secret",
			CAFile:       idp.caFile,
			Preset:       issuer.IdPPresetGeneric,
		},
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if _, err := rt.ReplayStore.Arm(ctx, 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(2*time.Minute + 5*time.Second)

	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("issuer shutdown: %v", err)
		}
	})

	internalClient, err := jwks.NewPrivateCAHTTPClient(caPEM)
	if err != nil {
		t.Fatalf("NewPrivateCAHTTPClient: %v", err)
	}
	tr := internalClient.Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, rt.JWKSAddr)
	}
	internalClient.Transport = tr
	internalClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	jwksURI := "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443" + issuer.PathJWKS
	liveJWKS, err := jwks.NewLive(jwksURI, internalClient, nil)
	if err != nil {
		t.Fatalf("jwks.NewLive: %v", err)
	}
	audience := tokenclaims.Audience(workspaceID)
	checker, err := app.NewChecker(authzdomain.Config{
		Issuer:        issuerURL,
		Audience:      audience,
		AllowedOrigin: workspaceOrigin,
	}, liveJWKS, noReplay{}, nil)
	if err != nil {
		t.Fatalf("app.NewChecker: %v", err)
	}

	return &symptomKernelEnv{
		rt:               rt,
		idp:              idp,
		caPEM:            caPEM,
		issuerURL:        issuerURL,
		dataplaneDomain:  dataplaneDomain,
		toolsDomain:      toolsDomain,
		workspaceOrigin:  workspaceOrigin,
		workspaceID:      workspaceID,
		audience:         audience,
		kernelClientID:   authzdomain.KernelClientIDPrefix + workspaceID,
		internalTokenURL: internalTokenURL,
		publicClient: &http.Client{
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		internalClient: internalClient,
		liveJWKS:       liveJWKS,
		gateway:        extauthz.New(checker, slog.New(slog.NewTextHandler(io.Discard, nil))),
	}
}

func (e *symptomKernelEnv) authorize(t *testing.T, clientID, redirectURI, verifier, jkt, scope string) *http.Response {
	t.Helper()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"state":                 {"kernel-state-1"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"dpop_jkt":              {jkt},
		"prompt":                {"none"},
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+e.rt.PublicAddr+issuer.PathAuthorize+"?"+q.Encode(), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.publicClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (e *symptomKernelEnv) completeKernelSignIn(t *testing.T, key *ecdsa.PrivateKey, jkt, redirectURI string) (accessToken, refreshToken string) {
	t.Helper()
	verifier := "kernel-symptom-pkce-verifier-0123456789-ABCDEFGHIJKLMN"
	authResp := e.authorize(t, e.kernelClientID, redirectURI, verifier, jkt, e.audience)
	defer func() { _ = authResp.Body.Close() }()
	if authResp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(authResp.Body)
		t.Fatalf("authorize status = %d, want 302 (body=%s)", authResp.StatusCode, body)
	}
	var txCookie *http.Cookie
	for _, c := range authResp.Cookies() {
		if c.Name == "__Host-issuer-tx" {
			txCookie = c
		}
	}
	if txCookie == nil {
		t.Fatal("missing __Host-issuer-tx cookie")
	}
	upLoc, err := url.Parse(authResp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	e.idp.mu.Lock()
	e.idp.lastAuthQuery = upLoc.Query()
	e.idp.mu.Unlock()

	cbURL := "http://" + e.rt.PublicAddr + issuer.PathOIDCCallback + "?" + url.Values{
		"code":  {"up-kernel-code"},
		"state": {upLoc.Query().Get("state")},
	}.Encode()
	cbReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, cbURL, http.NoBody)
	cbReq.AddCookie(txCookie)
	cbResp, err := e.publicClient.Do(cbReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cbResp.Body.Close() }()
	if cbResp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(cbResp.Body)
		t.Fatalf("callback status = %d, want 302 (body=%s)", cbResp.StatusCode, body)
	}
	cbLoc, err := url.Parse(cbResp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := cbLoc.Query().Get("code")
	if code == "" {
		t.Fatal("missing kernel authorization code")
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"client_id":     {e.kernelClientID},
		"redirect_uri":  {redirectURI},
	}
	return e.postInternalToken(t, key, form, "jti-kernel-redeem-1")
}

func (e *symptomKernelEnv) postInternalToken(t *testing.T, key *ecdsa.PrivateKey, form url.Values, jti string) (accessToken, refreshToken string) {
	t.Helper()
	resp := e.postInternalTokenRaw(t, key, form, jti)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("internal /oauth/token status = %d, want 200 (body=%s)", resp.StatusCode, body)
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.TokenType != tokenclaims.TokenTypeDPoP || out.AccessToken == "" || out.RefreshToken == "" {
		t.Fatalf("unexpected token response: %+v", out)
	}
	return out.AccessToken, out.RefreshToken
}

func (e *symptomKernelEnv) postInternalTokenRaw(t *testing.T, key *ecdsa.PrivateKey, form url.Values, jti string) *http.Response {
	t.Helper()
	proof := symptomDPoPProof(t, key, e.internalTokenURL, jti, "")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.internalTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", proof)
	resp, err := e.internalClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (e *symptomKernelEnv) checkGatewayWarehouseQuery(t *testing.T, key *ecdsa.PrivateKey, accessToken, jti string) *authv3.CheckResponse {
	t.Helper()
	host := "wh-analytics." + e.dataplaneDomain
	path := "/v1/statement"
	proof := symptomDPoPProof(t, key, "https://"+host+path, jti, accessToken)
	resp, err := e.gateway.Check(t.Context(), &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Method: http.MethodPost,
					Host:   host,
					Path:   path,
					Headers: map[string]string{
						"authorization": "DPoP " + accessToken,
						"dpop":          proof,
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("gateway Check: %v", err)
	}
	return resp
}

func TestKernelSignsInRefreshesInternallyAndQueriesWarehouseThroughGateway(t *testing.T) {
	mappingJSON := `{
		"groups": {"idp-analysts": "analysts"},
		"role_bindings": {
			"by_group": {
				"idp-admins": ["workspace:admin", "compute:manager", "compute:monitor", "spark:user"],
				"idp-analysts": ["compute:user", "workspace:viewer"]
			}
		},
		"catalog_admin_subjects": ["stable-user-sub-42"]
	}`
	env := startSymptomKernelEnv(t, mappingJSON)
	key, jkt := symptomDPoPKey(t)
	redirectURI := "https://tools-callback." + env.toolsDomain + "/nb-7f3a"

	access1, refresh1 := env.completeKernelSignIn(t, key, jkt, redirectURI)

	keySet, err := env.liveJWKS.KeySet(t.Context())
	if err != nil {
		t.Fatalf("fetch issuer JWKS: %v", err)
	}
	verified1, err := authzdomain.VerifyAccessToken(access1, keySet, authzdomain.Config{
		Issuer:   env.issuerURL,
		Audience: env.audience,
	}.WithDefaults(), time.Now())
	if err != nil {
		t.Fatalf("VerifyAccessToken(initial): %v", err)
	}
	if !verified1.Kernel {
		t.Fatal("initial kernel token missing dataplane-kernel- azp")
	}
	if verified1.Subject != "stable-user-sub-42" || verified1.PreferredUsername != "alice@acme.example" {
		t.Fatalf("sub/username = (%q, %q), want (stable-user-sub-42, alice@acme.example)", verified1.Subject, verified1.PreferredUsername)
	}
	if !slices.Equal(verified1.Groups, []string{"analysts"}) {
		t.Fatalf("groups = %v, want [analysts]", verified1.Groups)
	}
	gotRoles := slices.Clone(verified1.Roles)
	slices.Sort(gotRoles)
	if !slices.Equal(gotRoles, []string{"compute:user", "workspace:viewer"}) {
		t.Fatalf("kernel roles = %v, want [compute:user workspace:viewer] (all higher roles stripped)", gotRoles)
	}

	gwResp1 := env.checkGatewayWarehouseQuery(t, key, access1, "jti-gw-q1")
	if gwResp1.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("gateway refused initial kernel query: %+v", gwResp1.GetDeniedResponse())
	}

	env.idp.server.Close()

	access2, refresh2 := env.postInternalToken(t, key, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {env.kernelClientID},
		"refresh_token": {refresh1},
	}, "jti-kernel-refresh-1")
	if refresh2 == refresh1 {
		t.Fatal("refresh token did not rotate")
	}
	verified2, err := authzdomain.VerifyAccessToken(access2, keySet, authzdomain.Config{
		Issuer:   env.issuerURL,
		Audience: env.audience,
	}.WithDefaults(), time.Now())
	if err != nil {
		t.Fatalf("VerifyAccessToken(refreshed): %v", err)
	}
	if !verified2.Kernel || verified2.WorkspaceAdmin() || verified2.CatalogAdmin() || verified2.MonitorsQueries() {
		t.Fatalf("refreshed kernel token carries unexpected privileges: %+v", verified2)
	}

	gwResp2 := env.checkGatewayWarehouseQuery(t, key, access2, "jti-gw-q2")
	if gwResp2.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("gateway refused refreshed kernel query after upstream IdP stopped: %+v", gwResp2.GetDeniedResponse())
	}

	escalateAuth := env.authorize(t, env.kernelClientID, redirectURI, "kernel-symptom-pkce-verifier-0123456789-ABCDEFGHIJKLMN", jkt, "workspace:admin")
	defer func() { _ = escalateAuth.Body.Close() }()
	if escalateAuth.StatusCode != http.StatusBadRequest {
		t.Fatalf("escalated scope on /oauth/authorize = %d, want 400", escalateAuth.StatusCode)
	}

	escalateRefresh := env.postInternalTokenRaw(t, key, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {env.kernelClientID},
		"refresh_token": {refresh2},
		"scope":         {"catalog:admin"},
	}, "jti-kernel-escalate")
	defer func() { _ = escalateRefresh.Body.Close() }()
	if escalateRefresh.StatusCode != http.StatusBadRequest {
		t.Fatalf("escalated scope on internal /oauth/token = %d, want 400", escalateRefresh.StatusCode)
	}

	badRedirects := []string{
		"https://tools-callback." + env.dataplaneDomain + "/nb-7f3a",
		"https://t-nb-7f3a." + env.toolsDomain + "/callback",
		"https://evil.example.net/nb-7f3a",
	}
	for _, bad := range badRedirects {
		r := env.authorize(t, env.kernelClientID, bad, "kernel-symptom-pkce-verifier-0123456789-ABCDEFGHIJKLMN", jkt, env.audience)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad redirect %q status = %d, want 400", bad, r.StatusCode)
		}
	}
}

func TestAgentRendersToolPodWithIssuerEndpointsAndPrivateCA(t *testing.T) {
	const (
		issuerURL        = "https://login.lakehouse.example.com"
		dataplaneDomain  = "lakehouse.example.com"
		toolsDomain      = "lakehouse-tools.example.net"
		internalTokenURL = "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token"
		sessionID        = "k7dq3ucoi4mxvwcbbq7rsgfz3e"
	)
	store, ns := newSpecStore(t)
	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)
	if err := store.ApplySpec(ctx, &clusterspec.ClusterSpec{
		ToolSessions: []clusterspec.ToolSessionSpec{{
			ID:           sessionID,
			OwnerSub:     "stable-user-sub-42",
			Tool:         "marimo",
			Size:         "small",
			DesiredPhase: clusterspec.PhaseRunning,
		}},
	}); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	cfg := executor.Config{
		Namespace:                ns,
		WorkspaceID:              "ws-acme",
		GatewayDomain:            dataplaneDomain,
		GatewayWorkspaceOrigin:   "https://acme.app.allodium.io",
		ToolsDomain:              toolsDomain,
		TrinoJWTIssuer:           issuerURL,
		TrinoJWTAudience:         "dataplane-ws-acme",
		TrinoJWTJWKSCASecretName: "issuer-jwks-ca",
		ToolCatalog: agentdomain.ToolCatalog{
			Kernel: agentdomain.ToolKernel{
				TokenURL: internalTokenURL,
			},
			Catalog: map[string]agentdomain.ToolEntry{
				"marimo": {
					Image:                  "ghcr.io/allodium-co/dataplane/marimo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
					Port:                   2718,
					HealthPath:             "/health",
					OriginFlag:             "--allow-origins",
					WorkDir:                "/home/user/work",
					RunAsUser:              1000,
					ReadOnlyRootFilesystem: true,
					Storage:                "5Gi",
					Sizes: map[string]agentdomain.ToolSize{
						"small": {
							Requests: agentdomain.ToolResources{CPU: "250m", Memory: "512Mi"},
							Limits:   agentdomain.ToolResources{Memory: "2Gi"},
						},
					},
					Identity: &agentdomain.ToolIdentity{
						Command:      []string{"python", "-m", "allodium_kernel.identity"},
						Port:         8091,
						SignerPort:   8092,
						ActivityPort: 8093,
						RunAsUser:    1001,
					},
				},
			},
		},
	}

	exec := executor.NewWithClient(cfg, k8s, &publishedRoutes{})
	runReconciler(t, agentapp.NewReconciler(agentapp.ReconcilerConfig{AgentVersion: "test"}, store, exec, exec))

	var pod struct {
		Spec struct {
			Volumes []struct {
				Name   string `json:"name"`
				Secret *struct {
					SecretName string `json:"secretName"`
				} `json:"secret"`
			} `json:"volumes"`
			Containers []struct {
				Name string `json:"name"`
				Env  []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"env"`
				VolumeMounts []struct {
					Name      string `json:"name"`
					MountPath string `json:"mountPath"`
					ReadOnly  bool   `json:"readOnly"`
				} `json:"volumeMounts"`
			} `json:"containers"`
		} `json:"spec"`
	}
	decodeInto(t, waitForObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/pods/"+agentdomain.ToolSessionName(sessionID)), &pod)

	hasCAVolume := false
	for _, v := range pod.Spec.Volumes {
		if v.Name == "issuer-jwks-ca" && v.Secret != nil && v.Secret.SecretName == "issuer-jwks-ca" {
			hasCAVolume = true
		}
	}
	if !hasCAVolume {
		t.Fatal("tool pod missing issuer-jwks-ca Secret volume")
	}

	idEnv := map[string]string{}
	idMountedCA := false
	for _, c := range pod.Spec.Containers {
		if c.Name == "tool" {
			for _, m := range c.VolumeMounts {
				if m.Name == "issuer-jwks-ca" {
					t.Fatal("tool container must not mount issuer-jwks-ca")
				}
			}
		}
		if c.Name == "identity" {
			for _, e := range c.Env {
				idEnv[e.Name] = e.Value
			}
			for _, m := range c.VolumeMounts {
				if m.Name == "issuer-jwks-ca" && m.MountPath == "/etc/allodium/issuer-jwks-ca" && m.ReadOnly {
					idMountedCA = true
				}
			}
		}
	}
	if !idMountedCA {
		t.Fatal("identity container missing read-only issuer-jwks-ca mount")
	}
	for k, want := range map[string]string{
		"ALLODIUM_KERNEL_CLIENT_ID":    "dataplane-kernel-ws-acme",
		"ALLODIUM_KERNEL_REDIRECT_URI": "https://tools-callback." + toolsDomain + "/" + sessionID,
		"ALLODIUM_IDP_AUTH_ENDPOINT":   issuerURL + "/oauth/authorize",
		"ALLODIUM_IDP_TOKEN_ENDPOINT":  internalTokenURL,
		"ALLODIUM_IDP_TOKEN_URL":       internalTokenURL,
		"ALLODIUM_IDP_CA_FILE":         "/etc/allodium/issuer-jwks-ca/ca.crt",
	} {
		if got := idEnv[k]; got != want {
			t.Errorf("identity env %s = %q, want %q", k, got, want)
		}
	}
}
