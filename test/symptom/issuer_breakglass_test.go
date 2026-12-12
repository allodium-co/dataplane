package symptom

import (
	"bytes"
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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/signing"
)

type k8sEventList struct {
	Items []struct {
		Type    string `json:"type"`
		Reason  string `json:"reason"`
		Message string `json:"message"`
		Count   int32  `json:"count"`
	} `json:"items"`
}

func grantIssuerEventCreateRBAC(t *testing.T, ns string) {
	t.Helper()
	k8s := k8stest.Client(t)
	ctx := timeout(t, 15*time.Second)

	role, _ := json.Marshal(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata":   map[string]any{"name": "issuer-event-writer", "namespace": ns},
		"rules": []map[string]any{{
			"apiGroups": []string{""},
			"resources": []string{"events"},
			"verbs":     []string{"create"},
		}},
	})
	if st, err := k8s.Post(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+ns+"/roles", role); err != nil || st != http.StatusCreated {
		t.Fatalf("create Role: HTTP %d, %v", st, err)
	}
	rb, _ := json.Marshal(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   map[string]any{"name": "issuer-event-writer", "namespace": ns},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "Role",
			"name":     "issuer-event-writer",
		},
		"subjects": []map[string]any{{
			"kind":      "ServiceAccount",
			"name":      "issuer",
			"namespace": ns,
		}},
	})
	if st, err := k8s.Post(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+ns+"/rolebindings", rb); err != nil || st != http.StatusCreated {
		t.Fatalf("create RoleBinding: HTTP %d, %v", st, err)
	}
}

func listNamespaceEvents(t *testing.T, ns string) k8sEventList {
	t.Helper()
	k8s := k8stest.Client(t)
	raw, st, err := k8s.Get(timeout(t, 15*time.Second), "/api/v1/namespaces/"+ns+"/events")
	if err != nil || st != http.StatusOK {
		t.Fatalf("list events: HTTP %d, %v", st, err)
	}
	var list k8sEventList
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatalf("decode events: %v", err)
	}
	return list
}

func TestIssuerBreakGlassSingleUseExpirySessionCapReservedPrefixAndAuditRecords(t *testing.T) {
	const (
		issuerURL       = "https://login.lakehouse.example.com"
		workspaceOrigin = "https://acme.app.allodium.io"
		workspaceID     = "ws-bg-symptom"
	)

	ns := k8stest.Namespace(t)
	apiServer, k8sCAFile, k8sTokenFile := k8stest.ServiceAccountAccess(t, ns, "issuer")
	grantIssuerEventCreateRBAC(t, ns)

	keyDir := t.TempDir()
	tlsDir := t.TempDir()
	mappingFile := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(mappingFile, []byte(`{"groups":{"analysts":"data-analysts"},"role_bindings":{"by_group":{"analysts":["workspace:viewer","compute:user"]}}}`), 0o600); err != nil {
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
		"sub":                "break-glass:forged-upstream",
		"preferred_username": "spoof@acme.example",
		"groups":             []string{"analysts"},
	})

	var clockMu sync.Mutex
	curTime := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
		mr.FastForward(d)
	}

	auditLogs := &lockedBuffer{}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	rt, err := issuer.NewRuntime(ctx, issuer.Config{
		IssuerURL:       issuerURL,
		WorkspaceOrigin: workspaceOrigin,
		WorkspaceID:     workspaceID,
		SigningKeyDir:   keyDir,
		SigningKeyFile:  signing.DefaultActiveKeyFile,
		JWKSTLSDir:      tlsDir,
		MappingFile:     mappingFile,
		PublicAddr:      "127.0.0.1:0",
		JWKSAddr:        "127.0.0.1:0",
		HealthAddr:      "127.0.0.1:0",
		AdminAddr:       "127.0.0.1:0",
		Namespace:       ns,
		PodName:         "issuer-symptom-0",
		K8sAPIServer:    apiServer,
		K8sCAFile:       k8sCAFile,
		K8sTokenFile:    k8sTokenFile,
		ReloadInterval:  50 * time.Millisecond,
		ValkeyAddr:      mr.Addr(),
		ValkeyPassword:  "vk-pw",
		ValkeyDial:      plainDial,
		IdP: issuer.IdPConfig{
			Issuer:       idp.server.URL,
			ClientID:     "dp-client",
			ClientSecret: "dp-secret",
			CAFile:       idp.caFile,
			Preset:       issuer.IdPPresetGeneric,
		},
		Now: nowFn,
	}, nil, slog.New(slog.NewJSONHandler(auditLogs, nil)))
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

	env := &symptomIssuerEnv{
		rt:              rt,
		idp:             idp,
		mappingFile:     mappingFile,
		caPEM:           caPEM,
		issuerURL:       issuerURL,
		workspaceOrigin: workspaceOrigin,
		workspaceID:     workspaceID,
		clientID:        tokenclaims.Audience(workspaceID),
		redirectURI:     workspaceOrigin + "/auth/dataplane/callback",
		httpClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}

	browserKey, jkt := symptomDPoPKey(t)
	verifier := "symptom-bg-pkce-verifier-0123456789-abcdefghij"

	status, body, _ := env.runSignInUpToCallback(t, verifier, jkt)
	if status != http.StatusForbidden {
		t.Fatalf("upstream sub with reserved break-glass prefix got HTTP %d (body=%s), want 403", status, body)
	}

	idp.mu.Lock()
	idp.claims = map[string]any{
		"sub":                "normal-user-1",
		"preferred_username": "alice@acme.example",
		"groups":             []string{"analysts"},
	}
	idp.mu.Unlock()
	ctrlStatus, ctrlBody, ctrlLoc := env.runSignInUpToCallback(t, verifier, jkt)
	if ctrlStatus != http.StatusFound || ctrlLoc.Query().Get("code") == "" {
		t.Fatalf("control normal OIDC sign-in failed: HTTP %d (%s)", ctrlStatus, ctrlBody)
	}

	env.updateMappingFile(t, `{}`)

	mintLink := func(operator, reason string) (string, string) {
		var cliOut, cliErr bytes.Buffer
		exit := issuer.RunCLIWithIO(ctx,
			[]string{"break-glass", "--operator", operator, "--reason", reason},
			func(k string) string {
				if k == "ISSUER_ADMIN_ADDR" {
					return rt.AdminAddr
				}
				return ""
			},
			&cliOut, &cliErr,
		)
		if exit != 0 {
			t.Fatalf("issuer break-glass exit=%d stderr=%s", exit, cliErr.String())
		}
		for line := range strings.SplitSeq(cliOut.String(), "\n") {
			if strings.HasPrefix(line, issuerURL+issuer.PathBreakGlass+"?token=") {
				u, err := url.Parse(strings.TrimSpace(line))
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(line), u.Query().Get("token")
			}
		}
		t.Fatalf("no break-glass URL in CLI output:\n%s", cliOut.String())
		return "", ""
	}

	link1, secret1 := mintLink("ops-alice", "IdP unreachable during outage")
	linkExpired, secretExpired := mintLink("ops-bob", "check 15m expiry")

	redeem := func(rawLink, clientID string) *http.Response {
		u, err := url.Parse(rawLink)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(verifier))
		q := u.Query()
		q.Set("response_type", "code")
		q.Set("client_id", clientID)
		q.Set("redirect_uri", env.redirectURI)
		q.Set("state", "bg-sym-state")
		q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
		q.Set("code_challenge_method", "S256")
		q.Set("dpop_jkt", jkt)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+rt.PublicAddr+u.Path+"?"+q.Encode(), http.NoBody)
		req.Header.Set("X-Forwarded-For", "198.51.100.99")
		resp, err := env.httpClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", u.Path, err)
		}
		return resp
	}

	kernelResp := redeem(link1, "dataplane-kernel-"+workspaceID)
	_ = kernelResp.Body.Close()
	if kernelResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("kernel client break-glass redeem = %d, want 400", kernelResp.StatusCode)
	}

	resp1 := redeem(link1, env.clientID)
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusFound {
		t.Fatalf("first break-glass redeem = %d (body=%s), want 302", resp1.StatusCode, string(body1))
	}
	cbLoc, _ := url.Parse(resp1.Header.Get("Location"))
	issuerCode := cbLoc.Query().Get("code")
	if issuerCode == "" || cbLoc.Query().Get("state") != "bg-sym-state" {
		t.Fatalf("unexpected callback redirect: %s", resp1.Header.Get("Location"))
	}

	resp2 := redeem(link1, env.clientID)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("second use of single-use link = %d, want 403", resp2.StatusCode)
	}

	callToken := func(form url.Values, jti string) (int, []byte) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+rt.PublicAddr+issuer.PathToken, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", workspaceOrigin)
		req.Header.Set("DPoP", symptomDPoPProofAt(t, browserKey, issuerURL+issuer.PathToken, jti, "", nowFn()))
		resp, err := env.httpClient.Do(req)
		if err != nil {
			t.Fatalf("POST /oauth/token: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, b
	}

	tokStatus, tokBody := callToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {issuerCode},
		"code_verifier": {verifier},
		"client_id":     {env.clientID},
		"redirect_uri":  {env.redirectURI},
	}, "sym-bg-1")
	if tokStatus != http.StatusOK {
		t.Fatalf("POST /oauth/token = %d (body=%s), want 200", tokStatus, string(tokBody))
	}
	var tokPayload struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tokBody, &tokPayload); err != nil {
		t.Fatal(err)
	}

	trustedClient, err := jwks.NewHTTPClient(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	liveJWKS, err := jwks.NewLive("https://"+rt.JWKSAddr+issuer.PathJWKS, trustedClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	keySet, err := liveJWKS.KeySet(ctx)
	if err != nil {
		t.Fatalf("fetch issuer JWKS: %v", err)
	}
	verifyCfg := domain.Config{
		Issuer:         issuerURL,
		Audience:       env.clientID,
		AllowedOrigin:  workspaceOrigin,
		TokenAlgs:      []string{signing.AlgES256},
		ProofAlgs:      []string{signing.AlgES256},
		ProofMaxAge:    domain.DefaultProofMaxAge,
		ProofMaxFuture: domain.DefaultProofMaxFuture,
		Leeway:         5 * time.Second,
	}
	verified, err := domain.VerifyAccessToken(tokPayload.AccessToken, keySet, verifyCfg, nowFn())
	if err != nil {
		t.Fatalf("gateway VerifyAccessToken failed: %v", err)
	}
	if !strings.HasPrefix(verified.Subject, issuer.BreakGlassSubjectPrefix) || !verified.WorkspaceAdmin() || !verified.CatalogAdmin() || !verified.UsesCompute() {
		t.Fatalf("break-glass verified claims mismatch: %+v", verified)
	}
	gwProof := symptomDPoPProofAt(t, browserKey, "https://wh-1.lakehouse.example.com/v1/statement", "sym-bg-gw-1", tokPayload.AccessToken, nowFn())
	if _, err := domain.VerifyProof(gwProof, domain.Request{
		Method: http.MethodPost,
		Host:   "wh-1.lakehouse.example.com",
		Path:   "/v1/statement",
		Origin: workspaceOrigin,
	}, verified, verifyCfg, nowFn()); err != nil {
		t.Fatalf("gateway VerifyProof failed: %v", err)
	}

	advance(15 * time.Minute)
	expResp := redeem(linkExpired, env.clientID)
	_ = expResp.Body.Close()
	if expResp.StatusCode != http.StatusForbidden {
		t.Fatalf("link redeemed after 15m = %d, want 403", expResp.StatusCode)
	}

	const bogusBurst = 10
	for range bogusBurst {
		bogusResp := redeem(issuerURL+issuer.PathBreakGlass+"?token=unauthenticated-flood-probe", env.clientID)
		_ = bogusResp.Body.Close()
		if bogusResp.StatusCode != http.StatusForbidden {
			t.Fatalf("bogus break-glass attempt = %d, want 403", bogusResp.StatusCode)
		}
	}

	advance(43 * time.Minute)
	refStatus, refBody := callToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokPayload.RefreshToken},
		"client_id":     {env.clientID},
	}, "sym-bg-2")
	if refStatus != http.StatusOK {
		t.Fatalf("refresh at +58m = %d (body=%s), want 200", refStatus, string(refBody))
	}
	var refPayload struct {
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(refBody, &refPayload); err != nil {
		t.Fatal(err)
	}
	if refPayload.ExpiresIn != 120 {
		t.Fatalf("access token expires_in at +58m = %d, want 120 (clamped to 1h cap)", refPayload.ExpiresIn)
	}

	advance(2 * time.Minute)
	afterCapStatus, afterCapBody := callToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refPayload.RefreshToken},
		"client_id":     {env.clientID},
	}, "sym-bg-3")
	if afterCapStatus != http.StatusBadRequest || !strings.Contains(string(afterCapBody), "invalid_grant") {
		t.Fatalf("refresh at +60m = %d (body=%s), want 400 invalid_grant", afterCapStatus, string(afterCapBody))
	}

	rawLogs := auditLogs.String()
	for _, secret := range []string{secret1, secretExpired} {
		if strings.Contains(rawLogs, secret) {
			t.Fatalf("break-glass link secret leaked into stdout JSON audit log")
		}
	}
	var mintedCount, redeemedCount, refusedCount int
	for line := range strings.SplitSeq(strings.TrimSpace(rawLogs), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil || rec["audit"] != "break_glass" {
			continue
		}
		switch rec["action"] {
		case "minted":
			mintedCount++
		case "redeemed":
			redeemedCount++
			if rec["operator"] != "ops-alice" || rec["redeeming_addr"] != "198.51.100.99" {
				t.Fatalf("unexpected redeemed audit record: %+v", rec)
			}
		case "refused":
			refusedCount++
		}
	}
	if mintedCount != 2 || redeemedCount != 1 || refusedCount != 4+bogusBurst {
		t.Fatalf("audit stdout counts = (minted=%d redeemed=%d refused=%d), want (2, 1, %d)\nlogs:\n%s", mintedCount, redeemedCount, refusedCount, 4+bogusBurst, rawLogs)
	}

	k8sEvents := listNamespaceEvents(t, ns)
	var k8sMinted, k8sRedeemed, k8sRefused int
	var maxRefusedCount int32
	for _, item := range k8sEvents.Items {
		if item.Type != "Warning" {
			continue
		}
		for _, secret := range []string{secret1, secretExpired} {
			if strings.Contains(item.Message, secret) {
				t.Fatalf("break-glass secret leaked into Kubernetes Event: %s", item.Message)
			}
		}
		switch item.Reason {
		case "BreakGlassMinted":
			k8sMinted++
		case "BreakGlassRedeemed":
			k8sRedeemed++
		case "BreakGlassRefused":
			k8sRefused++
			if item.Count > maxRefusedCount {
				maxRefusedCount = item.Count
			}
		}
	}
	if k8sMinted != 2 || k8sRedeemed != 1 || k8sRefused != 2 || maxRefusedCount != 3 {
		t.Fatalf("k8s Warning Event counts = (minted=%d redeemed=%d refused=%d maxRefusedCount=%d), want (2, 1, 2, 3)", k8sMinted, k8sRedeemed, k8sRefused, maxRefusedCount)
	}

	metricsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+rt.HealthAddr+issuer.PathMetrics, http.NoBody)
	metricsResp, err := http.DefaultClient.Do(metricsReq)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	metricsBody, _ := io.ReadAll(metricsResp.Body)
	_ = metricsResp.Body.Close()
	for _, want := range []string{
		`allodium_issuer_break_glass_events_total{action="minted"} 2`,
		`allodium_issuer_break_glass_events_total{action="redeemed"} 1`,
		`allodium_issuer_break_glass_events_total{action="refused"} 14`,
	} {
		if !strings.Contains(string(metricsBody), want) {
			t.Errorf("metrics missing %q in:\n%s", want, string(metricsBody))
		}
	}
}

func symptomDPoPProofAt(t *testing.T, key *ecdsa.PrivateKey, htu, jti, accessToken string, now time.Time) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", &jose.JSONWebKey{Key: &key.PublicKey}),
	)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"jti": jti,
		"htm": http.MethodPost,
		"htu": htu,
		"iat": now.Unix(),
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
