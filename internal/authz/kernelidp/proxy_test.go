package kernelidp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testClientID = "dataplane-kernel-ws-7f3a"
	testProof    = "eyJ0eXAiOiJkcG9wK2p3dCJ9.eyJodG0iOiJQT1NUIn0.c2ln"
	// secretish values a request carries; none may reach the log.
	testCode     = "code-SECRET-1"
	testVerifier = "verifier-SECRET-2"
	testRefresh  = "refresh-SECRET-3"
)

func codeForm() url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {testClientID},
		"code":          {testCode},
		"code_verifier": {testVerifier},
		"redirect_uri":  {"https://tools-callback.lakehouse.acme.internal/nb-7f3a"},
	}
}

func refreshForm() url.Values {
	return url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {testClientID},
		"refresh_token": {testRefresh},
	}
}

// tokenRequest is a well-formed token request with body, which tests
// spoil to see it refused.
func tokenRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://gateway-idp:9194/token", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("DPoP", testProof)
	return r
}

// upstream records what reaches the IdP and answers with handler.
type upstream struct {
	srv   *httptest.Server
	calls atomic.Int32
	req   *http.Request
	form  url.Values
}

func newUpstream(t *testing.T, handler http.HandlerFunc) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		u.req = r
		u.form, _ = url.ParseQuery(string(body))
		handler(w, r)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func tokenOK(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("DPoP-Nonce", "nonce-1")
	w.Header().Set("Set-Cookie", "KC_RESTART=x")
	_, _ = w.Write([]byte(`{"access_token":"at","token_type":"DPoP","refresh_token":"rt","expires_in":300}`))
}

func newProxy(t *testing.T, u *upstream, log *slog.Logger) *Proxy {
	t.Helper()
	p, err := New(testClientID, u.srv.URL+"/realms/acme/protocol/openid-connect/token", u.srv.Client(), log)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an OAuth error: %v", rec.Body, err)
	}
	return body.Error
}

func TestProxyRefusals(t *testing.T) {
	withForm := func(edit func(f url.Values)) func(*testing.T) *http.Request {
		return func(t *testing.T) *http.Request {
			f := codeForm()
			edit(f)
			return tokenRequest(t, f.Encode())
		}
	}
	withRefresh := func(edit func(f url.Values)) func(*testing.T) *http.Request {
		return func(t *testing.T) *http.Request {
			f := refreshForm()
			edit(f)
			return tokenRequest(t, f.Encode())
		}
	}
	withRequest := func(edit func(r *http.Request)) func(*testing.T) *http.Request {
		return func(t *testing.T) *http.Request {
			r := tokenRequest(t, codeForm().Encode())
			edit(r)
			return r
		}
	}
	withBody := func(body string) func(*testing.T) *http.Request {
		return func(t *testing.T) *http.Request { return tokenRequest(t, body) }
	}
	grant := func(g string) func(f url.Values) { return func(f url.Values) { f.Set("grant_type", g) } }
	set := func(k, v string) func(f url.Values) { return func(f url.Values) { f.Set(k, v) } }
	del := func(k string) func(f url.Values) { return func(f url.Values) { f.Del(k) } }

	tests := []struct {
		name       string
		req        func(*testing.T) *http.Request
		wantStatus int
		wantError  string
	}{
		{name: "password grant", req: withForm(grant("password")), wantStatus: 400, wantError: "unsupported_grant_type"},
		{name: "client credentials grant", req: withForm(grant("client_credentials")), wantStatus: 400, wantError: "unsupported_grant_type"},
		{name: "token exchange grant", req: withForm(grant("urn:ietf:params:oauth:grant-type:token-exchange")), wantStatus: 400, wantError: "unsupported_grant_type"},
		{name: "device code grant", req: withForm(grant("urn:ietf:params:oauth:grant-type:device_code")), wantStatus: 400, wantError: "unsupported_grant_type"},
		{name: "implicit-ish grant", req: withForm(grant("token")), wantStatus: 400, wantError: "unsupported_grant_type"},
		{name: "grant in another case", req: withForm(grant("Authorization_Code")), wantStatus: 400, wantError: "unsupported_grant_type"},
		{name: "no grant type", req: withForm(del("grant_type")), wantStatus: 400, wantError: "invalid_request"},
		{name: "wrong client id", req: withForm(set("client_id", "dataplane-kernel-other")), wantStatus: 400, wantError: "unauthorized_client"},
		{name: "wrong client id on refresh", req: withRefresh(set("client_id", "workspace-ui")), wantStatus: 400, wantError: "unauthorized_client"},
		{name: "client secret", req: withForm(set("client_secret", "s3cret")), wantStatus: 400, wantError: "invalid_request"},
		{name: "client assertion", req: withRefresh(set("client_assertion", "jwt")), wantStatus: 400, wantError: "invalid_request"},
		{name: "client assertion type", req: withRefresh(set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")), wantStatus: 400, wantError: "invalid_request"},
		{name: "scope on refresh", req: withRefresh(set("scope", "openid offline_access")), wantStatus: 400, wantError: "invalid_request"},
		{name: "audience", req: withForm(set("audience", "other")), wantStatus: 400, wantError: "invalid_request"},
		{name: "subject token", req: withRefresh(set("subject_token", "t")), wantStatus: 400, wantError: "invalid_request"},
		{name: "refresh parameter on a code grant", req: withForm(set("refresh_token", testRefresh)), wantStatus: 400, wantError: "invalid_request"},
		{name: "missing code", req: withForm(del("code")), wantStatus: 400, wantError: "invalid_request"},
		{name: "empty verifier", req: withForm(set("code_verifier", "")), wantStatus: 400, wantError: "invalid_request"},
		{name: "missing redirect uri", req: withForm(del("redirect_uri")), wantStatus: 400, wantError: "invalid_request"},
		{name: "missing refresh token", req: withRefresh(del("refresh_token")), wantStatus: 400, wantError: "invalid_request"},
		{name: "missing client id", req: withRefresh(del("client_id")), wantStatus: 400, wantError: "invalid_request"},
		{name: "parameter twice", req: withBody(codeForm().Encode() + "&code=" + testCode), wantStatus: 400, wantError: "invalid_request"},
		{name: "client id twice", req: withBody(refreshForm().Encode() + "&client_id=" + testClientID), wantStatus: 400, wantError: "invalid_request"},
		{name: "bare key", req: withBody(refreshForm().Encode() + "&extra"), wantStatus: 400, wantError: "invalid_request"},
		{name: "not a form", req: withBody("%zz"), wantStatus: 400, wantError: "invalid_request"},
		{name: "semicolon separator", req: withBody(strings.ReplaceAll(refreshForm().Encode(), "&", ";")), wantStatus: 400, wantError: "invalid_request"},
		{name: "empty body", req: withBody(""), wantStatus: 400, wantError: "invalid_request"},
		{name: "oversized body", req: withBody(refreshForm().Encode() + "&pad=" + strings.Repeat("a", maxRequestBodyBytes)), wantStatus: 413, wantError: "invalid_request"},
		{
			name:       "authorization header",
			req:        withRequest(func(r *http.Request) { r.Header.Set("Authorization", "Basic ZGF0YXBsYW5lLWtlcm5lbDpz") }),
			wantStatus: 400, wantError: "invalid_request",
		},
		{
			name:       "empty authorization header",
			req:        withRequest(func(r *http.Request) { r.Header["Authorization"] = []string{""} }),
			wantStatus: 400, wantError: "invalid_request",
		},
		{name: "no dpop header", req: withRequest(func(r *http.Request) { r.Header.Del("DPoP") }), wantStatus: 400, wantError: "invalid_dpop_proof"},
		{name: "empty dpop header", req: withRequest(func(r *http.Request) { r.Header.Set("DPoP", " ") }), wantStatus: 400, wantError: "invalid_dpop_proof"},
		{name: "two dpop headers", req: withRequest(func(r *http.Request) { r.Header.Add("DPoP", testProof) }), wantStatus: 400, wantError: "invalid_dpop_proof"},
		{name: "two proofs in one header", req: withRequest(func(r *http.Request) { r.Header.Set("DPoP", testProof+", "+testProof) }), wantStatus: 400, wantError: "invalid_dpop_proof"},
		{name: "query string", req: withRequest(func(r *http.Request) { r.URL.RawQuery = "client_secret=s" }), wantStatus: 400, wantError: "invalid_request"},
		{name: "empty query string", req: withRequest(func(r *http.Request) { r.URL.ForceQuery = true }), wantStatus: 400, wantError: "invalid_request"},
		{name: "json body", req: withRequest(func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }), wantStatus: 415, wantError: "invalid_request"},
		{name: "no content type", req: withRequest(func(r *http.Request) { r.Header.Del("Content-Type") }), wantStatus: 415, wantError: "invalid_request"},
		{name: "multipart body", req: withRequest(func(r *http.Request) { r.Header.Set("Content-Type", "multipart/form-data; boundary=x") }), wantStatus: 415, wantError: "invalid_request"},
		{
			name:       "two content types",
			req:        withRequest(func(r *http.Request) { r.Header.Add("Content-Type", "application/x-www-form-urlencoded") }),
			wantStatus: 415, wantError: "invalid_request",
		},
		{name: "get", req: withRequest(func(r *http.Request) { r.Method = http.MethodGet }), wantStatus: 405, wantError: "invalid_request"},
		{name: "put", req: withRequest(func(r *http.Request) { r.Method = http.MethodPut }), wantStatus: 405, wantError: "invalid_request"},
		{name: "other path", req: withRequest(func(r *http.Request) { r.URL.Path = "/realms/acme/protocol/openid-connect/token" }), wantStatus: 404, wantError: "not_found"},
		{name: "token with a trailing slash", req: withRequest(func(r *http.Request) { r.URL.Path = "/token/" }), wantStatus: 404, wantError: "not_found"},
		{name: "root", req: withRequest(func(r *http.Request) { r.URL.Path = "/" }), wantStatus: 404, wantError: "not_found"},
	}
	u := newUpstream(t, tokenOK)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			p := newProxy(t, u, slog.New(slog.NewJSONHandler(&logs, nil)))
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, tc.req(t))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, tc.wantStatus, rec.Body)
			}
			if got := errorCode(t, rec); got != tc.wantError {
				t.Errorf("error = %q, want %q", got, tc.wantError)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q", got)
			}
			if tc.wantStatus == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != http.MethodPost {
				t.Errorf("Allow = %q, want POST", rec.Header().Get("Allow"))
			}
			if n := u.calls.Load(); n != 0 {
				t.Fatalf("the IdP was called %d times for a refused request", n)
			}
			assertLogClean(t, logs.String())
		})
	}
}

// assertLogClean fails when the log holds any request secret, or a grant
// type the route does not relay.
func assertLogClean(t *testing.T, logs string) {
	t.Helper()
	if strings.Count(logs, "\n") != 1 {
		t.Errorf("want exactly one log line, got %q", logs)
	}
	for _, secret := range []string{testCode, testVerifier, testRefresh, testProof, "s3cret", "client_secret", "password", "token-exchange", "ZGF0YXBsYW5l"} {
		if strings.Contains(logs, secret) {
			t.Errorf("log %q contains %q", logs, secret)
		}
	}
}

func TestProxyRelays(t *testing.T) {
	tests := []struct {
		name       string
		form       url.Values
		wantParams []string
	}{
		{name: "authorization code", form: codeForm(), wantParams: []string{"client_id", "code", "code_verifier", "grant_type", "redirect_uri"}},
		{name: "refresh", form: refreshForm(), wantParams: []string{"client_id", "grant_type", "refresh_token"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := newUpstream(t, tokenOK)
			var logs bytes.Buffer
			p := newProxy(t, u, slog.New(slog.NewJSONHandler(&logs, nil)))
			req := tokenRequest(t, tc.form.Encode())
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
			req.Header.Set("Cookie", "__Host-allodium-tool=sid")
			req.Header.Set("X-Forwarded-For", "10.0.0.7")
			req.Header.Set("X-Forwarded-Host", "evil.example.com")
			req.Header.Set("User-Agent", "allodium-kernel/1")
			req.Header.Set("X-Request-Id", "abc")
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
			}
			if got := rec.Body.String(); !strings.Contains(got, `"access_token":"at"`) {
				t.Errorf("body = %q, want the IdP's", got)
			}
			wantHeaders := http.Header{
				"Content-Type":  {"application/json;charset=UTF-8"},
				"Dpop-Nonce":    {"nonce-1"},
				"Cache-Control": {"no-store"},
			}
			if got := rec.Header(); !equalHeader(got, wantHeaders) {
				t.Errorf("response headers = %v, want %v", got, wantHeaders)
			}

			if n := u.calls.Load(); n != 1 {
				t.Fatalf("IdP calls = %d, want 1", n)
			}
			if u.req.Method != http.MethodPost || u.req.URL.Path != "/realms/acme/protocol/openid-connect/token" || u.req.URL.RawQuery != "" {
				t.Errorf("upstream request = %s %s", u.req.Method, u.req.URL)
			}
			if got := slices.Sorted(maps.Keys(u.form)); !slices.Equal(got, tc.wantParams) {
				t.Errorf("upstream params = %v, want %v", got, tc.wantParams)
			}
			for k := range u.form {
				if u.form.Get(k) != tc.form.Get(k) {
					t.Errorf("upstream %s = %q, want %q", k, u.form.Get(k), tc.form.Get(k))
				}
			}
			assertUpstreamHeaders(t, u.req.Header)
			assertLogClean(t, logs.String())
			for _, want := range []string{`"outcome":"relayed"`, `"grant_type":"` + tc.form.Get("grant_type") + `"`, `"upstream_status":200`} {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("log %q lacks %s", logs.String(), want)
				}
			}
		})
	}
}

// assertUpstreamHeaders checks that only the token request's own headers,
// and the transport's framing, reach the IdP.
func assertUpstreamHeaders(t *testing.T, h http.Header) {
	t.Helper()
	if h.Get("Content-Type") != "application/x-www-form-urlencoded" || h.Get("Accept") != "application/json" ||
		len(h.Values("DPoP")) != 1 || h.Get("DPoP") != testProof {
		t.Errorf("upstream headers = %v", h)
	}
	framing := map[string]bool{"Content-Length": true, "Accept-Encoding": true}
	for k := range h {
		switch {
		case framing[k]:
		case k == "Content-Type", k == "Accept", k == "Dpop":
		default:
			t.Errorf("upstream got header %s: %v", k, h.Values(k))
		}
	}
}

func equalHeader(got, want http.Header) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if !slices.Equal(got[k], v) {
			return false
		}
	}
	return true
}

func TestProxyPassesIdPErrorsThrough(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("DPoP-Nonce", "nonce-2")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
	})
	p := newProxy(t, u, slog.New(slog.DiscardHandler))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, tokenRequest(t, refreshForm().Encode()))
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "use_dpop_nonce" {
		t.Fatalf("response = %d %q, want the IdP's 400", rec.Code, rec.Body)
	}
	if rec.Header().Get("DPoP-Nonce") != "nonce-2" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v", rec.Header())
	}
}

func TestProxyResponseWithoutOptionalHeaders(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["Content-Type"] = nil // stop net/http sniffing one
		w.WriteHeader(http.StatusUnauthorized)
	})
	p := newProxy(t, u, slog.New(slog.DiscardHandler))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, tokenRequest(t, refreshForm().Encode()))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", rec.Code)
	}
	if _, ok := rec.Header()["Dpop-Nonce"]; ok {
		t.Errorf("DPoP-Nonce set without one upstream: %v", rec.Header())
	}
	if _, ok := rec.Header()["Content-Type"]; ok {
		t.Errorf("Content-Type set without one upstream: %v", rec.Header())
	}
}

func TestProxyDoesNotFollowRedirects(t *testing.T) {
	elsewhere := newUpstream(t, tokenOK)
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.srv.URL+"/token", http.StatusTemporaryRedirect)
	})
	p := newProxy(t, u, slog.New(slog.DiscardHandler))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, tokenRequest(t, refreshForm().Encode()))
	if rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != "" {
		t.Fatalf("response = %d %v, want the 307 without its Location", rec.Code, rec.Header())
	}
	if n := elsewhere.calls.Load(); n != 0 {
		t.Fatalf("the redirect was followed %d times", n)
	}
}

func TestProxyUpstreamFailures(t *testing.T) {
	t.Run("unreachable", func(t *testing.T) {
		u := newUpstream(t, tokenOK)
		u.srv.Close()
		var logs bytes.Buffer
		p := newProxy(t, u, slog.New(slog.NewJSONHandler(&logs, nil)))
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, tokenRequest(t, refreshForm().Encode()))
		if rec.Code != http.StatusBadGateway || errorCode(t, rec) != "temporarily_unavailable" {
			t.Fatalf("response = %d %q", rec.Code, rec.Body)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("headers = %v", rec.Header())
		}
		assertLogClean(t, logs.String())
		if !strings.Contains(logs.String(), `"outcome":"upstream_unavailable"`) {
			t.Errorf("log = %q", logs.String())
		}
	})
	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		u := newUpstream(t, func(http.ResponseWriter, *http.Request) { <-release })
		defer close(release)
		client := u.srv.Client()
		client.Timeout = 50 * time.Millisecond
		p, err := New(testClientID, u.srv.URL+"/token", client, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, tokenRequest(t, refreshForm().Encode()))
		if rec.Code != http.StatusBadGateway || errorCode(t, rec) != "temporarily_unavailable" {
			t.Fatalf("response = %d %q", rec.Code, rec.Body)
		}
	})
	t.Run("oversized body", func(t *testing.T) {
		u := newUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxResponseBodyBytes+1))
		})
		p := newProxy(t, u, slog.New(slog.DiscardHandler))
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, tokenRequest(t, refreshForm().Encode()))
		if rec.Code != http.StatusBadGateway || errorCode(t, rec) != "server_error" {
			t.Fatalf("response = %d %q", rec.Code, rec.Body)
		}
	})
	t.Run("body at the cap", func(t *testing.T) {
		u := newUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxResponseBodyBytes))
		})
		p := newProxy(t, u, slog.New(slog.DiscardHandler))
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, tokenRequest(t, refreshForm().Encode()))
		if rec.Code != http.StatusOK || rec.Body.Len() != maxResponseBodyBytes {
			t.Fatalf("response = %d, %d bytes", rec.Code, rec.Body.Len())
		}
	})
	t.Run("body cut short", func(t *testing.T) {
		u := newUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte(`{"access`))
		})
		p := newProxy(t, u, slog.New(slog.DiscardHandler))
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, tokenRequest(t, refreshForm().Encode()))
		if rec.Code != http.StatusBadGateway || errorCode(t, rec) != "temporarily_unavailable" {
			t.Fatalf("response = %d %q", rec.Code, rec.Body)
		}
	})
}

func TestNew(t *testing.T) {
	client := &http.Client{}
	p, err := New(testClientID, "https://idp.acme.internal/realms/acme/protocol/openid-connect/token", client, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.log == nil {
		t.Error("nil log not defaulted")
	}
	if p.client == client || client.CheckRedirect != nil {
		t.Error("New must configure its own copy of the client, not the caller's")
	}

	tests := []struct {
		name, clientID, endpoint string
		client                   *http.Client
		want                     string
	}{
		{name: "bad client id", clientID: "workspace-ui", endpoint: "https://idp/token", client: client, want: "client ID"},
		{name: "bad endpoint", clientID: testClientID, endpoint: "http://idp/token", client: client, want: "token endpoint"},
		{name: "no client", clientID: testClientID, endpoint: "https://idp/token", want: "http client"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.clientID, tc.endpoint, tc.client, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateClientID(t *testing.T) {
	for _, id := range []string{"dataplane-kernel-ws1", "dataplane-kernel-7f3a-B9", "dataplane-kernel--"} {
		if err := ValidateClientID(id); err != nil {
			t.Errorf("ValidateClientID(%q) = %v", id, err)
		}
	}
	for _, id := range []string{"", "dataplane-kernel-", "dataplane-kernel-ws_1", "dataplane-kernel-ws.1", "Dataplane-kernel-ws", "x-dataplane-kernel-ws", "dataplane-kernel-ws\n", "workspace-ui"} {
		if err := ValidateClientID(id); err == nil {
			t.Errorf("ValidateClientID(%q) accepted", id)
		}
	}
}

func TestValidateTokenEndpoint(t *testing.T) {
	for _, e := range []string{"https://idp.acme.internal/realms/acme/protocol/openid-connect/token", "https://10.0.0.1:8443/token"} {
		if err := ValidateTokenEndpoint(e); err != nil {
			t.Errorf("ValidateTokenEndpoint(%q) = %v", e, err)
		}
	}
	for _, e := range []string{
		"", "http://idp/token", "idp/token", "https:///token", "https://user:pass@idp/token",
		"https://idp/token?realm=acme", "https://idp/token?", "https://idp/token#x", "https://idp/%zz",
	} {
		if err := ValidateTokenEndpoint(e); err == nil {
			t.Errorf("ValidateTokenEndpoint(%q) accepted", e)
		}
	}
}

// failingTransport fails every request, before any connection.
type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no route")
}

func TestProxySendFailsOnTransportError(t *testing.T) {
	p, err := New(testClientID, "https://idp.acme.internal/token", &http.Client{Transport: failingTransport{}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, tokenRequest(t, codeForm().Encode()))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d", rec.Code)
	}
}
