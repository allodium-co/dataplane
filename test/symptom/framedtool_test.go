package symptom

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"

	"github.com/allodium-co/dataplane/internal/authz/catalogapi"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	gateway "github.com/allodium-co/dataplane/internal/domain"
)

// The workspace's origin, as newToolGateway configures the verifier, and
// the session's identity host, which the tool route's landing URL names.
const (
	workspaceOrigin      = "https://acme.app.allodium.io"
	toolIdentityHostName = "k-" + toolSessionID + ".dp.example.com"
	toolKernelLoginURL   = "https://" + toolIdentityHostName + gateway.ToolKernelLoginPath
	workspaceToken       = "workspace-access-token"
)

// workspaceTokens verifies the workspace's token as the session owner's.
type workspaceTokens struct{}

func (workspaceTokens) Subject(_ context.Context, bearer string) (string, error) {
	if bearer != workspaceToken {
		return "", fmt.Errorf("%w: unknown token", catalogapi.ErrInvalidToken)
	}
	return toolOwnerSub, nil
}

// requestCode is the workspace asking the catalog host's sign-in endpoint
// for a code with body, as the session's owner.
func (g *toolGateway) requestCode(t *testing.T, body string) string {
	t.Helper()
	h := catalogapi.NewSignInHandler(g.checker, workspaceTokens{}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, catalogapi.SignInPath, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+workspaceToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign-in code for %s: status %d (%s), want 200", body, rec.Code, rec.Body)
	}
	var resp struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Code == "" {
		t.Fatalf("sign-in code response %s: %v", rec.Body, err)
	}
	return resp.Code
}

// browse asks the gateway about a browser's GET of path on host, sending
// headers, on the route Envoy matches there: the tool route of a session
// with a kernel identity on the tool host, the identity host's catch-all
// on the identity host.
func (g *toolGateway) browse(t *testing.T, host, path string, headers map[string]string) *authv3.CheckResponse {
	t.Helper()
	ext := map[string]string{
		gateway.GatewayToolSessionIDKey: toolSessionID,
		gateway.GatewayToolOwnerSubKey:  toolOwnerSub,
	}
	if host == toolHostName {
		ext[gateway.GatewayToolLandingURLKey] = toolKernelLoginURL
	} else {
		ext[gateway.GatewayToolLandingPathKey] = gateway.ToolKernelLoginPath
	}
	resp, err := g.server.Check(t.Context(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "GET", Host: host, Path: path, Headers: headers,
		}},
		ContextExtensions: ext,
	}})
	if err != nil {
		t.Fatalf("Check(%s): %v", host, err)
	}
	return resp
}

// response is the status, headers and body the browser gets for a request
// the gateway answers itself.
type response struct {
	status  int32
	headers map[string]string
	body    string
}

func answered(t *testing.T, resp *authv3.CheckResponse) response {
	t.Helper()
	den := resp.GetDeniedResponse()
	if den == nil {
		t.Fatalf("the gateway let the request through: %v", resp)
	}
	r := response{status: int32(den.GetStatus().GetCode()), headers: map[string]string{}, body: den.GetBody()}
	for _, h := range den.GetHeaders() {
		r.headers[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	return r
}

// cookiePair is the name=value a Set-Cookie gives back, and its attributes.
func cookiePair(setCookie string) (pair, attrs string) {
	pair, attrs, _ = strings.Cut(setCookie, "; ")
	return pair, attrs
}

// Symptom: the workspace shows a user's tool session in a frame, and the
// tool never loads there: the sign-in chains the frame to the identity
// host, which refuses to be framed, and the session cookie it sets is one a
// browser drops in a frame on another site. A code the workspace asks for
// framed must sign the frame in on the tool host itself, with a cookie the
// browser keeps there, and the frame's next request must be let through.
func TestFramedToolSignsInOnTheToolHost(t *testing.T) {
	g := newToolGateway(t)
	code := g.requestCode(t, `{"session_id":"`+toolSessionID+`","framed":true}`)

	r := answered(t, g.browse(t, toolHostName, "/nb?x=1&__allodium_code="+code, map[string]string{"sec-fetch-dest": "iframe"}))

	if r.status != 302 {
		t.Fatalf("framed sign-in: status %d (%s), want a 302", r.status, r.body)
	}
	if want := "https://" + toolHostName + "/nb?x=1"; r.headers["location"] != want {
		t.Fatalf("framed sign-in sends the frame to %q, want %q on the tool host", r.headers["location"], want)
	}
	pair, attrs := cookiePair(r.headers["set-cookie"])
	if !strings.HasPrefix(pair, domain.ToolCookieName+"=") || attrs != "Path=/; Secure; HttpOnly; SameSite=None; Partitioned" {
		t.Fatalf("framed sign-in sets %q, want the __Host- session cookie with SameSite=None; Partitioned", r.headers["set-cookie"])
	}
	allowedUpstream(t, g.browse(t, toolHostName, "/nb?x=1", map[string]string{"cookie": pair, "sec-fetch-dest": "iframe"}))
}

// Control: a code the workspace asks for without "framed", as it opens the
// tool in a window of its own, signs in as before: a SameSite=Lax cookie on
// the tool host, chained to the identity host with a new code.
func TestToolSignInOutsideAFrameIsUnchanged(t *testing.T) {
	g := newToolGateway(t)
	code := g.requestCode(t, `{"session_id":"`+toolSessionID+`"}`)

	r := answered(t, g.browse(t, toolHostName, "/nb?x=1&__allodium_code="+code, nil))

	if r.status != 302 || !strings.HasPrefix(r.headers["location"], toolKernelLoginURL+"?__allodium_code=") {
		t.Fatalf("sign-in: status %d to %q, want a 302 chained to %s", r.status, r.headers["location"], toolKernelLoginURL)
	}
	pair, attrs := cookiePair(r.headers["set-cookie"])
	if !strings.HasPrefix(pair, domain.ToolCookieName+"=") || attrs != "Path=/; Secure; HttpOnly; SameSite=Lax" {
		t.Fatalf("sign-in sets %q, want the SameSite=Lax session cookie", r.headers["set-cookie"])
	}
}

// Symptom: a frame on a tool host with no session, a spent code or none,
// shows the workspace a bare "tool_access_denied" it cannot react to. Such
// a framed request must get a page that tells the workspace, and only the
// workspace's origin, that there is no session, under a CSP that runs that
// page's script alone. Controls: the same request outside a frame, and a
// framed one to the identity host, get the plain refusal as before.
func TestFramedToolWithoutASessionTellsTheWorkspace(t *testing.T) {
	g := newToolGateway(t)
	spent := g.requestCode(t, `{"session_id":"`+toolSessionID+`"}`)
	answered(t, g.browse(t, toolHostName, "/?__allodium_code="+spent, nil))
	iframe := map[string]string{"sec-fetch-dest": "iframe"}

	for name, path := range map[string]string{"no code": "/", "a spent code": "/?__allodium_code=" + spent} {
		t.Run(name, func(t *testing.T) {
			r := answered(t, g.browse(t, toolHostName, path, iframe))
			if r.status != 403 || r.headers["content-type"] != "text/html; charset=utf-8" {
				t.Fatalf("framed request without a session: status %d, %s (%s), want the 403 page", r.status, r.headers["content-type"], r.body)
			}
			assertNoSessionPage(t, r)
		})
	}

	for name, r := range map[string]response{
		"outside a frame":              answered(t, g.browse(t, toolHostName, "/", nil)),
		"a frame on the identity host": answered(t, g.browse(t, toolIdentityHostName, "/", iframe)),
	} {
		if r.status != 403 || r.body != "tool_access_denied" || r.headers["content-type"] != "text/plain" {
			t.Errorf("%s: status %d, %s %q; want the plain tool_access_denied", name, r.status, r.headers["content-type"], r.body)
		}
	}
}

// assertNoSessionPage holds the page to telling the workspace origin, and
// nothing else, that there is no session: its one script posts
// {kind: "no-session"} to the origin the page names, which is the
// workspace's, and the CSP admits that script by its hash and lets only the
// workspace frame the page.
func assertNoSessionPage(t *testing.T, r response) {
	t.Helper()
	_, rest, _ := strings.Cut(r.body, "<script>")
	script, _, ok := strings.Cut(rest, "</script>")
	if !ok || strings.Count(r.body, "<script") != 1 {
		t.Fatalf("page = %s, want one inline script", r.body)
	}
	if !strings.Contains(script, `postMessage({kind: "no-session"}, document.documentElement.dataset.workspaceOrigin)`) || strings.Contains(script, `"*"`) {
		t.Fatalf("script = %s, want it to post no-session to the page's workspace origin", script)
	}
	if !strings.Contains(r.body, `<html data-workspace-origin="`+workspaceOrigin+`">`) {
		t.Fatalf("page = %s, want it to name the workspace origin %s", r.body, workspaceOrigin)
	}
	sum := sha256.Sum256([]byte(script))
	csp := r.headers["content-security-policy"]
	for _, directive := range []string{
		"default-src 'none'",
		"script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'",
		"frame-ancestors " + workspaceOrigin,
	} {
		if !strings.Contains(csp, directive) {
			t.Fatalf("content-security-policy = %q, want %q", csp, directive)
		}
	}
	if r.headers["cache-control"] != "no-store" || r.headers["x-content-type-options"] != "nosniff" {
		t.Fatalf("headers = %v, want no-store and nosniff", r.headers)
	}
	for _, leak := range []string{toolSessionID + ".", toolOwnerSub} {
		if strings.Contains(r.body, leak) {
			t.Fatalf("page carries %q", leak)
		}
	}
}
