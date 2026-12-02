package symptom

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc/codes"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/extauthz"
	"github.com/allodium-co/dataplane/internal/authz/toolstore"
	gateway "github.com/allodium-co/dataplane/internal/domain"
)

// The tool host of one user's notebook session, as the gateway routes it.
const (
	toolSessionID = "nb1"
	toolOwnerSub  = "user-42"
	toolHostName  = "t-" + toolSessionID + ".dp.example.com"
)

// toolGateway is the auth gateway's verifier wired as production wires it:
// the checker with tool sessions on a Valkey store, behind the Envoy
// ext_authz server. Valkey is miniredis, so the test needs no API server.
type toolGateway struct {
	checker *app.Checker
	server  *extauthz.Server
}

func newToolGateway(t *testing.T) *toolGateway {
	t.Helper()
	return newToolGatewayOn(t, toolstore.New(miniredis.RunT(t).Addr(), "", "authz:tool:", plaintextValkey))
}

// newToolGatewayOn wires the gateway on store, which it closes when the
// test ends.
func newToolGatewayOn(t *testing.T, store *toolstore.Store) *toolGateway {
	t.Helper()
	t.Cleanup(func() { _ = store.Close() })
	checker, err := app.NewChecker(domain.Config{
		Issuer:        "https://idp.example.com/realms/acme",
		Audience:      "allodium-data-plane",
		AllowedOrigin: "https://acme.app.allodium.io",
	}, noKeys{}, noReplay{}, nil)
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	if err := checker.EnableToolSessions(store, nil); err != nil {
		t.Fatalf("EnableToolSessions: %v", err)
	}
	return &toolGateway{checker: checker, server: extauthz.New(checker, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))}
}

// noKeys and noReplay stand in for the DPoP path's ports, which no tool
// host request reaches.
type noKeys struct{}

func (noKeys) KeySet(context.Context) (jose.JSONWebKeySet, error) { return jose.JSONWebKeySet{}, nil }

type noReplay struct{}

func (noReplay) Claim(context.Context, string, string, time.Duration, int) (domain.ProofClaim, error) {
	return domain.ProofClaim{Outcome: domain.ClaimFirstUse}, nil
}

// issue is a sign-in code for the session's owner, as the workspace gets one.
func (g *toolGateway) issue(t *testing.T) string {
	t.Helper()
	code, err := g.checker.IssueSignInCode(t.Context(), toolOwnerSub, toolSessionID, false)
	if err != nil {
		t.Fatalf("IssueSignInCode: %v", err)
	}
	return code
}

// get asks the gateway about a browser's GET of path on the tool host, with
// the context extensions the tool's route sets and cookie, if any.
func (g *toolGateway) get(t *testing.T, path, cookie string) *authv3.CheckResponse {
	t.Helper()
	headers := map[string]string{}
	if cookie != "" {
		headers["cookie"] = cookie
	}
	resp, err := g.server.Check(t.Context(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "GET", Host: toolHostName, Path: path, Headers: headers,
		}},
		ContextExtensions: map[string]string{
			gateway.GatewayToolSessionIDKey: toolSessionID,
			gateway.GatewayToolOwnerSubKey:  toolOwnerSub,
		},
	}})
	if err != nil {
		t.Fatalf("Check(%s): %v", path, err)
	}
	return resp
}

// signIn follows a sign-in URL from a browser holding cookie, if any, and
// returns the session cookie the 302 sets, as the browser will send it back.
func (g *toolGateway) signIn(t *testing.T, path, cookie string) string {
	t.Helper()
	resp := g.get(t, path, cookie)
	denied := resp.GetDeniedResponse()
	if denied.GetStatus().GetCode() != 302 {
		t.Fatalf("sign-in by %s: status %d (%s), want the sign-in's 302", redact(path), denied.GetStatus().GetCode(), denied.GetBody())
	}
	for _, h := range denied.GetHeaders() {
		if h.GetHeader().GetKey() != "set-cookie" {
			continue
		}
		if pair, _, _ := strings.Cut(h.GetHeader().GetValue(), ";"); strings.HasPrefix(pair, domain.ToolCookieName+"=") {
			return pair
		}
	}
	t.Fatalf("sign-in by %s: 302 without the session cookie: %v", redact(path), denied.GetHeaders())
	return ""
}

// redact names a sign-in URL without its code.
func redact(path string) string {
	p, _, _ := strings.Cut(path, "=")
	return p + "=…"
}

// Symptom: a notebook app's own "?code=", an OAuth callback say, on a tool
// host the user is signed in to is refused by the gateway with a 403
// instead of reaching the pod. A signed-in browser's request carrying the
// app's code must be allowed upstream with its query exactly as sent, and
// the gateway must not spend it, even when its value happens to be a live
// sign-in code: that code signs in afterwards.
func TestToolHostPassesTheToolsOwnCodeToThePod(t *testing.T) {
	for _, tc := range []struct {
		name       string
		liveSignIn bool
	}{
		{name: "an OAuth code"},
		{name: "a value that is a live sign-in code", liveSignIn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newToolGateway(t)
			cookie := g.signIn(t, "/?__allodium_code="+g.issue(t), "")
			appCode := "an-oauth-code"
			if tc.liveSignIn {
				appCode = g.issue(t)
			}

			resp := g.get(t, "/oauth/callback?code="+appCode+"&state=xyz", cookie)

			ok := allowedUpstream(t, resp)
			if len(ok.GetQueryParametersToRemove()) != 0 || len(ok.GetQueryParametersToSet()) != 0 {
				t.Fatalf("the gateway rewrites the app's query: remove %v, set %v", ok.GetQueryParametersToRemove(), ok.GetQueryParametersToSet())
			}
			for _, h := range ok.GetHeaders() {
				if h.GetHeader().GetKey() == ":path" {
					t.Fatalf("the gateway rewrites the path to %q", h.GetHeader().GetValue())
				}
			}
			if tc.liveSignIn {
				g.signIn(t, "/?__allodium_code="+appCode, "")
			}
		})
	}
}

// Controls: the namespaced sign-in code is single-use and signs in again
// over a live session, so that reopening the tool from the workspace signs
// a signed-out kernel back in. A "code" is never a sign-in: a browser with
// no session that carries a live sign-in code in it gets the cookie's
// refusal, and the code is left for its real sign-in.
func TestToolHostSignIn(t *testing.T) {
	t.Run("a namespaced code is spent on first use", func(t *testing.T) {
		g := newToolGateway(t)
		path := "/?__allodium_code=" + g.issue(t)
		g.signIn(t, path, "")
		if status := g.get(t, path, "").GetDeniedResponse().GetStatus().GetCode(); status != 403 {
			t.Fatalf("the same code a second time: status %d, want 403", status)
		}
	})
	t.Run("a namespaced code signs in again over a live session", func(t *testing.T) {
		g := newToolGateway(t)
		first := g.signIn(t, "/?__allodium_code="+g.issue(t), "")
		if again := g.signIn(t, "/?__allodium_code="+g.issue(t), first); again == first {
			t.Fatal("the reopen kept the old session cookie")
		}
	})
	t.Run("a live sign-in code as code is refused without a session and left unspent", func(t *testing.T) {
		g := newToolGateway(t)
		code := g.issue(t)
		if status := g.get(t, "/?code="+code, "").GetDeniedResponse().GetStatus().GetCode(); status != 403 {
			t.Fatalf("a live sign-in code as code without a cookie: status %d, want 403", status)
		}
		g.signIn(t, "/?__allodium_code="+code, "")
	})
}

// Symptom: a cookie the notebook app set itself, whose value contains a
// comma, reaches the app split into two cookies. A signed-in browser's
// request must reach the pod with the app's own cookies exactly as sent and
// without the session cookie; with no cookie of the app's, with no Cookie
// header at all; and the session ID in no header the pod receives, also
// when Envoy has joined repeated Cookie headers with ','.
func TestToolHostForwardsThePodsOwnCookiesUnchanged(t *testing.T) {
	g := newToolGateway(t)
	session := g.signIn(t, "/?__allodium_code="+g.issue(t), "")

	for _, tc := range []struct {
		name, cookie, upstream string
	}{
		{name: "the app's cookie with a comma", cookie: "prefs=a,b; " + session + "; theme=dark", upstream: "prefs=a,b; theme=dark"},
		{name: "only the session cookie", cookie: session, upstream: ""},
		{name: "repeated headers joined by Envoy", cookie: "a=1, " + session, upstream: "a=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok := allowedUpstream(t, g.get(t, "/", tc.cookie))
			got, set := upstreamHeader(ok, "cookie")
			if tc.upstream == "" {
				if set || !slices.Contains(ok.GetHeadersToRemove(), "cookie") {
					t.Fatalf("the pod's Cookie header: set %t to %q, removed %v; want it removed", set, got, ok.GetHeadersToRemove())
				}
			} else if got != tc.upstream {
				t.Fatalf("the pod receives cookie %q, want %q", got, tc.upstream)
			}
			_, id, _ := strings.Cut(session, "=")
			for _, h := range ok.GetHeaders() {
				if strings.Contains(h.GetHeader().GetValue(), id) {
					t.Fatalf("the pod receives the session ID in %s", h.GetHeader().GetKey())
				}
			}
		})
	}
}

// allowedUpstream is the OK response of an allowed request, failing the test
// on any other.
func allowedUpstream(t *testing.T, resp *authv3.CheckResponse) *authv3.OkHttpResponse {
	t.Helper()
	if code := resp.GetStatus().GetCode(); code != int32(codes.OK) {
		denied := resp.GetDeniedResponse()
		t.Fatalf("status %d (%s), want the request allowed to the pod", denied.GetStatus().GetCode(), denied.GetBody())
	}
	return resp.GetOkResponse()
}

// upstreamHeader is the value an OK response sets key to for the pod.
func upstreamHeader(ok *authv3.OkHttpResponse, key string) (string, bool) {
	for _, h := range ok.GetHeaders() {
		if h.GetHeader().GetKey() == key {
			return h.GetHeader().GetValue(), true
		}
	}
	return "", false
}
