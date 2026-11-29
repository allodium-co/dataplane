package catalogapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/authz/app"
	gateway "github.com/allodium-co/dataplane/internal/domain"
)

const testCode = "s3cr3t-sign-in-code"

// fakeSubjects maps a bearer token to its subject; any other token does not
// verify. err, when set, is returned for every token.
type fakeSubjects struct {
	subjects map[string]string
	err      error
}

func (f fakeSubjects) Subject(_ context.Context, bearer string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	s, ok := f.subjects[bearer]
	if !ok {
		return "", fmt.Errorf("%w: bad signature", ErrInvalidToken)
	}
	return s, nil
}

var subjects = fakeSubjects{subjects: map[string]string{"user-token": "alice"}}

// fakeIssuer returns code or err, and records what it was asked for.
type fakeIssuer struct {
	code  string
	err   error
	asked []string
}

func (f *fakeIssuer) IssueSignInCode(_ context.Context, subject, sessionID string, framed bool) (string, error) {
	ask := subject + "/" + sessionID
	if framed {
		ask += "/framed"
	}
	f.asked = append(f.asked, ask)
	return f.code, f.err
}

type signInRequest struct {
	method, path, body string
	auth               []string
}

func serveSignIn(t *testing.T, issuer SignInCodeIssuer, tk TokenSubject, log *slog.Logger, req signInRequest) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader = http.NoBody
	if req.body != "" {
		body = strings.NewReader(req.body)
	}
	r := httptest.NewRequestWithContext(t.Context(), req.method, req.path, body)
	for _, a := range req.auth {
		r.Header.Add("Authorization", a)
	}
	rec := httptest.NewRecorder()
	NewSignInHandler(issuer, tk, log).ServeHTTP(rec, r)
	return rec
}

func asUser(body string) signInRequest {
	return signInRequest{method: http.MethodPost, path: SignInPath, body: body, auth: []string{"Bearer user-token"}}
}

func TestIssuesASignInCode(t *testing.T) {
	issuer := &fakeIssuer{code: testCode}
	rec := serveSignIn(t, issuer, subjects, discard(), asUser(`{"session_id":"nb-7f3a"}`))
	assertResponse(t, rec, http.StatusOK, `{"code":"`+testCode+`","expires_in":30}`)
	if strings.Join(issuer.asked, ",") != "alice/nb-7f3a" {
		t.Fatalf("issuer asked for %v, want alice/nb-7f3a", issuer.asked)
	}
}

// framed is optional and false when absent; the issuer gets it as sent, and
// the response is the same either way.
func TestSignInFramed(t *testing.T) {
	for _, tc := range []struct{ name, body, asked string }{
		{name: "absent", body: `{"session_id":"nb-7f3a"}`, asked: "alice/nb-7f3a"},
		{name: "false", body: `{"session_id":"nb-7f3a","framed":false}`, asked: "alice/nb-7f3a"},
		{name: "true", body: `{"session_id":"nb-7f3a","framed":true}`, asked: "alice/nb-7f3a/framed"},
		{name: "first", body: `{"framed":true,"session_id":"nb-7f3a"}`, asked: "alice/nb-7f3a/framed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &fakeIssuer{code: testCode}
			rec := serveSignIn(t, issuer, subjects, discard(), asUser(tc.body))
			assertResponse(t, rec, http.StatusOK, `{"code":"`+testCode+`","expires_in":30}`)
			if strings.Join(issuer.asked, ",") != tc.asked {
				t.Fatalf("issuer asked for %v, want %s", issuer.asked, tc.asked)
			}
		})
	}
}

// The subject is the verified token's: a body that names one is refused,
// and the token's subject is the only one the issuer ever sees.
func TestSignInSubjectComesFromTheToken(t *testing.T) {
	for _, body := range []string{
		`{"session_id":"nb-7f3a","subject":"mallory"}`,
		`{"session_id":"nb-7f3a","sub":"mallory"}`,
	} {
		issuer := &fakeIssuer{code: testCode}
		rec := serveSignIn(t, issuer, subjects, discard(), asUser(body))
		assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_request"}`)
		if len(issuer.asked) != 0 {
			t.Fatalf("issuer asked for %v", issuer.asked)
		}
	}
	issuer := &fakeIssuer{code: testCode}
	tk := fakeSubjects{subjects: map[string]string{"user-token": "bob"}}
	serveSignIn(t, issuer, tk, discard(), asUser(`{"session_id":"nb-7f3a"}`))
	if strings.Join(issuer.asked, ",") != "bob/nb-7f3a" {
		t.Fatalf("issuer asked for %v, want the token's subject", issuer.asked)
	}
}

func TestRefusesABadSignInBody(t *testing.T) {
	tests := []struct{ name, body string }{
		{name: "no body", body: ""},
		{name: "not json", body: "nb-7f3a"},
		{name: "a string", body: `"nb-7f3a"`},
		{name: "two documents", body: `{"session_id":"a"}{"session_id":"b"}`},
		{name: "trailing garbage", body: `{"session_id":"a"} x`},
		{name: "unknown field", body: `{"session_id":"a","host":"t-a.example.com"}`},
		{name: "session_id not a string", body: `{"session_id":1}`},
		{name: "too large", body: `{"session_id":"a","pad":"` + strings.Repeat("x", maxSignInBodyBytes) + `"}`},
		{name: "too large whitespace", body: `{"session_id":"a"}` + strings.Repeat(" ", maxSignInBodyBytes)},
		{name: "no session_id", body: `{}`},
		{name: "null", body: `null`},
		{name: "empty session_id", body: `{"session_id":""}`},
		{name: "upper case", body: `{"session_id":"NB-7F3A"}`},
		{name: "leading dash", body: `{"session_id":"-nb"}`},
		{name: "trailing dash", body: `{"session_id":"nb-"}`},
		{name: "dot", body: `{"session_id":"nb.7f3a"}`},
		{name: "slash", body: `{"session_id":"nb/7f3a"}`},
		{name: "62 characters", body: `{"session_id":"` + strings.Repeat("a", 62) + `"}`},
		{name: "framed a string", body: `{"session_id":"nb-7f3a","framed":"true"}`},
		{name: "framed a number", body: `{"session_id":"nb-7f3a","framed":1}`},
		{name: "framed an object", body: `{"session_id":"nb-7f3a","framed":{}}`},
		{name: "framed alone", body: `{"framed":true}`},
		{name: "framed in a second document", body: `{"session_id":"nb-7f3a"}{"framed":true}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &fakeIssuer{code: testCode}
			rec := serveSignIn(t, issuer, subjects, discard(), asUser(tc.body))
			assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_request"}`)
			if len(issuer.asked) != 0 {
				t.Fatalf("issuer asked for %v", issuer.asked)
			}
		})
	}
}

func TestSignInIssuerAnswers(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantBody   string
	}{
		{name: "invalid grant", err: app.ErrInvalidToolGrant, wantStatus: http.StatusBadRequest, wantBody: `{"error":"invalid_request"}`},
		{name: "disabled", err: app.ErrToolSessionsDisabled, wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"sign_in_unavailable"}`},
		{name: "store outage", err: errors.New("authz: store sign-in code: toolstore: put code: dial tcp: connection refused"), wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"sign_in_unavailable"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &fakeIssuer{code: testCode, err: tc.err}
			rec := serveSignIn(t, issuer, subjects, discard(), asUser(`{"session_id":"nb-7f3a"}`))
			assertResponse(t, rec, tc.wantStatus, tc.wantBody)
		})
	}
}

func TestSignInAuthentication(t *testing.T) {
	tests := []struct {
		name       string
		tokens     TokenSubject
		auth       []string
		wantStatus int
		wantBody   string
	}{
		{name: "no token", tokens: subjects, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "DPoP scheme", tokens: subjects, auth: []string{"DPoP user-token"}, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "no token after the scheme", tokens: subjects, auth: []string{"Bearer "}, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "two headers", tokens: subjects, auth: []string{"Bearer user-token", "Bearer user-token"}, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "token does not verify", tokens: subjects, auth: []string{"Bearer forged"}, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "key set unavailable", tokens: fakeSubjects{err: errors.New("jwks: fetch: HTTP 503")}, auth: []string{"Bearer user-token"}, wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"sign_in_unavailable"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &fakeIssuer{code: testCode}
			req := signInRequest{method: http.MethodPost, path: SignInPath, body: `{"session_id":"nb-7f3a"}`, auth: tc.auth}
			rec := serveSignIn(t, issuer, tc.tokens, discard(), req)
			assertResponse(t, rec, tc.wantStatus, tc.wantBody)
			if len(issuer.asked) != 0 {
				t.Fatalf("issuer asked for %v", issuer.asked)
			}
		})
	}
}

// The log carries the cause of a failure and never the code, the token or
// the body.
func TestSignInLogsNoSecret(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	for _, issuer := range []*fakeIssuer{
		{code: testCode},
		{code: testCode, err: errors.New("authz: store sign-in code: connection refused")},
	} {
		serveSignIn(t, issuer, subjects, log, asUser(`{"session_id":"nb-7f3a"}`))
	}
	got := logs.String()
	if !strings.Contains(got, "connection refused") {
		t.Fatalf("log = %s; want the cause", got)
	}
	for _, secret := range []string{testCode, "user-token", "nb-7f3a"} {
		if strings.Contains(got, secret) {
			t.Fatalf("log = %s; carries %q", got, secret)
		}
	}
}

// The agent renders the sign-in route onto the catalog host, and the
// gateway forwards only that exact path here, so the two must agree.
func TestSignInPathMatchesTheRouteRenderer(t *testing.T) {
	if SignInPath != gateway.GatewayToolSignInPath {
		t.Fatalf("SignInPath = %q, route renderer routes %q", SignInPath, gateway.GatewayToolSignInPath)
	}
}

func TestServesOnlyPOSTOnTheSignInPath(t *testing.T) {
	tests := []struct {
		method, path string
		want         int
	}{
		{method: http.MethodGet, path: SignInPath, want: http.StatusMethodNotAllowed},
		{method: http.MethodPut, path: SignInPath, want: http.StatusMethodNotAllowed},
		{method: http.MethodDelete, path: SignInPath, want: http.StatusMethodNotAllowed},
		{method: http.MethodOptions, path: SignInPath, want: http.StatusMethodNotAllowed},
		{method: http.MethodPost, path: SignInPath + "/", want: http.StatusNotFound},
		{method: http.MethodPost, path: SignInPath + "/nb-7f3a", want: http.StatusNotFound},
		{method: http.MethodPost, path: GroupsPath, want: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			issuer := &fakeIssuer{code: testCode}
			req := signInRequest{method: tc.method, path: tc.path, body: `{"session_id":"nb-7f3a"}`, auth: []string{"Bearer user-token"}}
			if rec := serveSignIn(t, issuer, subjects, discard(), req); rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			if len(issuer.asked) != 0 {
				t.Fatalf("issuer asked for %v", issuer.asked)
			}
		})
	}
}
