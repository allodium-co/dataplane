package polaris

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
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
	testClientID     = "gateway-identity-sync-id"
	testClientSecret = "s3cr3t-value-never-logged"
)

// fakePolaris serves the OAuth token endpoint and records management calls.
// A management call is answered 401 unless its bearer token is one the fake
// issued and has not revoked; otherwise mgmt answers it.
type fakePolaris struct {
	t   *testing.T
	srv *httptest.Server

	mu          sync.Mutex
	expiresIn   int
	tokenStatus int
	tokenBody   string // overrides the token response when set
	issued      int
	valid       map[string]bool
	forms       []map[string]string
	calls       []string // method + " " + escaped path, as sent
	bodies      []string
	mgmt        http.HandlerFunc
}

func newFake(t *testing.T, mgmt http.HandlerFunc) *fakePolaris {
	t.Helper()
	f := &fakePolaris{t: t, expiresIn: 3600, tokenStatus: http.StatusOK, valid: map[string]bool{}, mgmt: mgmt}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakePolaris) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == oauthPath {
		f.serveToken(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.EscapedPath())
	f.bodies = append(f.bodies, string(body))
	ok := f.valid[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	f.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.mgmt(w, r)
}

func (f *fakePolaris) serveToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		f.t.Errorf("token form: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	form := map[string]string{}
	for k := range r.PostForm {
		form[k] = r.PostForm.Get(k)
	}
	f.forms = append(f.forms, form)
	if f.tokenStatus != http.StatusOK {
		w.WriteHeader(f.tokenStatus)
		return
	}
	if f.tokenBody != "" {
		_, _ = io.WriteString(w, f.tokenBody)
		return
	}
	f.issued++
	tok := fmt.Sprintf("token-%d", f.issued)
	f.valid[tok] = true
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "bearer", "expires_in": f.expiresIn})
}

// revokeTokens makes Polaris refuse every token issued so far.
func (f *fakePolaris) revokeTokens() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.valid)
}

func (f *fakePolaris) tokenFetches() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.forms)
}

func (f *fakePolaris) callLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// clock is a settable time source.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func writeCredential(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func credentialFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "identity-sync-credential")
	writeCredential(t, p, content)
	return p
}

func newClient(t *testing.T, f *fakePolaris, credFile string, now func() time.Time) *Client {
	t.Helper()
	c, err := New(f.srv.URL, credFile, now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// status answers every management call with code and body.
func status(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

const rolesJSON = `{"roles":[
	{"name":"analysts","properties":{"allodium.idp-group":"true"}},
	{"name":"service_admin","properties":{}},
	{"name":"loaders","properties":{"allodium.idp-group":"false"}},
	{"name":"Shouty","properties":{"allodium.idp-group":"TRUE"}},
	{"name":"bare"},
	{"name":"engineers","federated":false,"properties":{"allodium.idp-group":"true","team":"x"}}
]}`

func TestTokenFetchedOnceAndReused(t *testing.T) {
	f := newFake(t, status(http.StatusOK, rolesJSON))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret+"\n"), nil)

	for range 3 {
		if _, err := c.ManagedRoles(t.Context()); err != nil {
			t.Fatalf("ManagedRoles: %v", err)
		}
	}
	if n := f.tokenFetches(); n != 1 {
		t.Fatalf("token fetches = %d, want 1", n)
	}
	want := map[string]string{
		"grant_type": "client_credentials", "client_id": testClientID,
		"client_secret": testClientSecret, "scope": "PRINCIPAL_ROLE:ALL",
	}
	got := f.forms[0]
	for k, v := range want {
		if got[k] != v {
			t.Errorf("token form %s = %q, want %q", k, got[k], v)
		}
	}
}

func TestTokenRefetchedNearExpiry(t *testing.T) {
	f := newFake(t, status(http.StatusOK, rolesJSON))
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), clk.now)
	start := clk.t

	steps := []struct {
		at   time.Duration
		want int
	}{
		{at: 0, want: 1},
		{at: time.Hour - tokenSlack - time.Second, want: 1},
		{at: time.Hour - tokenSlack, want: 2},
		{at: time.Hour, want: 2},
	}
	for _, s := range steps {
		clk.t = start.Add(s.at)
		if _, err := c.ManagedRoles(t.Context()); err != nil {
			t.Fatalf("at %s: %v", s.at, err)
		}
		if n := f.tokenFetches(); n != s.want {
			t.Fatalf("at %s: token fetches = %d, want %d", s.at, n, s.want)
		}
	}
}

func TestShortLivedTokenIsNotCached(t *testing.T) {
	f := newFake(t, status(http.StatusOK, rolesJSON))
	f.expiresIn = int(tokenSlack / time.Second)
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	for range 2 {
		if _, err := c.ManagedRoles(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.tokenFetches(); n != 2 {
		t.Fatalf("token fetches = %d, want 2", n)
	}
}

func TestRefusedTokenIsRefetchedAndCallRetriedOnce(t *testing.T) {
	f := newFake(t, status(http.StatusOK, rolesJSON))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	if _, err := c.ManagedRoles(t.Context()); err != nil {
		t.Fatal(err)
	}

	f.revokeTokens()
	if _, err := c.ManagedRoles(t.Context()); err != nil {
		t.Fatalf("ManagedRoles after revocation: %v", err)
	}
	if n := f.tokenFetches(); n != 2 {
		t.Fatalf("token fetches = %d, want 2", n)
	}
	if n := len(f.callLog()); n != 3 {
		t.Fatalf("management calls = %d, want 3 (one, then a 401 and its retry)", n)
	}
}

func TestPersistent401FailsAfterOneRetry(t *testing.T) {
	f := newFake(t, status(http.StatusUnauthorized, ""))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	err := c.RevokeRole(t.Context(), "alice", "analysts")
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("err = %v, want HTTP 401", err)
	}
	if n := len(f.callLog()); n != 2 {
		t.Fatalf("management calls = %d, want 2", n)
	}
	if n := f.tokenFetches(); n != 2 {
		t.Fatalf("token fetches = %d, want 2", n)
	}
}

func TestCredentialFileIsReadOnEveryFetch(t *testing.T) {
	f := newFake(t, status(http.StatusOK, rolesJSON))
	path := filepath.Join(t.TempDir(), "identity-sync-credential")
	c := newClient(t, f, path, nil)

	// Missing: an older Secret without the key.
	_, err := c.ManagedRoles(t.Context())
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: err = %v, want not-exist", err)
	}
	// Empty: mounted before the bootstrap job wrote it.
	writeCredential(t, path, "")
	if _, err := c.ManagedRoles(t.Context()); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty file: err = %v", err)
	}
	if n := f.tokenFetches(); n != 0 {
		t.Fatalf("token endpoint called %d times without a credential", n)
	}

	writeCredential(t, path, "first-id:first-secret")
	if _, err := c.ManagedRoles(t.Context()); err != nil {
		t.Fatalf("after the credential appeared: %v", err)
	}
	writeCredential(t, path, "second-id:second-secret")
	f.revokeTokens() // the old principal is gone, so its token is refused
	if _, err := c.ManagedRoles(t.Context()); err != nil {
		t.Fatalf("after rewrite: %v", err)
	}
	if got := f.forms[len(f.forms)-1]["client_id"]; got != "second-id" {
		t.Fatalf("client_id after rewrite = %q, want second-id", got)
	}
}

func TestParseCredential(t *testing.T) {
	tests := []struct {
		name, raw, wantID, wantSecret, wantErr string
	}{
		{name: "plain", raw: "id:secret", wantID: "id", wantSecret: "secret"},
		{name: "trailing newline", raw: "id:secret\n", wantID: "id", wantSecret: "secret"},
		{name: "colon in secret", raw: "id:se:cret", wantID: "id", wantSecret: "se:cret"},
		{name: "empty", raw: "", wantErr: "empty"},
		{name: "whitespace only", raw: " \n", wantErr: "empty"},
		{name: "no colon", raw: "idsecret", wantErr: "malformed"},
		{name: "no id", raw: ":secret", wantErr: "malformed"},
		{name: "no secret", raw: "id:", wantErr: "malformed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, secret, err := parseCredential([]byte(tc.raw))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				if raw := strings.TrimSpace(tc.raw); raw != "" && strings.Contains(err.Error(), raw) {
					t.Fatalf("error leaks the file contents: %v", err)
				}
				return
			}
			if err != nil || id != tc.wantID || secret != tc.wantSecret {
				t.Fatalf("= %q, %q, %v", id, secret, err)
			}
		})
	}
}

func TestTokenEndpointFailures(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{name: "credential refused", status: http.StatusUnauthorized, want: "token: HTTP 401"},
		{name: "server error", status: http.StatusInternalServerError, want: "token: HTTP 500"},
		{name: "not json", status: http.StatusOK, body: "<html>", want: "token: malformed response"},
		{name: "no access token", status: http.StatusOK, body: `{"expires_in":3600}`, want: "token: malformed response"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, status(http.StatusOK, rolesJSON))
			f.tokenStatus, f.tokenBody = tc.status, tc.body
			c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
			_, err := c.ManagedRoles(t.Context())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if len(f.callLog()) != 0 {
				t.Fatal("a management call was made without a token")
			}
		})
	}
}

// statusCase is one management response and whether the method must
// succeed on it.
type statusCase struct {
	code int
	body string
	ok   bool
}

func TestStatusMapping(t *testing.T) {
	methods := []struct {
		name  string
		call  func(c *Client, ctx context.Context) error
		cases []statusCase
	}{
		{
			name: "EnsurePrincipal",
			call: func(c *Client, ctx context.Context) error { return c.EnsurePrincipal(ctx, "alice") },
			cases: []statusCase{
				{code: 201, body: `{"principal":{"name":"alice"},"credentials":{"clientId":"x","clientSecret":"y"}}`, ok: true},
				{code: 409, ok: true}, {code: 404}, {code: 403}, {code: 500}, {code: 302},
			},
		},
		{
			name: "AssignRole",
			call: func(c *Client, ctx context.Context) error { return c.AssignRole(ctx, "alice", "analysts") },
			cases: []statusCase{
				{code: 201, ok: true}, {code: 409, ok: true}, {code: 404}, {code: 403}, {code: 503},
			},
		},
		{
			name: "RevokeRole",
			call: func(c *Client, ctx context.Context) error { return c.RevokeRole(ctx, "alice", "analysts") },
			cases: []statusCase{
				{code: 204, ok: true}, {code: 404, ok: true}, {code: 409}, {code: 403}, {code: 500},
				{code: 400, body: `{"error":{"message":"Operation failed: GRANT_NOT_FOUND","type":"GRANT_NOT_FOUND","code":400}}`, ok: true},
				{code: 400, body: `{"error":{"message":"Operation failed: ENTITY_NOT_FOUND","type":"ENTITY_NOT_FOUND","code":400}}`},
				{code: 400, body: `{"error":{"type":"grant_not_found"}}`},
				{code: 400, body: `{"type":"GRANT_NOT_FOUND"}`},
				{code: 400, body: `GRANT_NOT_FOUND`},
				{code: 400},
				{code: 400, body: `{"error":{"type":"GRANT_NOT_FOUND","message":"` + strings.Repeat("x", maxBodyBytes) + `"}}`},
			},
		},
		{
			name:  "ManagedRoles",
			call:  func(c *Client, ctx context.Context) error { _, err := c.ManagedRoles(ctx); return err },
			cases: listCases(),
		},
		{
			name:  "AssignedRoles",
			call:  func(c *Client, ctx context.Context) error { _, err := c.AssignedRoles(ctx, "alice"); return err },
			cases: listCases(),
		},
	}
	for _, m := range methods {
		for _, sc := range m.cases {
			t.Run(fmt.Sprintf("%s/%d/%.10s", m.name, sc.code, sc.body), func(t *testing.T) {
				f := newFake(t, status(sc.code, sc.body))
				c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
				err := m.call(c, t.Context())
				if sc.ok != (err == nil) {
					t.Fatalf("err = %v, want ok=%v", err, sc.ok)
				}
			})
		}
	}
}

func listCases() []statusCase {
	return []statusCase{
		{code: 200, body: `{"roles":[]}`, ok: true},
		{code: 200, body: rolesJSON, ok: true},
		{code: 200, body: `not json`},
		{code: 200, body: `{}`},
		{code: 200, body: `{"roles":null}`},
		{code: 200, body: `{"roles":[{"name":"x","properties":{"allodium.idp-group":true}}]}`},
		{code: 200, body: `{"roles":[` + strings.Repeat(`{"name":"padding-role-name"},`, maxBodyBytes/28) + `{"name":"x"}]}`},
		{code: 404}, {code: 403}, {code: 500},
	}
}

func TestManagedRolesFiltersOnProperty(t *testing.T) {
	f := newFake(t, status(http.StatusOK, rolesJSON))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	got, err := c.ManagedRoles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "analysts,engineers" {
		t.Fatalf("managed = %v, want [analysts engineers]", got)
	}
	if calls := f.callLog(); len(calls) != 1 || calls[0] != "GET /api/management/v1/principal-roles" {
		t.Fatalf("calls = %v", calls)
	}
}

func TestAssignedRolesReturnsEveryRole(t *testing.T) {
	f := newFake(t, status(http.StatusOK, rolesJSON))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	got, err := c.AssignedRoles(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "analysts,service_admin,loaders,Shouty,bare,engineers" {
		t.Fatalf("assigned = %v", got)
	}
}

func TestNamesAreEscaped(t *testing.T) {
	tests := []struct {
		name, principal, role, escapedPrincipal, escapedRole string
	}{
		{name: "slash", principal: "auth0|tenant/alice", role: "data/eng", escapedPrincipal: "auth0%7Ctenant%2Falice", escapedRole: "data%2Feng"},
		{name: "space", principal: "Alice Smith", role: "data eng", escapedPrincipal: "Alice%20Smith", escapedRole: "data%20eng"},
		{name: "unicode", principal: "åsa@exämple", role: "ånalysts", escapedPrincipal: "%C3%A5sa@ex%C3%A4mple", escapedRole: "%C3%A5nalysts"},
		{name: "traversal text", principal: "x/../../principal-roles", role: "a?b#c", escapedPrincipal: "x%2F..%2F..%2Fprincipal-roles", escapedRole: "a%3Fb%23c"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPost, http.MethodPut:
					w.WriteHeader(http.StatusCreated)
				case http.MethodDelete:
					w.WriteHeader(http.StatusNoContent)
				default:
					_, _ = io.WriteString(w, `{"roles":[]}`)
				}
			})
			c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
			ctx := t.Context()
			mustOK(t, c.EnsurePrincipal(ctx, tc.principal))
			_, err := c.AssignedRoles(ctx, tc.principal)
			mustOK(t, err)
			mustOK(t, c.AssignRole(ctx, tc.principal, tc.role))
			mustOK(t, c.RevokeRole(ctx, tc.principal, tc.role))

			base := "/api/management/v1/principals"
			want := []string{
				"POST " + base,
				"GET " + base + "/" + tc.escapedPrincipal + "/principal-roles",
				"PUT " + base + "/" + tc.escapedPrincipal + "/principal-roles",
				"DELETE " + base + "/" + tc.escapedPrincipal + "/principal-roles/" + tc.escapedRole,
			}
			if got := f.callLog(); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("calls =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			assertJSONName(t, f.bodies[0], "principal", tc.principal)
			assertJSONName(t, f.bodies[2], "principalRole", tc.role)
		})
	}
}

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func assertJSONName(t *testing.T, body, field, want string) {
	t.Helper()
	var doc map[string]struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("body %q: %v", body, err)
	}
	if doc[field].Name != want {
		t.Fatalf("body %s.name = %q, want %q", field, doc[field].Name, want)
	}
}

func TestDotSegmentsAreRefusedWithoutARequest(t *testing.T) {
	f := newFake(t, status(http.StatusOK, `{"roles":[]}`))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	ctx := t.Context()
	for _, name := range []string{"", ".", ".."} {
		_, err := c.AssignedRoles(ctx, name)
		errs := []error{err, c.AssignRole(ctx, name, "analysts"), c.RevokeRole(ctx, name, "analysts"), c.RevokeRole(ctx, "alice", name)}
		for i, err := range errs {
			if err == nil || !strings.Contains(err.Error(), "path segment") {
				t.Errorf("name %q, call %d: err = %v", name, i, err)
			}
		}
	}
	if calls := f.callLog(); len(calls) != 0 {
		t.Fatalf("calls = %v, want none", calls)
	}
}

func TestErrorsCarryNoIdentityOrCredential(t *testing.T) {
	const (
		subject = "auth0|tenant/alice.secret-subject"
		roleN   = "role-secret-name"
	)
	forbidden := []string{subject, "alice.secret-subject", "auth0%7Ctenant%2Falice", roleN, testClientSecret, testClientID, "token-"}

	failing := map[string]func(t *testing.T) *Client{
		"server error": func(t *testing.T) *Client {
			f := newFake(t, status(http.StatusInternalServerError, subject+" "+roleN+" "+testClientSecret))
			return newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
		},
		"bad request": func(t *testing.T) *Client {
			body := `{"error":{"message":"` + subject + " " + roleN + " " + testClientSecret + `","type":"ILLEGAL_` + subject + `","code":400}}`
			f := newFake(t, status(http.StatusBadRequest, body))
			return newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
		},
		"malformed body": func(t *testing.T) *Client {
			f := newFake(t, status(http.StatusOK, `{"roles":"`+subject+`"}`))
			return newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
		},
		"token refused": func(t *testing.T) *Client {
			f := newFake(t, status(http.StatusOK, rolesJSON))
			f.tokenStatus = http.StatusUnauthorized
			return newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
		},
		"token malformed": func(t *testing.T) *Client {
			f := newFake(t, status(http.StatusOK, rolesJSON))
			f.tokenBody = `{"access_token":` + `"token-` + testClientSecret
			return newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
		},
		"malformed credential": func(t *testing.T) *Client {
			f := newFake(t, status(http.StatusOK, rolesJSON))
			return newClient(t, f, credentialFile(t, testClientSecret), nil)
		},
		"transport error": func(t *testing.T) *Client {
			f := newFake(t, status(http.StatusOK, rolesJSON))
			c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
			_, _ = c.ManagedRoles(t.Context()) // cache a token so calls reach the management API
			f.srv.Close()
			return c
		},
	}
	for name, build := range failing {
		t.Run(name, func(t *testing.T) {
			c := build(t)
			ctx := t.Context()
			_, errA := c.AssignedRoles(ctx, subject)
			_, errM := c.ManagedRoles(ctx)
			errs := []error{
				c.EnsurePrincipal(ctx, subject), errA, errM,
				c.AssignRole(ctx, subject, roleN), c.RevokeRole(ctx, subject, roleN),
			}
			for i, err := range errs {
				if err == nil {
					if name == "malformed body" && (i == 0 || i == 3 || i == 4) {
						continue // writes ignore a 200 body
					}
					t.Fatalf("call %d succeeded", i)
				}
				for _, s := range forbidden {
					if strings.Contains(err.Error(), s) {
						t.Errorf("call %d: error %q contains %q", i, err, s)
					}
				}
			}
		})
	}
}

func TestTransportErrorIsReported(t *testing.T) {
	f := newFake(t, status(http.StatusOK, rolesJSON))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	f.srv.Close()
	err := c.EnsurePrincipal(t.Context(), "alice")
	if err == nil || !strings.Contains(err.Error(), "transport error") {
		t.Fatalf("err = %v, want a transport error", err)
	}
	if strings.Contains(err.Error(), "/api/") {
		t.Fatalf("error carries the request URL: %v", err)
	}
}

func TestCallTimesOut(t *testing.T) {
	block := make(chan struct{})
	f := newFake(t, func(http.ResponseWriter, *http.Request) { <-block })
	t.Cleanup(func() { close(block) })
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	err := c.EnsurePrincipal(ctx, "alice")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
}

func TestWithoutURL(t *testing.T) {
	inner := errors.New("connection refused")
	if got := withoutURL(fmt.Errorf("wrapped: %w", inner)); got.Error() != "wrapped: connection refused" {
		t.Fatalf("non-URL error changed: %v", got)
	}
}

func TestValidateURL(t *testing.T) {
	tests := []struct {
		url string
		ok  bool
	}{
		{url: "http://polaris:8181", ok: true},
		{url: "https://polaris.acme.internal", ok: true},
		{url: "http://polaris:8181/", ok: true},
		{url: "https://gw.acme.internal/polaris", ok: true},
		{url: ""},
		{url: "polaris:8181"},
		{url: "ftp://polaris"},
		{url: "http://"},
		{url: "http:///path"},
		{url: "http://polaris:8181?x=1"},
		{url: "http://polaris:8181?"},
		{url: "http://polaris:8181#frag"},
		{url: "http://user:pw@polaris:8181"}, //nolint:gosec // a rejected input, not a credential
		{url: "http://polaris:8181/%zz"},
	}
	for _, tc := range tests {
		t.Run(tc.url, func(t *testing.T) {
			err := ValidateURL(tc.url)
			if tc.ok != (err == nil) {
				t.Fatalf("ValidateURL(%q) = %v, want ok=%v", tc.url, err, tc.ok)
			}
			if err != nil && strings.Contains(err.Error(), "pw") {
				t.Fatalf("error echoes the URL: %v", err)
			}
		})
	}
}

func TestNew(t *testing.T) {
	if _, err := New("ftp://polaris", "/cred", nil); err == nil {
		t.Fatal("New accepted a bad URL")
	}
	if _, err := New("http://polaris:8181", "", nil); err == nil || !strings.Contains(err.Error(), "credential file") {
		t.Fatalf("New without a credential file: %v", err)
	}
	c, err := New("http://polaris:8181/", "/cred", nil)
	if err != nil || c.base != "http://polaris:8181" || c.now == nil {
		t.Fatalf("New = %+v, %v", c, err)
	}
}

func TestBaseURLPathPrefixIsKept(t *testing.T) {
	var seen []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, oauthPath) {
			_, _ = io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL+"/polaris/", credentialFile(t, "id:secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	mustOK(t, c.EnsurePrincipal(t.Context(), "alice"))
	if strings.Join(seen, ",") != "/polaris"+oauthPath+",/polaris/api/management/v1/principals" {
		t.Fatalf("paths = %v", seen)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hits int
	var mu sync.Mutex
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	t.Cleanup(elsewhere.Close)
	f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/steal", http.StatusTemporaryRedirect)
	})
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	err := c.AssignRole(t.Context(), "alice", "analysts")
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("err = %v, want HTTP 307", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Fatalf("the redirect was followed %d times", hits)
	}
}
