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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
	"github.com/allodium-co/dataplane/internal/authz/rules"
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

func TestPrincipalExists(t *testing.T) {
	tests := []struct {
		code   int
		exists bool
		ok     bool
	}{
		{code: 200, exists: true, ok: true},
		{code: 404, ok: true},
		{code: 403}, {code: 500}, {code: 503}, {code: 302}, {code: 400}, {code: 204},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			f := newFake(t, status(tc.code, `{"name":"spark","clientId":"never-read"}`))
			c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
			exists, err := c.PrincipalExists(t.Context(), "spark")
			if exists != tc.exists || (err == nil) != tc.ok {
				t.Fatalf("PrincipalExists = %v, %v; want %v, ok=%v", exists, err, tc.exists, tc.ok)
			}
			if err != nil && strings.Contains(err.Error(), "spark") {
				t.Fatalf("err = %v names the principal", err)
			}
			if calls := f.callLog(); len(calls) != 1 || calls[0] != "GET /api/management/v1/principals/spark" {
				t.Fatalf("calls = %v", calls)
			}
		})
	}
}

// The principal is read with the client's own credential, which Polaris
// refusing once is retried with a new token, as every management call is.
func TestPrincipalExistsRetriesARefusedToken(t *testing.T) {
	f := newFake(t, status(http.StatusNotFound, ""))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	if _, err := c.PrincipalExists(t.Context(), "spark"); err != nil {
		t.Fatal(err)
	}
	f.revokeTokens()
	exists, err := c.PrincipalExists(t.Context(), "spark")
	if exists || err != nil || f.tokenFetches() != 2 {
		t.Fatalf("PrincipalExists = %v, %v after %d token fetches; want false after a refetch", exists, err, f.tokenFetches())
	}
}

func TestPrincipalExistsEscapesAndRefusesDotSegments(t *testing.T) {
	f := newFake(t, status(http.StatusNotFound, ""))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	if _, err := c.PrincipalExists(t.Context(), "auth0|tenant/spark"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", ".", ".."} {
		if _, err := c.PrincipalExists(t.Context(), name); err == nil || !strings.Contains(err.Error(), "path segment") {
			t.Errorf("name %q: err = %v", name, err)
		}
	}
	if calls := f.callLog(); len(calls) != 1 || calls[0] != "GET /api/management/v1/principals/auth0%7Ctenant%2Fspark" {
		t.Fatalf("calls = %v", calls)
	}
}

func TestPrincipalExistsTransportError(t *testing.T) {
	f := newFake(t, status(http.StatusOK, ""))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	f.srv.Close()
	if exists, err := c.PrincipalExists(t.Context(), "spark"); exists || err == nil {
		t.Fatalf("PrincipalExists = %v, %v; want an error", exists, err)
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

const catalogsJSON = `{"catalogs":[
	{"type":"INTERNAL","name":"sales","properties":{"default-base-location":"s3://lake/sales"},
	 "storageConfigInfo":{"storageType":"S3","roleArn":"arn:aws:iam::123:role/lake"},"entityVersion":3},
	{"type":"EXTERNAL","name":"legacy","properties":{"default-base-location":"s3://old"}}
]}`

func TestListCatalogs(t *testing.T) {
	f := newFake(t, status(http.StatusOK, catalogsJSON))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	got, err := c.ListCatalogs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := []Catalog{
		{Name: "sales", Type: "INTERNAL", Properties: map[string]string{"default-base-location": "s3://lake/sales"}},
		{Name: "legacy", Type: "EXTERNAL", Properties: map[string]string{"default-base-location": "s3://old"}},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("catalogs = %+v, want %+v", got, want)
	}
	if calls := f.callLog(); len(calls) != 1 || calls[0] != "GET /api/management/v1/catalogs" {
		t.Fatalf("calls = %v", calls)
	}
}

func TestListCatalogsStatusMapping(t *testing.T) {
	cases := []statusCase{
		{code: 200, body: `{"catalogs":[]}`, ok: true},
		{code: 200, body: catalogsJSON, ok: true},
		{code: 200, body: `not json`},
		{code: 200, body: `{}`},
		{code: 200, body: `{"catalogs":null}`},
		{code: 200, body: `{"catalogs":[{"name":"x","properties":{"n":1}}]}`},
		{code: 403}, {code: 404}, {code: 500}, {code: 302},
	}
	for _, sc := range cases {
		t.Run(fmt.Sprintf("%d/%.12s", sc.code, sc.body), func(t *testing.T) {
			f := newFake(t, status(sc.code, sc.body))
			c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
			_, err := c.ListCatalogs(t.Context())
			if sc.ok != (err == nil) {
				t.Fatalf("err = %v, want ok=%v", err, sc.ok)
			}
		})
	}
}

// probeServer answers every request with code and records the escaped path
// and Authorization header of each. It issues no tokens: a probe must carry
// the caller's.
type probeServer struct {
	srv   *httptest.Server
	mu    sync.Mutex
	paths []string
	auths []string
}

func newProbeServer(t *testing.T, handler http.HandlerFunc) *probeServer {
	t.Helper()
	p := &probeServer{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.paths = append(p.paths, r.Method+" "+r.URL.EscapedPath())
		p.auths = append(p.auths, r.Header.Get("Authorization"))
		p.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func probeClient(t *testing.T, p *probeServer) *Client {
	t.Helper()
	c, err := New(p.srv.URL, filepath.Join(t.TempDir(), "never-read"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCanBrowseStatusMapping(t *testing.T) {
	tests := []struct {
		code    int
		want    bool
		wantErr bool
	}{
		{code: 200, want: true},
		{code: 403, want: false},
		{code: 404, want: false},
		{code: 401, wantErr: true},
		{code: 400, wantErr: true},
		{code: 302, wantErr: true},
		{code: 500, wantErr: true},
		{code: 503, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			p := newProbeServer(t, status(tc.code, `{"namespaces":[]}`))
			got, err := probeClient(t, p).CanBrowse(t.Context(), "sales", "user-token")
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("CanBrowse = %v, %v; want %v, err=%v", got, err, tc.want, tc.wantErr)
			}
			if len(p.paths) != 1 {
				t.Fatalf("requests = %v, want exactly one (no retry)", p.paths)
			}
		})
	}
}

func TestCanBrowseUsesTheCallersToken(t *testing.T) {
	p := newProbeServer(t, status(http.StatusOK, `{"namespaces":[]}`))
	c := probeClient(t, p)
	if _, err := c.CanBrowse(t.Context(), "sales", "user-token"); err != nil {
		t.Fatal(err)
	}
	if p.paths[0] != "GET /api/catalog/v1/sales/namespaces" {
		t.Fatalf("path = %s", p.paths[0])
	}
	if p.auths[0] != "Bearer user-token" {
		t.Fatalf("Authorization = %q, want the caller's token", p.auths[0])
	}
	if c.token != "" {
		t.Fatal("a probe fetched or cached a service token")
	}
}

func TestCanBrowseEscapesTheCatalogName(t *testing.T) {
	tests := []struct{ name, escaped string }{
		{name: "sales eu", escaped: "sales%20eu"},
		{name: "a/../../management", escaped: "a%2F..%2F..%2Fmanagement"},
		{name: "q?x#y", escaped: "q%3Fx%23y"},
		{name: "ålands", escaped: "%C3%A5lands"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newProbeServer(t, status(http.StatusOK, ""))
			if _, err := probeClient(t, p).CanBrowse(t.Context(), tc.name, "user-token"); err != nil {
				t.Fatal(err)
			}
			if want := "GET /api/catalog/v1/" + tc.escaped + "/namespaces"; p.paths[0] != want {
				t.Fatalf("path = %s, want %s", p.paths[0], want)
			}
		})
	}
}

func TestCanBrowseUnusableNameIsNotBrowsable(t *testing.T) {
	p := newProbeServer(t, status(http.StatusOK, ""))
	c := probeClient(t, p)
	for _, name := range []string{"", ".", ".."} {
		if ok, err := c.CanBrowse(t.Context(), name, "user-token"); ok || err != nil {
			t.Errorf("CanBrowse(%q) = %v, %v; want false, nil", name, ok, err)
		}
	}
	if len(p.paths) != 0 {
		t.Fatalf("requests = %v, want none", p.paths)
	}
}

func TestCanBrowseRefusesNoToken(t *testing.T) {
	p := newProbeServer(t, status(http.StatusOK, ""))
	if _, err := probeClient(t, p).CanBrowse(t.Context(), "sales", ""); err == nil {
		t.Fatal("CanBrowse without a token must fail")
	}
	if len(p.paths) != 0 {
		t.Fatalf("requests = %v, want none", p.paths)
	}
}

func TestCanBrowseErrorsCarryNoNameOrToken(t *testing.T) {
	const name, token = "secret-catalog-name", "secret-user-token"
	body := status(http.StatusInternalServerError, name+" "+token)
	served := newProbeServer(t, body)
	closed := newProbeServer(t, body)
	closed.srv.Close()
	block := make(chan struct{})
	hung := newProbeServer(t, func(http.ResponseWriter, *http.Request) { <-block })
	t.Cleanup(func() { close(block) }) // before hung's Close, which waits for the handler

	for label, p := range map[string]*probeServer{"server error": served, "transport error": closed, "timeout": hung} {
		t.Run(label, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			ok, err := probeClient(t, p).CanBrowse(ctx, name, token)
			if ok || err == nil {
				t.Fatalf("CanBrowse = %v, %v; want an error", ok, err)
			}
			for _, s := range []string{name, token, "/api/"} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("error %q contains %q", err, s)
				}
			}
		})
	}
}

// roleServer answers the role create with create, and a role read with read
// and readBody.
func roleServer(create, read int, readBody string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(create)
			return
		}
		w.WriteHeader(read)
		_, _ = io.WriteString(w, readBody)
	}
}

func TestCreateManagedRole(t *testing.T) {
	tests := []struct {
		name        string
		mgmt        http.HandlerFunc
		wantCreated bool
		wantErr     error
		wantFail    bool
		wantCalls   []string
	}{
		{
			name:        "created",
			mgmt:        roleServer(http.StatusCreated, 0, ""),
			wantCreated: true,
			wantCalls:   []string{"POST /api/management/v1/principal-roles"},
		},
		{
			name:      "exists and is managed",
			mgmt:      roleServer(http.StatusConflict, http.StatusOK, `{"name":"analysts","federated":false,"properties":{"allodium.idp-group":"true"},"entityVersion":1}`),
			wantCalls: []string{"POST /api/management/v1/principal-roles", "GET /api/management/v1/principal-roles/analysts"},
		},
		{
			name:    "exists and is not managed",
			mgmt:    roleServer(http.StatusConflict, http.StatusOK, `{"name":"analysts","properties":{"team":"x"}}`),
			wantErr: ErrRoleNotManaged,
		},
		{
			name:    "exists without properties",
			mgmt:    roleServer(http.StatusConflict, http.StatusOK, `{"name":"analysts"}`),
			wantErr: ErrRoleNotManaged,
		},
		{
			name:    "exists, marked other than true",
			mgmt:    roleServer(http.StatusConflict, http.StatusOK, `{"name":"analysts","properties":{"allodium.idp-group":"TRUE"}}`),
			wantErr: ErrRoleNotManaged,
		},
		{name: "exists, read malformed", mgmt: roleServer(http.StatusConflict, http.StatusOK, `not json`), wantFail: true},
		{name: "exists, read without a name", mgmt: roleServer(http.StatusConflict, http.StatusOK, `{}`), wantFail: true},
		{name: "exists, then gone", mgmt: roleServer(http.StatusConflict, http.StatusNotFound, ""), wantFail: true},
		{name: "exists, read fails", mgmt: roleServer(http.StatusConflict, http.StatusInternalServerError, ""), wantFail: true},
		{name: "create refused", mgmt: roleServer(http.StatusForbidden, 0, ""), wantFail: true},
		{name: "create fails", mgmt: roleServer(http.StatusInternalServerError, 0, ""), wantFail: true},
		{name: "create answers 200", mgmt: roleServer(http.StatusOK, 0, ""), wantFail: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, tc.mgmt)
			c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
			created, err := c.CreateManagedRole(t.Context(), "analysts")
			if created != tc.wantCreated {
				t.Errorf("created = %v, want %v", created, tc.wantCreated)
			}
			switch {
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
			case tc.wantFail:
				if err == nil || errors.Is(err, ErrRoleNotManaged) {
					t.Fatalf("err = %v, want a failure", err)
				}
			case err != nil:
				t.Fatal(err)
			}
			if tc.wantCalls != nil && strings.Join(f.callLog(), ",") != strings.Join(tc.wantCalls, ",") {
				t.Fatalf("calls = %v, want %v", f.callLog(), tc.wantCalls)
			}
		})
	}
}

func TestCreateManagedRoleSendsAMarkedRole(t *testing.T) {
	f := newFake(t, roleServer(http.StatusCreated, 0, ""))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	if _, err := c.CreateManagedRole(t.Context(), "data.eng_team-1"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	body := f.bodies[0]
	f.mu.Unlock()
	want := `{"principalRole":{"name":"data.eng_team-1","properties":{"allodium.idp-group":"true"}}}`
	if body != want {
		t.Fatalf("body = %s, want %s", body, want)
	}
}

func TestCreateManagedRoleEscapesTheReadBack(t *testing.T) {
	f := newFake(t, roleServer(http.StatusConflict, http.StatusOK, `{"name":"a b/c","properties":{"allodium.idp-group":"true"}}`))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	if _, err := c.CreateManagedRole(t.Context(), "a b/c"); err != nil {
		t.Fatal(err)
	}
	if calls := f.callLog(); len(calls) != 2 || calls[1] != "GET /api/management/v1/principal-roles/a%20b%2Fc" {
		t.Fatalf("calls = %v", calls)
	}
}

func TestCreateManagedRoleRefusesDotSegmentsWithoutARequest(t *testing.T) {
	f := newFake(t, roleServer(http.StatusCreated, 0, ""))
	c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
	for _, name := range []string{"", ".", ".."} {
		if _, err := c.CreateManagedRole(t.Context(), name); err == nil {
			t.Fatalf("CreateManagedRole(%q) succeeded", name)
		}
	}
	if calls := f.callLog(); len(calls) != 0 {
		t.Fatalf("calls = %v", calls)
	}
}

func TestCreateManagedRoleErrorsCarryNoName(t *testing.T) {
	const roleN = "role-secret-name"
	for _, mgmt := range []http.HandlerFunc{
		roleServer(http.StatusInternalServerError, 0, ""),
		roleServer(http.StatusConflict, http.StatusOK, `{"name":"`+roleN+`"}`),
		roleServer(http.StatusConflict, http.StatusOK, `{"name":`+roleN),
	} {
		f := newFake(t, mgmt)
		c := newClient(t, f, credentialFile(t, testClientID+":"+testClientSecret), nil)
		_, err := c.CreateManagedRole(t.Context(), roleN)
		if err == nil || strings.Contains(err.Error(), roleN) || strings.Contains(err.Error(), testClientSecret) {
			t.Fatalf("err = %v", err)
		}
	}
}

func TestCanManageAccessStatusMapping(t *testing.T) {
	tests := []struct {
		code    int
		want    bool
		wantErr bool
	}{
		{code: 200, want: true},
		{code: 403, want: false},
		{code: 404, want: false},
		{code: 401, wantErr: true},
		{code: 400, wantErr: true},
		{code: 302, wantErr: true},
		{code: 500, wantErr: true},
		{code: 503, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			p := newProbeServer(t, status(tc.code, `{"roles":[]}`))
			got, err := probeClient(t, p).CanManageAccess(t.Context(), "sales", "user-token")
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("CanManageAccess = %v, %v; want %v, err=%v", got, err, tc.want, tc.wantErr)
			}
			if len(p.paths) != 1 {
				t.Fatalf("requests = %v, want exactly one (no retry)", p.paths)
			}
		})
	}
}

func TestCanManageAccessListsCatalogRolesWithTheCallersToken(t *testing.T) {
	p := newProbeServer(t, status(http.StatusOK, `{"roles":[]}`))
	c := probeClient(t, p)
	if _, err := c.CanManageAccess(t.Context(), "sales", "user-token"); err != nil {
		t.Fatal(err)
	}
	if p.paths[0] != "GET /api/management/v1/catalogs/sales/catalog-roles" {
		t.Fatalf("path = %s", p.paths[0])
	}
	if p.auths[0] != "Bearer user-token" {
		t.Fatalf("Authorization = %q, want the caller's token", p.auths[0])
	}
	if c.token != "" {
		t.Fatal("an access check fetched or cached a service token")
	}
}

func TestCanManageAccessEscapesTheCatalogName(t *testing.T) {
	tests := []struct{ name, escaped string }{
		{name: "sales eu", escaped: "sales%20eu"},
		{name: "a/../../principals", escaped: "a%2F..%2F..%2Fprincipals"},
		{name: "q?x#y", escaped: "q%3Fx%23y"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newProbeServer(t, status(http.StatusOK, ""))
			if _, err := probeClient(t, p).CanManageAccess(t.Context(), tc.name, "user-token"); err != nil {
				t.Fatal(err)
			}
			if want := "GET /api/management/v1/catalogs/" + tc.escaped + "/catalog-roles"; p.paths[0] != want {
				t.Fatalf("path = %s, want %s", p.paths[0], want)
			}
		})
	}
}

func TestCanManageAccessWithoutACall(t *testing.T) {
	p := newProbeServer(t, status(http.StatusOK, ""))
	c := probeClient(t, p)
	for _, name := range []string{"", ".", ".."} {
		if ok, err := c.CanManageAccess(t.Context(), name, "user-token"); ok || err != nil {
			t.Errorf("CanManageAccess(%q) = %v, %v; want false, nil", name, ok, err)
		}
	}
	if _, err := c.CanManageAccess(t.Context(), "sales", ""); err == nil {
		t.Error("CanManageAccess without a token must fail")
	}
	if len(p.paths) != 0 {
		t.Fatalf("requests = %v, want none", p.paths)
	}
}

// tableServer answers every request with handler and records each
// request's URI as sent and its headers. Like probeServer it issues no
// tokens.
type tableServer struct {
	srv     *httptest.Server
	mu      sync.Mutex
	uris    []string
	headers []http.Header
}

func newTableServer(t *testing.T, handler http.HandlerFunc) *tableServer {
	t.Helper()
	s := &tableServer{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.uris = append(s.uris, r.Method+" "+r.RequestURI)
		s.headers = append(s.headers, r.Header.Clone())
		s.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *tableServer) client(t *testing.T) *Client {
	t.Helper()
	c, err := New(s.srv.URL, filepath.Join(t.TempDir(), "never-read"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (s *tableServer) requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.uris)
}

// tableJSON is a loadTable response whose current schema is 1, with an
// older schema 0 that must not be read, and storage config that must not
// matter.
const tableJSON = `{
	"metadata-location": "s3://bucket/t/metadata/00002.json",
	"metadata": {
		"format-version": 2,
		"current-schema-id": 1,
		"schemas": [
			{"type":"struct","schema-id":0,"fields":[{"id":1,"name":"old","required":true,"type":"int"}]},
			{"type":"struct","schema-id":1,"identifier-field-ids":[1],"fields":[
				{"id":1,"name":"id","required":true,"type":"long"},
				{"id":2,"name":"region","required":false,"type":"string"},
				{"id":3,"name":"amount","required":false,"type":"decimal(10,2)"},
				{"id":4,"name":"digest","required":false,"type":"fixed[16]"},
				{"id":5,"name":"at","required":false,"type":"timestamptz"},
				{"id":6,"name":"address","required":false,"type":{"type":"struct","fields":[{"id":9,"name":"city","required":false,"type":"string"}]}},
				{"id":7,"name":"tags","required":false,"type":{"type":"list","element-id":10,"element":"string","element-required":false}},
				{"id":8,"name":"attrs","required":false,"type":{"type":"map","key-id":11,"key":"string","value-id":12,"value":"string","value-required":false}}
			]}
		]
	},
	"config": {"s3.access-key-id": "never-requested"}
}`

func TestTableSchemaReturnsTheCurrentSchemasTopLevelFields(t *testing.T) {
	s := newTableServer(t, status(http.StatusOK, tableJSON))
	got, err := s.client(t).TableSchema(t.Context(), "sales", []string{"crm"}, "orders", "user-token")
	if err != nil {
		t.Fatal(err)
	}
	want := []rules.Field{
		{ID: 1, Name: "id", Type: "long", Required: true},
		{ID: 2, Name: "region", Type: "string"},
		{ID: 3, Name: "amount", Type: "decimal(10,2)"},
		{ID: 4, Name: "digest", Type: "fixed[16]"},
		{ID: 5, Name: "at", Type: "timestamptz"},
		{ID: 6, Name: "address", Type: "struct"},
		{ID: 7, Name: "tags", Type: "list"},
		{ID: 8, Name: "attrs", Type: "map"},
	}
	if !slices.Equal(got.Fields, want) {
		t.Fatalf("fields =\n%+v\nwant\n%+v", got.Fields, want)
	}
}

func TestTableSchemaRequest(t *testing.T) {
	tests := []struct {
		name      string
		catalog   string
		namespace []string
		table     string
		path      string
	}{
		{name: "plain", catalog: "sales", namespace: []string{"crm"}, table: "orders",
			path: "/api/catalog/v1/sales/namespaces/crm/tables/orders"},
		{name: "multi-level namespace", catalog: "sales", namespace: []string{"eu", "crm", "raw"}, table: "orders",
			path: "/api/catalog/v1/sales/namespaces/eu%1Fcrm%1Fraw/tables/orders"},
		{name: "names needing escapes", catalog: "sales eu", namespace: []string{"a/b", "..", "c?d"}, table: "t#1 å",
			path: "/api/catalog/v1/sales%20eu/namespaces/a%2Fb%1F..%1Fc%3Fd/tables/t%231%20%C3%A5"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newTableServer(t, status(http.StatusOK, tableJSON))
			c := s.client(t)
			if _, err := c.TableSchema(t.Context(), tc.catalog, tc.namespace, tc.table, "user-token"); err != nil {
				t.Fatal(err)
			}
			// No snapshots=refs: Polaris refuses it for a table with more
			// than one snapshot.
			if want := "GET " + tc.path; s.uris[0] != want {
				t.Fatalf("request = %s, want %s", s.uris[0], want)
			}
			h := s.headers[0]
			if h.Get("Authorization") != "Bearer user-token" {
				t.Errorf("Authorization = %q, want the caller's token", h.Get("Authorization"))
			}
			if v, ok := h["X-Iceberg-Access-Delegation"]; ok {
				t.Errorf("X-Iceberg-Access-Delegation = %q: no storage credential may be asked for", v)
			}
			if c.token != "" {
				t.Error("a schema load fetched or cached a service token")
			}
		})
	}
}

func TestTableSchemaStatusMapping(t *testing.T) {
	tests := []struct {
		code int
		want error // nil: an error that is neither sentinel
	}{
		{code: 404, want: ruleapp.ErrTableNotFound},
		{code: 403, want: ruleapp.ErrTableForbidden},
		{code: 401},
		{code: 400},
		{code: 302},
		{code: 500},
		{code: 503},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			s := newTableServer(t, status(tc.code, tableJSON))
			_, err := s.client(t).TableSchema(t.Context(), "sales", []string{"crm"}, "orders", "user-token")
			switch {
			case err == nil:
				t.Fatal("want an error")
			case tc.want != nil && !errors.Is(err, tc.want):
				t.Fatalf("err = %v, want %v", err, tc.want)
			case tc.want == nil && (errors.Is(err, ruleapp.ErrTableNotFound) || errors.Is(err, ruleapp.ErrTableForbidden)):
				t.Fatalf("err = %v, want a plain error", err)
			}
			if s.requests() != 1 {
				t.Fatalf("requests = %d, want exactly one (no retry)", s.requests())
			}
		})
	}
}

func TestTableSchemaBoundsTheResponse(t *testing.T) {
	// A response past maxBodyBytes but within the metadata cap is read: real
	// table metadata outgrows the cap of the other calls.
	pad := func(n int) string {
		return `{"pad":"` + strings.Repeat("x", n) + `",` + strings.TrimPrefix(tableJSON, "{")
	}
	big := newTableServer(t, status(http.StatusOK, pad(2*maxBodyBytes)))
	if _, err := big.client(t).TableSchema(t.Context(), "sales", []string{"crm"}, "orders", "user-token"); err != nil {
		t.Fatalf("a %d-byte response: %v", 2*maxBodyBytes, err)
	}
	huge := newTableServer(t, status(http.StatusOK, pad(maxTableMetadataBytes)))
	_, err := huge.client(t).TableSchema(t.Context(), "sales", []string{"crm"}, "orders", "user-token")
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want the response refused for its size", err)
	}
}

func TestTableSchemaMalformedResponses(t *testing.T) {
	tests := map[string]string{
		"not json":               `{"metadata":`,
		"no metadata":            `{"metadata-location":"s3://b/m.json"}`,
		"no current schema id":   `{"metadata":{"schemas":[{"schema-id":0,"fields":[]}]}}`,
		"current schema absent":  `{"metadata":{"current-schema-id":3,"schemas":[{"schema-id":0,"fields":[]}]}}`,
		"field without a name":   `{"metadata":{"current-schema-id":0,"schemas":[{"schema-id":0,"fields":[{"id":1,"type":"int"}]}]}}`,
		"field without a type":   `{"metadata":{"current-schema-id":0,"schemas":[{"schema-id":0,"fields":[{"id":1,"name":"a"}]}]}}`,
		"unknown nested type":    `{"metadata":{"current-schema-id":0,"schemas":[{"schema-id":0,"fields":[{"id":1,"name":"a","type":{"type":"variant-ish"}}]}]}}`,
		"type of the wrong kind": `{"metadata":{"current-schema-id":0,"schemas":[{"schema-id":0,"fields":[{"id":1,"name":"a","type":7}]}]}}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			s := newTableServer(t, status(http.StatusOK, body))
			got, err := s.client(t).TableSchema(t.Context(), "sales", []string{"crm"}, "orders", "user-token")
			if err == nil {
				t.Fatalf("TableSchema = %+v, want an error", got)
			}
			if errors.Is(err, ruleapp.ErrTableNotFound) || errors.Is(err, ruleapp.ErrTableForbidden) {
				t.Fatalf("err = %v, want a plain error", err)
			}
		})
	}
}

func TestTableSchemaWithoutACall(t *testing.T) {
	s := newTableServer(t, status(http.StatusOK, tableJSON))
	c := s.client(t)
	unusable := []struct {
		catalog   string
		namespace []string
		table     string
	}{
		{catalog: "..", namespace: []string{"crm"}, table: "orders"},
		{catalog: "sales", namespace: nil, table: "orders"},
		{catalog: "sales", namespace: []string{"crm", ""}, table: "orders"},
		{catalog: "sales", namespace: []string{"crm\x1fraw"}, table: "orders"},
		{catalog: "sales", namespace: []string{"."}, table: "orders"},
		{catalog: "sales", namespace: []string{"crm"}, table: "."},
		{catalog: "sales", namespace: []string{"crm"}, table: ""},
	}
	for _, u := range unusable {
		if _, err := c.TableSchema(t.Context(), u.catalog, u.namespace, u.table, "user-token"); !errors.Is(err, ruleapp.ErrTableNotFound) {
			t.Errorf("TableSchema(%q, %q, %q) = %v, want ErrTableNotFound", u.catalog, u.namespace, u.table, err)
		}
	}
	if _, err := c.TableSchema(t.Context(), "sales", []string{"crm"}, "orders", ""); err == nil {
		t.Error("TableSchema without a token must fail")
	}
	if s.requests() != 0 {
		t.Fatalf("requests = %v, want none", s.uris)
	}
}

// TestRulesCallErrorsCarryNoNameOrToken holds the rules API's two calls to
// the package's rule: an error names an operation and a status or a
// transport failure, never a catalog, table or token, nor Polaris's text.
func TestRulesCallErrorsCarryNoNameOrToken(t *testing.T) {
	const name, token = "secret-catalog-name", "secret-user-token"
	body := status(http.StatusInternalServerError, name+" "+token)
	served := newTableServer(t, body)
	closed := newTableServer(t, body)
	closed.srv.Close()
	block := make(chan struct{})
	hung := newTableServer(t, func(http.ResponseWriter, *http.Request) { <-block })
	t.Cleanup(func() { close(block) }) // before hung's Close, which waits for the handler
	malformed := newTableServer(t, status(http.StatusOK, `{"metadata":{"current-schema-id":"`+name+`"}}`))

	failing := map[string]*tableServer{"server error": served, "transport error": closed, "timeout": hung}
	calls := map[string]struct {
		do      func(context.Context, *Client) error
		servers map[string]*tableServer
	}{
		"manage access": {do: func(ctx context.Context, c *Client) error {
			_, err := c.CanManageAccess(ctx, name, token)
			return err
		}, servers: failing},
		"table schema": {do: func(ctx context.Context, c *Client) error {
			_, err := c.TableSchema(ctx, name, []string{name}, name, token)
			return err
		}, servers: map[string]*tableServer{"server error": served, "transport error": closed, "timeout": hung, "malformed": malformed}},
	}
	for call, tc := range calls {
		for label, s := range tc.servers {
			t.Run(call+"/"+label, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer cancel()
				err := tc.do(ctx, s.client(t))
				if err == nil {
					t.Fatal("want an error")
				}
				for _, sub := range []string{name, token, "/api/"} {
					if strings.Contains(err.Error(), sub) {
						t.Errorf("error %q contains %q", err, sub)
					}
				}
			})
		}
	}
}
