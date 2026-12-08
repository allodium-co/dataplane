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
)

const adminGroup = "lakehouse-admins"

// fakeTokens maps a bearer token to its claims; any other token does not
// verify. err, when set, is returned for every token.
type fakeTokens struct {
	claims map[string]AdminClaims
	err    error
}

func (f fakeTokens) AdminClaims(_ context.Context, bearer string) (AdminClaims, error) {
	if f.err != nil {
		return AdminClaims{}, f.err
	}
	c, ok := f.claims[bearer]
	if !ok {
		return AdminClaims{}, fmt.Errorf("%w: bad signature", ErrInvalidToken)
	}
	return c, nil
}

var tokens = fakeTokens{claims: map[string]AdminClaims{
	"admin-token":         {Groups: []string{"analysts", adminGroup}},
	"user-token":          {Groups: []string{"analysts"}},
	"none-token":          {},
	"catalog-admin-token": {Groups: []string{"analysts"}, CatalogAdmin: true},
	// A group of the catalog admin role's name, without the role.
	"role-as-group-token": {Groups: []string{"catalog:admin"}},
	// An empty group, which an empty admin group must not match.
	"empty-group-token": {Groups: []string{""}},
}}

// fakeGroups records the names it was asked to create.
type fakeGroups struct {
	roles      []string
	listErr    error
	created    bool
	createErr  error
	listed     int
	createdFor []string
}

func (f *fakeGroups) ManagedRoles(context.Context) ([]string, error) {
	f.listed++
	return f.roles, f.listErr
}

func (f *fakeGroups) CreateManagedRole(_ context.Context, name string) (bool, error) {
	f.createdFor = append(f.createdFor, name)
	return f.created, f.createErr
}

type groupsRequest struct {
	method, path, body string
	auth               []string
}

func serveGroups(t *testing.T, dir GroupDirectory, tk TokenAdminClaims, admin string, log *slog.Logger, req groupsRequest) *httptest.ResponseRecorder {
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
	NewGroupsHandler(dir, tk, admin, log).ServeHTTP(rec, r)
	return rec
}

func asAdmin(method, body string) groupsRequest {
	return groupsRequest{method: method, path: GroupsPath, body: body, auth: []string{"Bearer admin-token"}}
}

func assertResponse(t *testing.T, rec *httptest.ResponseRecorder, status int, body string) {
	t.Helper()
	if rec.Code != status || rec.Body.String() != body+"\n" {
		t.Fatalf("response = %d %s, want %d %s", rec.Code, rec.Body, status, body)
	}
	assertHeaders(t, rec)
}

func TestListsGroupsSortedByName(t *testing.T) {
	dir := &fakeGroups{roles: []string{"sales", "Analysts", "engineers"}}
	rec := serveGroups(t, dir, tokens, adminGroup, discard(), asAdmin(http.MethodGet, ""))
	assertResponse(t, rec, http.StatusOK, `{"groups":[{"name":"Analysts"},{"name":"engineers"},{"name":"sales"}]}`)
	if strings.Join(dir.roles, ",") != "sales,Analysts,engineers" {
		t.Fatalf("the directory's slice was reordered: %v", dir.roles)
	}
}

func TestListsNoGroups(t *testing.T) {
	rec := serveGroups(t, &fakeGroups{}, tokens, adminGroup, discard(), asAdmin(http.MethodGet, ""))
	assertResponse(t, rec, http.StatusOK, `{"groups":[]}`)
}

func TestCreatesGroup(t *testing.T) {
	tests := []struct {
		name       string
		dir        *fakeGroups
		wantStatus int
		wantBody   string
	}{
		{name: "created", dir: &fakeGroups{created: true}, wantStatus: http.StatusCreated, wantBody: `{"name":"data.eng_team-1"}`},
		{name: "already an IdP group", dir: &fakeGroups{}, wantStatus: http.StatusOK, wantBody: `{"name":"data.eng_team-1"}`},
		{name: "taken by another role", dir: &fakeGroups{createErr: fmt.Errorf("polaris: %w", ErrRoleNotManaged)}, wantStatus: http.StatusConflict, wantBody: `{"error":"role_not_managed"}`},
		{name: "polaris fails", dir: &fakeGroups{created: true, createErr: errors.New("polaris: create managed role: HTTP 500")}, wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"groups_unavailable"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := serveGroups(t, tc.dir, tokens, adminGroup, discard(), asAdmin(http.MethodPost, `{"name":"data.eng_team-1"}`))
			assertResponse(t, rec, tc.wantStatus, tc.wantBody)
			if strings.Join(tc.dir.createdFor, ",") != "data.eng_team-1" {
				t.Fatalf("created for %v", tc.dir.createdFor)
			}
		})
	}
}

func TestRefusesABadCreateBody(t *testing.T) {
	tests := []struct {
		name, body, want string
	}{
		{name: "no body", body: "", want: "invalid_body"},
		{name: "not json", body: "analysts", want: "invalid_body"},
		{name: "a string", body: `"analysts"`, want: "invalid_body"},
		{name: "two documents", body: `{"name":"a"}{"name":"b"}`, want: "invalid_body"},
		{name: "trailing garbage", body: `{"name":"a"} x`, want: "invalid_body"},
		{name: "unknown field", body: `{"name":"a","properties":{"x":"y"}}`, want: "invalid_body"},
		{name: "name not a string", body: `{"name":1}`, want: "invalid_body"},
		{name: "too large", body: `{"name":"a","pad":"` + strings.Repeat("x", maxGroupBodyBytes) + `"}`, want: "invalid_body"},
		{name: "too large whitespace", body: `{"name":"a"}` + strings.Repeat(" ", maxGroupBodyBytes), want: "invalid_body"},
		{name: "no name", body: `{}`, want: "invalid_name"},
		{name: "null", body: `null`, want: "invalid_name"},
		{name: "empty name", body: `{"name":""}`, want: "invalid_name"},
		{name: "leading dot", body: `{"name":".hidden"}`, want: "invalid_name"},
		{name: "leading dash", body: `{"name":"-x"}`, want: "invalid_name"},
		{name: "slash", body: `{"name":"a/b"}`, want: "invalid_name"},
		{name: "space", body: `{"name":"a b"}`, want: "invalid_name"},
		{name: "dot dot", body: `{"name":".."}`, want: "invalid_name"},
		{name: "65 characters", body: `{"name":"` + strings.Repeat("a", 65) + `"}`, want: "invalid_name"},
		{name: "service_admin", body: `{"name":"service_admin"}`, want: "invalid_name"},
		{name: "ALL", body: `{"name":"ALL"}`, want: "invalid_name"},
		{name: "trino role", body: `{"name":"trino-catalog-reader"}`, want: "invalid_name"},
		{name: "spark role", body: `{"name":"spark-catalog-writer"}`, want: "invalid_name"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := &fakeGroups{created: true}
			rec := serveGroups(t, dir, tokens, adminGroup, discard(), asAdmin(http.MethodPost, tc.body))
			assertResponse(t, rec, http.StatusBadRequest, `{"error":"`+tc.want+`"}`)
			if len(dir.createdFor) != 0 {
				t.Fatal("the directory was asked to create a role")
			}
		})
	}
}

func TestValidGroupName(t *testing.T) {
	for _, name := range []string{"a", "A", "0", "lakehouse-admins", "data.eng_team-1", strings.Repeat("a", 64), "all", "Service_admin"} {
		if !ValidGroupName(name) {
			t.Errorf("ValidGroupName(%q) = false", name)
		}
	}
}

// The platform's catalog admin role admits its holder whether or not a
// legacy admin group is configured, and the legacy admin group still admits
// its members.
func TestGroupsAdmitsCatalogAdmins(t *testing.T) {
	tests := []struct {
		name, admin, token string
	}{
		{name: "catalog admin, no admin group configured", admin: "", token: "catalog-admin-token"},
		{name: "catalog admin, admin group configured", admin: adminGroup, token: "catalog-admin-token"},
		{name: "legacy admin group member", admin: adminGroup, token: "admin-token"},
	}
	for _, tc := range tests {
		t.Run(tc.name+"/GET", func(t *testing.T) {
			dir := &fakeGroups{roles: []string{"analysts"}}
			req := groupsRequest{method: http.MethodGet, path: GroupsPath, auth: []string{"Bearer " + tc.token}}
			assertResponse(t, serveGroups(t, dir, tokens, tc.admin, discard(), req), http.StatusOK, `{"groups":[{"name":"analysts"}]}`)
		})
		t.Run(tc.name+"/POST", func(t *testing.T) {
			dir := &fakeGroups{created: true}
			req := groupsRequest{method: http.MethodPost, path: GroupsPath, body: `{"name":"analysts"}`, auth: []string{"Bearer " + tc.token}}
			assertResponse(t, serveGroups(t, dir, tokens, tc.admin, discard(), req), http.StatusCreated, `{"name":"analysts"}`)
		})
	}
}

func TestGroupsAuthorization(t *testing.T) {
	tests := []struct {
		name       string
		admin      string
		tokens     TokenAdminClaims
		auth       []string
		wantStatus int
		wantBody   string
	}{
		{name: "not in the admin group", admin: adminGroup, tokens: tokens, auth: []string{"Bearer user-token"}, wantStatus: http.StatusForbidden, wantBody: `{"error":"forbidden"}`},
		{name: "no groups claim", admin: adminGroup, tokens: tokens, auth: []string{"Bearer none-token"}, wantStatus: http.StatusForbidden, wantBody: `{"error":"forbidden"}`},
		{name: "admin group differs in case", admin: "Lakehouse-Admins", tokens: tokens, auth: []string{"Bearer admin-token"}, wantStatus: http.StatusForbidden, wantBody: `{"error":"forbidden"}`},
		{name: "no admin group configured", admin: "", tokens: tokens, auth: []string{"Bearer admin-token"}, wantStatus: http.StatusForbidden, wantBody: `{"error":"forbidden"}`},
		{name: "no admin group, not a catalog admin", admin: "", tokens: tokens, auth: []string{"Bearer user-token"}, wantStatus: http.StatusForbidden, wantBody: `{"error":"forbidden"}`},
		{name: "no admin group, an empty group", admin: "", tokens: tokens, auth: []string{"Bearer empty-group-token"}, wantStatus: http.StatusForbidden, wantBody: `{"error":"forbidden"}`},
		{name: "catalog admin role as a group", admin: "", tokens: tokens, auth: []string{"Bearer role-as-group-token"}, wantStatus: http.StatusForbidden, wantBody: `{"error":"forbidden"}`},
		{name: "catalog admin role as a group, admin group configured", admin: adminGroup, tokens: tokens, auth: []string{"Bearer role-as-group-token"}, wantStatus: http.StatusForbidden, wantBody: `{"error":"forbidden"}`},
		{name: "no admin group and no token", admin: "", tokens: tokens, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "no admin group, token does not verify", admin: "", tokens: tokens, auth: []string{"Bearer forged"}, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "no token", admin: adminGroup, tokens: tokens, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "DPoP scheme", admin: adminGroup, tokens: tokens, auth: []string{"DPoP admin-token"}, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "two headers", admin: adminGroup, tokens: tokens, auth: []string{"Bearer admin-token", "Bearer admin-token"}, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "token does not verify", admin: adminGroup, tokens: tokens, auth: []string{"Bearer forged"}, wantStatus: http.StatusUnauthorized, wantBody: `{"error":"unauthorized"}`},
		{name: "key set unavailable", admin: adminGroup, tokens: fakeTokens{err: errors.New("jwks: fetch: HTTP 503")}, auth: []string{"Bearer admin-token"}, wantStatus: http.StatusServiceUnavailable, wantBody: `{"error":"groups_unavailable"}`},
	}
	for _, tc := range tests {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				dir := &fakeGroups{roles: []string{"analysts"}, created: true}
				req := groupsRequest{method: method, path: GroupsPath, body: `{"name":"analysts"}`, auth: tc.auth}
				rec := serveGroups(t, dir, tc.tokens, tc.admin, discard(), req)
				assertResponse(t, rec, tc.wantStatus, tc.wantBody)
				if dir.listed != 0 || len(dir.createdFor) != 0 {
					t.Fatal("the directory was used")
				}
			})
		}
	}
}

func TestGroupsFailClosed(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	dir := &fakeGroups{roles: []string{"partial"}, listErr: errors.New("polaris: list principal roles: HTTP 500")}
	rec := serveGroups(t, dir, tokens, adminGroup, log, asAdmin(http.MethodGet, ""))
	assertResponse(t, rec, http.StatusServiceUnavailable, `{"error":"groups_unavailable"}`)
	if !strings.Contains(logs.String(), "HTTP 500") || strings.Contains(logs.String(), "admin-token") {
		t.Fatalf("log = %s; want the cause and never the token", logs.String())
	}
}

func TestServesOnlyGETAndPOSTOnTheGroupsPath(t *testing.T) {
	tests := []struct {
		method, path string
		want         int
	}{
		{method: http.MethodPut, path: GroupsPath, want: http.StatusMethodNotAllowed},
		{method: http.MethodDelete, path: GroupsPath, want: http.StatusMethodNotAllowed},
		{method: http.MethodGet, path: GroupsPath + "/analysts", want: http.StatusNotFound},
		{method: http.MethodPost, path: GroupsPath + "/", want: http.StatusNotFound},
		{method: http.MethodGet, path: Path, want: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			dir := &fakeGroups{}
			req := groupsRequest{method: tc.method, path: tc.path, auth: []string{"Bearer admin-token"}}
			if rec := serveGroups(t, dir, tokens, adminGroup, discard(), req); rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			if dir.listed != 0 || len(dir.createdFor) != 0 {
				t.Fatal("the directory was used")
			}
		})
	}
}
