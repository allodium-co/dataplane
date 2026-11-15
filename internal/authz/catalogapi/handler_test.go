package catalogapi

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/authz/app"
)

// fakeLister returns catalogs or err, and records the bearer it was asked
// with.
type fakeLister struct {
	catalogs []app.Catalog
	err      error
	bearers  []string
}

func (f *fakeLister) Browsable(_ context.Context, bearer string) ([]app.Catalog, error) {
	f.bearers = append(f.bearers, bearer)
	return f.catalogs, f.err
}

func serve(t *testing.T, l Lister, log *slog.Logger, method, path string, auth ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, http.NoBody)
	for _, a := range auth {
		req.Header.Add("Authorization", a)
	}
	rec := httptest.NewRecorder()
	NewHandler(l, log).ServeHTTP(rec, req)
	return rec
}

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestListsBrowsableCatalogs(t *testing.T) {
	l := &fakeLister{catalogs: []app.Catalog{
		{Name: "finance", Type: "INTERNAL", Properties: map[string]string{"default-base-location": "s3://lake/finance"}},
		{Name: "sales", Type: "EXTERNAL"},
	}}
	rec := serve(t, l, discard(), http.MethodGet, Path, "Bearer user-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	want := `{"catalogs":[` +
		`{"name":"finance","type":"INTERNAL","properties":{"default-base-location":"s3://lake/finance"}},` +
		`{"name":"sales","type":"EXTERNAL","properties":{}}]}` + "\n"
	if got := rec.Body.String(); got != want {
		t.Fatalf("body =\n%s\nwant\n%s", got, want)
	}
	assertHeaders(t, rec)
	if len(l.bearers) != 1 || l.bearers[0] != "user-token" {
		t.Fatalf("lister asked with %v, want the forwarded token", l.bearers)
	}
}

func TestListsNoCatalogs(t *testing.T) {
	rec := serve(t, &fakeLister{catalogs: []app.Catalog{}}, discard(), http.MethodGet, Path, "Bearer user-token")
	if rec.Code != http.StatusOK || rec.Body.String() != `{"catalogs":[]}`+"\n" {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body)
	}
}

func TestFailsClosed(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	l := &fakeLister{
		catalogs: []app.Catalog{{Name: "partial"}},
		err:      errors.New("catalog list: probe catalog: polaris: probe catalog: HTTP 500"),
	}
	rec := serve(t, l, log, http.MethodGet, Path, "Bearer user-token")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if got := rec.Body.String(); got != `{"error":"catalogs_unavailable"}`+"\n" {
		t.Fatalf("body = %s", got)
	}
	assertHeaders(t, rec)
	if !strings.Contains(logs.String(), "HTTP 500") || strings.Contains(logs.String(), "user-token") {
		t.Fatalf("log = %s; want the cause and never the token", logs.String())
	}
}

func TestRefusesWithoutAUsableToken(t *testing.T) {
	tests := []struct {
		name string
		auth []string
	}{
		{name: "no header"},
		{name: "empty", auth: []string{""}},
		{name: "DPoP scheme", auth: []string{"DPoP user-token"}},
		{name: "lower-case scheme", auth: []string{"bearer user-token"}},
		{name: "no token", auth: []string{"Bearer "}},
		{name: "token with a space", auth: []string{"Bearer user token"}},
		{name: "two headers", auth: []string{"Bearer a", "Bearer b"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := &fakeLister{}
			rec := serve(t, l, discard(), http.MethodGet, Path, tc.auth...)
			if rec.Code != http.StatusUnauthorized || rec.Body.String() != `{"error":"unauthorized"}`+"\n" {
				t.Fatalf("GET = %d %s, want 401", rec.Code, rec.Body)
			}
			assertHeaders(t, rec)
			if len(l.bearers) != 0 {
				t.Fatal("the lister ran without a usable token")
			}
		})
	}
}

func TestServesOnlyGETOnThePath(t *testing.T) {
	tests := []struct {
		method, path string
		want         int
	}{
		{method: http.MethodPost, path: Path, want: http.StatusMethodNotAllowed},
		{method: http.MethodDelete, path: Path, want: http.StatusMethodNotAllowed},
		{method: http.MethodGet, path: Path + "/sales", want: http.StatusNotFound},
		{method: http.MethodGet, path: "/api/allodium/v1/", want: http.StatusNotFound},
		{method: http.MethodGet, path: "/api/catalog/v1/config", want: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			l := &fakeLister{}
			if rec := serve(t, l, discard(), tc.method, tc.path, "Bearer user-token"); rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			if len(l.bearers) != 0 {
				t.Fatal("the lister ran")
			}
		})
	}
}

func assertHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
}
