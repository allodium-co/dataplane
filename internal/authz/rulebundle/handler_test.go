package rulebundle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/authz/rulestore"
)

// fakeSource returns recs, or err, and records the catalog it was asked for.
type fakeSource struct {
	recs  []rulestore.Record
	err   error
	asked []string
}

func (f *fakeSource) ListCatalog(_ context.Context, catalog string) ([]rulestore.Record, error) {
	f.asked = append(f.asked, catalog)
	return f.recs, f.err
}

var _ Source = (*rulestore.Store)(nil)

func tokenFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func get(t *testing.T, h http.Handler, method, target string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, target, http.NoBody)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

var sensitive = []string{"s3cret-bundle-token", "region = 'EU'", "eu-sales"}

func TestHandler(t *testing.T) {
	src := &fakeSource{recs: []rulestore.Record{
		record("1", []string{"sales"}, "orders", filterBody(`["sales"]`, "orders", `"all_readers":false,"groups":["eu-sales"]`, "region = 'EU'")),
	}}
	file := tokenFile(t, "  s3cret-bundle-token\n")
	revision := Build(src.recs, testToken).Revision
	auth := map[string]string{"Authorization": "Bearer s3cret-bundle-token"}

	tests := []struct {
		name     string
		method   string
		target   string
		header   map[string]string
		want     int
		wantBody bool
	}{
		{name: "the bundle", method: http.MethodGet, target: Path, header: auth, want: http.StatusOK, wantBody: true},
		{name: "a query is ignored", method: http.MethodGet, target: Path + "?catalog=other", header: auth, want: http.StatusOK, wantBody: true},
		{name: "a lower-case scheme", method: http.MethodGet, target: Path, header: map[string]string{"Authorization": "bearer s3cret-bundle-token"}, want: http.StatusOK, wantBody: true},
		{
			name: "the revision the caller holds", method: http.MethodGet, target: Path,
			header: map[string]string{"Authorization": auth["Authorization"], "If-None-Match": `"` + revision + `"`}, want: http.StatusNotModified,
		},
		{
			name: "the revision among others, weakly", method: http.MethodGet, target: Path,
			header: map[string]string{"Authorization": auth["Authorization"], "If-None-Match": `"old", W/"` + revision + `"`}, want: http.StatusNotModified,
		},
		{
			name: "an older revision", method: http.MethodGet, target: Path,
			header: map[string]string{"Authorization": auth["Authorization"], "If-None-Match": `"old"`}, want: http.StatusOK, wantBody: true,
		},
		{name: "no credentials", method: http.MethodGet, target: Path, want: http.StatusUnauthorized},
		{name: "a wrong token", method: http.MethodGet, target: Path, header: map[string]string{"Authorization": "Bearer s3cret-bundle-tokeN"}, want: http.StatusUnauthorized},
		{name: "a prefix of the token", method: http.MethodGet, target: Path, header: map[string]string{"Authorization": "Bearer s3cret"}, want: http.StatusUnauthorized},
		{name: "the token with its whitespace", method: http.MethodGet, target: Path, header: map[string]string{"Authorization": "Bearer   s3cret-bundle-token"}, want: http.StatusUnauthorized},
		{name: "another scheme", method: http.MethodGet, target: Path, header: map[string]string{"Authorization": "Basic s3cret-bundle-token"}, want: http.StatusUnauthorized},
		{name: "an empty bearer", method: http.MethodGet, target: Path, header: map[string]string{"Authorization": "Bearer "}, want: http.StatusUnauthorized},
		{name: "the bare token", method: http.MethodGet, target: Path, header: map[string]string{"Authorization": "s3cret-bundle-token"}, want: http.StatusUnauthorized},
		{name: "POST", method: http.MethodPost, target: Path, header: auth, want: http.StatusMethodNotAllowed},
		{name: "HEAD", method: http.MethodHead, target: Path, header: auth, want: http.StatusMethodNotAllowed},
		{name: "another path", method: http.MethodGet, target: Path + "/rules", header: auth, want: http.StatusNotFound},
		{name: "the root", method: http.MethodGet, target: "/", header: auth, want: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			h := NewHandler(src, testCatalog, file, slog.New(slog.NewTextHandler(&logs, nil)))
			rec := get(t, h, tc.method, tc.target, tc.header)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.want, rec.Body)
			}
			if tc.want == http.StatusOK || tc.want == http.StatusNotModified {
				assertBundleHeaders(t, rec, revision)
			}
			if tc.wantBody {
				assertBundle(t, rec.Body.Bytes(), revision)
			} else if tc.want != http.StatusOK && strings.Contains(rec.Body.String(), "eu-sales") {
				t.Fatalf("refusal carries the rules: %s", rec.Body)
			}
			if tc.want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("401 without a bearer challenge: %v", rec.Header())
			}
			assertNothingSensitive(t, logs.String())
		})
	}
	for _, c := range src.asked {
		if c != testCatalog {
			t.Fatalf("source asked for catalog %q, want the configured %q", c, testCatalog)
		}
	}
}

func assertBundleHeaders(t *testing.T, rec *httptest.ResponseRecorder, revision string) {
	t.Helper()
	if got := rec.Header().Get("ETag"); got != `"`+revision+`"` {
		t.Fatalf("ETag = %q, want the quoted revision", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
}

func assertBundle(t *testing.T, body []byte, revision string) {
	t.Helper()
	_, files := readArchive(t, body)
	var data struct {
		Rules Document `json:"rules"`
	}
	if err := json.Unmarshal(files["/data.json"], &data); err != nil {
		t.Fatal(err)
	}
	if data.Rules.Revision != revision || data.Rules.SaltKey != testSaltKey {
		t.Fatalf("bundle data = %s", files["/data.json"])
	}
	if f := data.Rules.Tables["sales"]["orders"].Filters; len(f) != 1 || f[0].Groups[0] != "eu-sales" {
		t.Fatalf("bundle tables = %+v", data.Rules.Tables)
	}
}

func assertNothingSensitive(t *testing.T, logs string) {
	t.Helper()
	for _, s := range sensitive {
		if strings.Contains(logs, s) {
			t.Fatalf("logs carry %q: %s", s, logs)
		}
	}
}

func TestHandlerContentType(t *testing.T) {
	h := NewHandler(NoRules{}, testCatalog, tokenFile(t, "s3cret-bundle-token"), slog.New(slog.DiscardHandler))
	rec := get(t, h, http.MethodGet, Path, map[string]string{"Authorization": "Bearer s3cret-bundle-token"})
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/gzip" {
		t.Fatalf("status %d, Content-Type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
}

// Without a rule store the warehouses still get a bundle, with no tables,
// so their policy loads and enforces nothing rather than refusing all.
func TestHandlerWithoutAStore(t *testing.T) {
	h := NewHandler(NoRules{}, testCatalog, tokenFile(t, "s3cret-bundle-token"), slog.New(slog.DiscardHandler))
	rec := get(t, h, http.MethodGet, Path, map[string]string{"Authorization": "Bearer s3cret-bundle-token"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	_, files := readArchive(t, rec.Body.Bytes())
	want := `{"rules":{"revision":"` + Build(nil, testToken).Revision + `","salt_key":"` + testSaltKey + `","tables":{}}}`
	if string(files["/data.json"]) != want {
		t.Fatalf("data.json = %s, want %s", files["/data.json"], want)
	}
}

// An unusable token file refuses every request, so an empty token never
// matches an empty or missing credential, and the rules are never read.
func TestHandlerRefusesWithoutAToken(t *testing.T) {
	tests := []struct {
		name string
		file string
	}{
		{name: "missing", file: filepath.Join(t.TempDir(), "not-mounted")},
		{name: "empty", file: tokenFile(t, "")},
		{name: "whitespace", file: tokenFile(t, " \n\t")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			h := NewHandler(src, testCatalog, tc.file, slog.New(slog.DiscardHandler))
			for _, header := range []map[string]string{nil, {"Authorization": "Bearer "}, {"Authorization": "Bearer x"}} {
				if rec := get(t, h, http.MethodGet, Path, header); rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("with %v: status = %d, want 503", header, rec.Code)
				}
			}
			if len(src.asked) != 0 {
				t.Fatal("the store was read without a token to check")
			}
		})
	}
}

// The token file is read on every request, so a rotated Secret takes effect
// without a restart.
func TestHandlerFollowsARotatedToken(t *testing.T) {
	file := tokenFile(t, "old-token")
	h := NewHandler(NoRules{}, testCatalog, file, slog.New(slog.DiscardHandler))
	if rec := get(t, h, http.MethodGet, Path, map[string]string{"Authorization": "Bearer old-token"}); rec.Code != http.StatusOK {
		t.Fatalf("old token before rotation = %d", rec.Code)
	}
	if err := os.WriteFile(file, []byte("new-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := get(t, h, http.MethodGet, Path, map[string]string{"Authorization": "Bearer old-token"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old token after rotation = %d, want 401", rec.Code)
	}
	if rec := get(t, h, http.MethodGet, Path, map[string]string{"Authorization": "Bearer new-token"}); rec.Code != http.StatusOK {
		t.Fatalf("new token after rotation = %d", rec.Code)
	}
}

// A store failure is 503, so the sidecar keeps the bundle it has, and the
// log names the failure without the rules.
func TestHandlerStoreFailure(t *testing.T) {
	var logs bytes.Buffer
	src := &fakeSource{err: errors.New("rulestore: list catalog: connection refused")}
	h := NewHandler(src, testCatalog, tokenFile(t, "s3cret-bundle-token"), slog.New(slog.NewTextHandler(&logs, nil)))
	rec := get(t, h, http.MethodGet, Path, map[string]string{"Authorization": "Bearer s3cret-bundle-token"})
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("ETag") != "" {
		t.Fatalf("status = %d, ETag %q; want 503 without one", rec.Code, rec.Header().Get("ETag"))
	}
	if !strings.Contains(logs.String(), "connection refused") {
		t.Fatalf("logs do not say why: %s", logs.String())
	}
	assertNothingSensitive(t, logs.String())
}
