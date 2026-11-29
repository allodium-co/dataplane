package activityapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeSource map[string]int64

func (f fakeSource) ToolActivity() map[string]int64 { return f }

func TestHandler(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		target     string
		src        fakeSource
		wantStatus int
		wantBody   string
	}{
		{
			name: "sessions", method: http.MethodGet, target: Path,
			src:        fakeSource{"nb-7f3a": 1_800_000_000, "nb-9c2e": 1_800_000_060},
			wantStatus: http.StatusOK, wantBody: `{"sessions":{"nb-7f3a":1800000000,"nb-9c2e":1800000060}}`,
		},
		{name: "no sessions", method: http.MethodGet, target: Path, src: fakeSource{}, wantStatus: http.StatusOK, wantBody: `{"sessions":{}}`},
		{name: "nil from the source", method: http.MethodGet, target: Path, src: nil, wantStatus: http.StatusOK, wantBody: `{"sessions":{}}`},
		{name: "a query is ignored", method: http.MethodGet, target: Path + "?session=nb-7f3a", src: fakeSource{}, wantStatus: http.StatusOK, wantBody: `{"sessions":{}}`},
		{name: "POST", method: http.MethodPost, target: Path, src: fakeSource{}, wantStatus: http.StatusMethodNotAllowed},
		{name: "HEAD", method: http.MethodHead, target: Path, src: fakeSource{}, wantStatus: http.StatusMethodNotAllowed},
		{name: "DELETE", method: http.MethodDelete, target: Path, src: fakeSource{}, wantStatus: http.StatusMethodNotAllowed},
		{name: "another path", method: http.MethodGet, target: "/v1/tool-activity/nb-7f3a", src: fakeSource{}, wantStatus: http.StatusNotFound},
		{name: "the root", method: http.MethodGet, target: "/", src: fakeSource{}, wantStatus: http.StatusNotFound},
		{name: "another path, another method", method: http.MethodPost, target: "/metrics", src: fakeSource{}, wantStatus: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			NewHandler(tc.src).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, http.NoBody))
			if rec.Code != tc.wantStatus {
				t.Fatalf("%s %s = %d, want %d", tc.method, tc.target, rec.Code, tc.wantStatus)
			}
			if tc.wantStatus == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != http.MethodGet {
				t.Fatalf("Allow = %q, want GET", rec.Header().Get("Allow"))
			}
			if tc.wantStatus != http.StatusOK {
				return
			}
			if got := rec.Body.String(); got != tc.wantBody {
				t.Fatalf("body = %s, want %s", got, tc.wantBody)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json" {
				t.Fatalf("Content-Type = %q", got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q", got)
			}
		})
	}
}
