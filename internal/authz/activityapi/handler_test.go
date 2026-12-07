package activityapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeSource map[string]int64

func (f fakeSource) ToolActivity() map[string]int64 { return f }

// fakeAdmission answers with allowed and err, and counts the questions.
type fakeAdmission struct {
	allowed bool
	err     error
	asked   int
}

func (f *fakeAdmission) SparkAdmission(context.Context) (bool, error) {
	f.asked++
	return f.allowed, f.err
}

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
			adm := &fakeAdmission{allowed: true}
			NewHandler(tc.src, adm).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, http.NoBody))
			assertAnswer(t, rec, tc.method+" "+tc.target, tc.wantStatus, tc.wantBody)
			if adm.asked != 0 {
				t.Fatalf("the Spark admission was asked %d times for %s %s", adm.asked, tc.method, tc.target)
			}
		})
	}
}

func TestHandlerSparkAdmission(t *testing.T) {
	storeDown := errors.New("rulestore: has any rule: dial tcp 10.0.0.7:5432: connection refused")
	tests := []struct {
		name       string
		method     string
		target     string
		adm        fakeAdmission
		wantStatus int
		wantBody   string
		wantAsked  int
	}{
		{name: "allowed", method: http.MethodGet, target: AdmissionPath, adm: fakeAdmission{allowed: true}, wantStatus: http.StatusOK, wantBody: `{"allowed":true}`, wantAsked: 1},
		{name: "not allowed", method: http.MethodGet, target: AdmissionPath, adm: fakeAdmission{}, wantStatus: http.StatusOK, wantBody: `{"allowed":false}`, wantAsked: 1},
		{name: "a query is ignored", method: http.MethodGet, target: AdmissionPath + "?cluster=sc-1", adm: fakeAdmission{allowed: true}, wantStatus: http.StatusOK, wantBody: `{"allowed":true}`, wantAsked: 1},
		{name: "cannot tell", method: http.MethodGet, target: AdmissionPath, adm: fakeAdmission{allowed: true, err: storeDown}, wantStatus: http.StatusServiceUnavailable, wantBody: "", wantAsked: 1},
		{name: "POST", method: http.MethodPost, target: AdmissionPath, adm: fakeAdmission{allowed: true}, wantStatus: http.StatusMethodNotAllowed},
		{name: "HEAD", method: http.MethodHead, target: AdmissionPath, adm: fakeAdmission{allowed: true}, wantStatus: http.StatusMethodNotAllowed},
		{name: "PUT", method: http.MethodPut, target: AdmissionPath, adm: fakeAdmission{allowed: true}, wantStatus: http.StatusMethodNotAllowed},
		{name: "a trailing slash", method: http.MethodGet, target: AdmissionPath + "/", adm: fakeAdmission{allowed: true}, wantStatus: http.StatusNotFound},
		{name: "below it", method: http.MethodGet, target: AdmissionPath + "/sc-1", adm: fakeAdmission{allowed: true}, wantStatus: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			adm := tc.adm
			NewHandler(fakeSource{}, &adm).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, http.NoBody))
			assertAnswer(t, rec, tc.method+" "+tc.target, tc.wantStatus, tc.wantBody)
			if adm.asked != tc.wantAsked {
				t.Fatalf("asked %d times, want %d", adm.asked, tc.wantAsked)
			}
			if tc.wantStatus == http.StatusServiceUnavailable {
				if rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("503 = %q with headers %v, want no body and no-store", rec.Body.String(), rec.Header())
				}
			}
		})
	}
}

// assertAnswer checks the status and, for a 200, the exact body and the
// headers every answer carries; a 405 must name GET as allowed.
func assertAnswer(t *testing.T, rec *httptest.ResponseRecorder, req string, wantStatus int, wantBody string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("%s = %d, want %d", req, rec.Code, wantStatus)
	}
	if wantStatus == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("Allow = %q, want GET", rec.Header().Get("Allow"))
	}
	if wantStatus != http.StatusOK {
		return
	}
	if got := rec.Body.String(); got != wantBody {
		t.Fatalf("body = %s, want %s", got, wantBody)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
}
