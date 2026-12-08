package activityapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"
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

// fakeMachine answers with keys and accounts, and counts the questions.
type fakeMachine struct {
	keys     *clusterspec.JWKS
	accounts []clusterspec.ServiceAccountStatus
	asked    int
}

func (f *fakeMachine) MachineStatus() (*clusterspec.JWKS, []clusterspec.ServiceAccountStatus) {
	f.asked++
	return f.keys, f.accounts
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
			ms := &fakeMachine{}
			NewHandler(tc.src, adm, ms).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, http.NoBody))
			assertAnswer(t, rec, tc.method+" "+tc.target, tc.wantStatus, tc.wantBody)
			if adm.asked != 0 || ms.asked != 0 {
				t.Fatalf("the Spark admission was asked %d times and the machine status %d for %s %s", adm.asked, ms.asked, tc.method, tc.target)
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
			NewHandler(fakeSource{}, &adm, &fakeMachine{}).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, http.NoBody))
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

func TestHandlerMachineStatus(t *testing.T) {
	keys := &clusterspec.JWKS{Keys: []clusterspec.JWK{{
		Kty: "EC", Crv: "P-256", X: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
		Y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0", Kid: "kid-1", Use: "sig", Alg: "ES256",
	}}}
	const keysJSON = `{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",` +
		`"y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","kid":"kid-1","use":"sig","alg":"ES256"}]}`
	used := []clusterspec.ServiceAccountStatus{
		{ClientID: "svc-etl", LastUsedAt: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), LastUsedIP: "203.0.113.7"},
		{ClientID: "svc-bi", LastUsedAt: time.Date(2026, 12, 1, 12, 5, 0, 0, time.UTC)},
	}
	tests := []struct {
		name       string
		method     string
		target     string
		ms         fakeMachine
		wantStatus int
		wantBody   string
		wantAsked  int
	}{
		{
			name: "keys and accounts", method: http.MethodGet, target: MachinePath, ms: fakeMachine{keys: keys, accounts: used},
			wantStatus: http.StatusOK, wantAsked: 1,
			wantBody: `{"keys":` + keysJSON + `,"serviceAccounts":[` +
				`{"clientId":"svc-etl","lastUsedAt":"2026-12-01T12:00:00Z","lastUsedIp":"203.0.113.7"},` +
				`{"clientId":"svc-bi","lastUsedAt":"2026-12-01T12:05:00Z"}]}`,
		},
		{
			name: "keys, nothing used yet", method: http.MethodGet, target: MachinePath, ms: fakeMachine{keys: keys},
			wantStatus: http.StatusOK, wantBody: `{"keys":` + keysJSON + `,"serviceAccounts":[]}`, wantAsked: 1,
		},
		{
			name: "machine path off", method: http.MethodGet, target: MachinePath, ms: fakeMachine{},
			wantStatus: http.StatusOK, wantBody: `{"serviceAccounts":[]}`, wantAsked: 1,
		},
		{
			name: "an empty list stays a list", method: http.MethodGet, target: MachinePath,
			ms:         fakeMachine{accounts: []clusterspec.ServiceAccountStatus{}},
			wantStatus: http.StatusOK, wantBody: `{"serviceAccounts":[]}`, wantAsked: 1,
		},
		{
			name: "a query is ignored", method: http.MethodGet, target: MachinePath + "?client=svc-etl", ms: fakeMachine{},
			wantStatus: http.StatusOK, wantBody: `{"serviceAccounts":[]}`, wantAsked: 1,
		},
		{
			name: "a time that does not marshal", method: http.MethodGet, target: MachinePath,
			ms:         fakeMachine{keys: keys, accounts: []clusterspec.ServiceAccountStatus{{ClientID: "svc-etl", LastUsedAt: time.Unix(math.MaxInt64/2, 0)}}},
			wantStatus: http.StatusInternalServerError, wantAsked: 1,
		},
		{name: "POST", method: http.MethodPost, target: MachinePath, wantStatus: http.StatusMethodNotAllowed},
		{name: "HEAD", method: http.MethodHead, target: MachinePath, wantStatus: http.StatusMethodNotAllowed},
		{name: "DELETE", method: http.MethodDelete, target: MachinePath, wantStatus: http.StatusMethodNotAllowed},
		{name: "a trailing slash", method: http.MethodGet, target: MachinePath + "/", wantStatus: http.StatusNotFound},
		{name: "below it", method: http.MethodGet, target: MachinePath + "/svc-etl", wantStatus: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			ms := tc.ms
			adm := &fakeAdmission{allowed: true}
			NewHandler(fakeSource{}, adm, &ms).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, http.NoBody))
			assertAnswer(t, rec, tc.method+" "+tc.target, tc.wantStatus, tc.wantBody)
			if ms.asked != tc.wantAsked || adm.asked != 0 {
				t.Fatalf("machine status asked %d times, want %d; Spark admission asked %d times, want 0", ms.asked, tc.wantAsked, adm.asked)
			}
			if tc.wantStatus == http.StatusInternalServerError && (rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store") {
				t.Fatalf("500 = %q with headers %v, want no body and no-store", rec.Body.String(), rec.Header())
			}
		})
	}
}

// The body decodes with the contract types the agent decodes it with.
func TestHandlerMachineStatusDecodesWithTheContractTypes(t *testing.T) {
	keys := &clusterspec.JWKS{Keys: []clusterspec.JWK{{Kty: "EC", Crv: "P-256", X: "x", Y: "y", Kid: "kid-1"}}}
	ms := &fakeMachine{keys: keys, accounts: []clusterspec.ServiceAccountStatus{{ClientID: "svc-etl", LastUsedIP: "2001:db8::7"}}}
	rec := httptest.NewRecorder()
	NewHandler(fakeSource{}, &fakeAdmission{}, ms).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, MachinePath, http.NoBody))
	var got struct {
		Keys            *clusterspec.JWKS                  `json:"keys,omitempty"`
		ServiceAccounts []clusterspec.ServiceAccountStatus `json:"serviceAccounts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	if !reflect.DeepEqual(got.Keys, keys) || !reflect.DeepEqual(got.ServiceAccounts, ms.accounts) {
		t.Fatalf("decoded %+v, %+v; want %+v, %+v", got.Keys, got.ServiceAccounts, keys, ms.accounts)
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
