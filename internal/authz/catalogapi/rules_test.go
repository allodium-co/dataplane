package catalogapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/rules"
	gateway "github.com/allodium-co/dataplane/internal/domain"
)

// callerJWT is distinctive so a test can look for it in every response and
// log line.
const callerJWT = "eyJ-caller-jwt-xyzzy"

var ruleAuth = []string{"Bearer " + callerJWT}

const filterBody = `{"namespace":["sales","eu"],"table":"orders","kind":"row_filter","all_readers":true,"groups":null,"filter":"region = 'eu'"}`

var storedRule = rules.Rule{
	ID: "0b5d6c1e-0000-4000-8000-000000000001", Catalog: "lakehouse", Namespace: []string{"sales", "eu"}, Table: "orders",
	Kind: rules.KindRowFilter, AllReaders: true, Filter: "region = 'eu'", Label: rules.LabelPortable,
	Version: 2, UpdatedAt: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC), UpdatedBy: "alice",
}

const storedRuleJSON = `{"id":"0b5d6c1e-0000-4000-8000-000000000001","namespace":["sales","eu"],"table":"orders","kind":"row_filter",` +
	`"all_readers":true,"groups":null,"filter":"region = 'eu'","label":"portable","version":2,"updated_at":"2026-12-06T10:00:00Z","updated_by":"alice"}`

// fakeRules records each call as one line and answers with err, or with
// the canned results.
type fakeRules struct {
	err    error
	none   bool
	calls  []string
	page   ruleapp.HistoryPage
	data   []byte
	status ruleapp.RulesStatus
}

func (f *fakeRules) record(format string, args ...any) {
	f.calls = append(f.calls, fmt.Sprintf(format, args...))
}

func (f *fakeRules) List(_ context.Context, bearer, cat string, t ruleapp.TableRef) ([]rules.Rule, error) {
	f.record("List %s %s %q %s", bearer, cat, t.Namespace, t.Table)
	if f.none {
		return nil, f.err
	}
	return []rules.Rule{storedRule}, f.err
}

func (f *fakeRules) Create(_ context.Context, bearer, wh string, r rules.Rule) (rules.Rule, error) {
	f.record("Create %s %q %s %s %s", bearer, wh, r.Catalog, r.Table, r.Filter)
	return storedRule, f.err
}

func (f *fakeRules) Update(_ context.Context, bearer, wh, id string, version int64, r rules.Rule) (rules.Rule, error) {
	f.record("Update %s %q %s %d %s %s", bearer, wh, id, version, r.Catalog, r.Filter)
	return storedRule, f.err
}

func (f *fakeRules) Delete(_ context.Context, bearer, cat, id string, version int64) error {
	f.record("Delete %s %s %s %d", bearer, cat, id, version)
	return f.err
}

func (f *fakeRules) Export(_ context.Context, bearer, cat string, format rules.Format) ([]byte, error) {
	f.record("Export %s %s %s", bearer, cat, format)
	return f.data, f.err
}

func (f *fakeRules) Import(_ context.Context, bearer, cat, wh string, data []byte, format rules.Format) (ruleapp.ReplaceResult, error) {
	f.record("Import %s %s %q %s %s", bearer, cat, wh, format, data)
	return ruleapp.ReplaceResult{Created: 1, Updated: 2, Deleted: 3, Unchanged: 4, Rules: []rules.Rule{storedRule}}, f.err
}

func (f *fakeRules) History(_ context.Context, bearer, cat string, q ruleapp.HistoryQuery) (ruleapp.HistoryPage, error) {
	table := "<nil>"
	if q.Table != nil {
		table = fmt.Sprintf("%q %s", q.Table.Namespace, q.Table.Table)
	}
	f.record("History %s %s %s %q %d %d", bearer, cat, table, q.RuleID, q.Before, q.Limit)
	return f.page, f.err
}

func (f *fakeRules) Status(_ context.Context, bearer, cat string) (ruleapp.RulesStatus, error) {
	f.record("Status %s %s", bearer, cat)
	return f.status, f.err
}

type rulesRequest struct {
	method, target, body, contentType string
	auth                              []string
}

func serveRules(t *testing.T, svc RuleService, log *slog.Logger, req rulesRequest) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader = http.NoBody
	if req.body != "" {
		body = strings.NewReader(req.body)
	}
	r := httptest.NewRequestWithContext(t.Context(), req.method, req.target, body)
	for _, a := range req.auth {
		r.Header.Add("Authorization", a)
	}
	if req.contentType != "" {
		r.Header.Set("Content-Type", req.contentType)
	}
	rec := httptest.NewRecorder()
	NewRulesHandler(svc, log).ServeHTTP(rec, r)
	if strings.Contains(rec.Body.String(), callerJWT) || strings.Contains(fmt.Sprint(rec.Header()), callerJWT) {
		t.Fatalf("the response carries the bearer token: %s", rec.Body)
	}
	return rec
}

func authed(method, target, body string) rulesRequest {
	return rulesRequest{method: method, target: target, body: body, auth: ruleAuth}
}

func TestRulesEndpoints(t *testing.T) {
	tests := []struct {
		name       string
		req        rulesRequest
		wantStatus int
		wantBody   string
		wantCall   string
	}{
		{
			name:       "list",
			req:        authed(http.MethodGet, RulesPath+"?catalog=lakehouse&namespace=sales%1Feu&table=orders", ""),
			wantStatus: http.StatusOK, wantBody: `{"rules":[` + storedRuleJSON + `]}`,
			wantCall: `List ` + callerJWT + ` lakehouse ["sales" "eu"] orders`,
		},
		{
			name:       "create",
			req:        authed(http.MethodPost, RulesPath+"?catalog=lakehouse&warehouse=wh1", filterBody),
			wantStatus: http.StatusCreated, wantBody: storedRuleJSON,
			wantCall: `Create ` + callerJWT + ` "wh1" lakehouse orders region = 'eu'`,
		},
		{
			name:       "create without a warehouse",
			req:        authed(http.MethodPost, RulesPath+"?catalog=lakehouse", filterBody),
			wantStatus: http.StatusCreated, wantBody: storedRuleJSON,
			wantCall: `Create ` + callerJWT + ` "" lakehouse orders region = 'eu'`,
		},
		{
			name:       "create ignores output fields",
			req:        authed(http.MethodPost, RulesPath+"?catalog=lakehouse", storedRuleJSON),
			wantStatus: http.StatusCreated, wantBody: storedRuleJSON,
			wantCall: `Create ` + callerJWT + ` "" lakehouse orders region = 'eu'`,
		},
		{
			name:       "update",
			req:        authed(http.MethodPut, RulesPath+"?catalog=lakehouse&id=r1&warehouse=wh1", strings.Replace(filterBody, "{", `{"version":7,`, 1)),
			wantStatus: http.StatusOK, wantBody: storedRuleJSON,
			wantCall: `Update ` + callerJWT + ` "wh1" r1 7 lakehouse region = 'eu'`,
		},
		{
			name:       "delete",
			req:        authed(http.MethodDelete, RulesPath+"?catalog=lakehouse&id=r1&version=3", ""),
			wantStatus: http.StatusNoContent, wantBody: "",
			wantCall: `Delete ` + callerJWT + ` lakehouse r1 3`,
		},
		{
			name:       "import",
			req:        rulesRequest{method: http.MethodPost, target: RulesImportPath + "?catalog=lakehouse&warehouse=wh1", body: "{}", contentType: "application/json; charset=utf-8", auth: ruleAuth},
			wantStatus: http.StatusOK, wantBody: `{"created":1,"updated":2,"deleted":3,"unchanged":4,"rules":[` + storedRuleJSON + `]}`,
			wantCall: `Import ` + callerJWT + ` lakehouse "wh1" json {}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := &fakeRules{}
			rec := serveRules(t, svc, discard(), tc.req)
			body := strings.TrimSuffix(rec.Body.String(), "\n")
			if rec.Code != tc.wantStatus || body != tc.wantBody {
				t.Fatalf("response = %d %s, want %d %s", rec.Code, body, tc.wantStatus, tc.wantBody)
			}
			if strings.Join(svc.calls, "\n") != tc.wantCall {
				t.Fatalf("calls = %q, want %q", svc.calls, tc.wantCall)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q", got)
			}
		})
	}
}

// The status says whether Spark is on and whether a write would get
// through, as the use case found it, with the closed gate's code.
func TestRulesStatus(t *testing.T) {
	tests := []struct {
		name   string
		status ruleapp.RulesStatus
		want   string
	}{
		{"spark on", ruleapp.RulesStatus{SparkEnabled: true, Reason: ruleapp.CodeSparkEnabled}, `{"spark":"on","rulesAllowed":false,"reason":"spark_enabled"}`},
		{"spark off, principal still there", ruleapp.RulesStatus{Reason: ruleapp.CodeSparkPrincipalPresent}, `{"spark":"off","rulesAllowed":false,"reason":"spark_principal_present"}`},
		{"spark off, key still live", ruleapp.RulesStatus{Reason: ruleapp.CodeSparkKeyLive}, `{"spark":"off","rulesAllowed":false,"reason":"spark_key_live"}`},
		{"spark off, rules allowed", ruleapp.RulesStatus{RulesAllowed: true}, `{"spark":"off","rulesAllowed":true,"reason":""}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := &fakeRules{status: tc.status}
			rec := serveRules(t, svc, discard(), authed(http.MethodGet, RulesStatusPath+"?catalog=lakehouse", ""))
			assertResponse(t, rec, http.StatusOK, tc.want)
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q", got)
			}
			if strings.Join(svc.calls, "\n") != "Status "+callerJWT+" lakehouse" {
				t.Fatalf("calls = %q", svc.calls)
			}
		})
	}
}

// A write the gate refuses answers 409 with the gate's code and what to do,
// from every endpoint that can add a rule, and is not logged: it is the
// data plane's set-up, not a failure.
func TestRulesWritesRefusedByTheGate(t *testing.T) {
	closed := &ruleapp.UnavailableError{Code: ruleapp.CodeSparkKeyLive, Detail: "Rotate or delete that key at the object store."}
	want := `{"error":"spark_key_live","detail":"Rotate or delete that key at the object store."}`
	for _, req := range []rulesRequest{
		authed(http.MethodPost, RulesPath+"?catalog=lakehouse", filterBody),
		authed(http.MethodPut, RulesPath+"?catalog=lakehouse&id=r1", strings.Replace(filterBody, "{", `{"version":3,`, 1)),
		{method: http.MethodPost, target: RulesImportPath + "?catalog=lakehouse", body: "{}", contentType: "application/json", auth: ruleAuth},
	} {
		t.Run(req.method+" "+req.target, func(t *testing.T) {
			var logs bytes.Buffer
			rec := serveRules(t, &fakeRules{err: closed}, slog.New(slog.NewTextHandler(&logs, nil)), req)
			assertResponse(t, rec, http.StatusConflict, want)
			if logs.Len() > 0 {
				t.Fatalf("a closed gate was logged: %s", logs.String())
			}
		})
	}
}

func TestRulesListsNoRules(t *testing.T) {
	rec := serveRules(t, &fakeRules{none: true}, discard(), authed(http.MethodGet, RulesPath+"?catalog=lakehouse&namespace=sales&table=orders", ""))
	assertResponse(t, rec, http.StatusOK, `{"rules":[]}`)
}

func TestRulesImportFormats(t *testing.T) {
	for contentType, want := range map[string]rules.Format{
		"application/json":         rules.FormatJSON,
		"application/yaml":         rules.FormatYAML,
		"application/x-yaml":       rules.FormatYAML,
		"text/yaml; charset=utf-8": rules.FormatYAML,
		"Application/YAML":         rules.FormatYAML,
	} {
		svc := &fakeRules{}
		req := rulesRequest{method: http.MethodPost, target: RulesImportPath + "?catalog=lakehouse", body: "version: 1", contentType: contentType, auth: ruleAuth}
		rec := serveRules(t, svc, discard(), req)
		if rec.Code != http.StatusOK || len(svc.calls) != 1 || !strings.Contains(svc.calls[0], `"" `+string(want)+" version: 1") {
			t.Errorf("%s: %d, calls %q", contentType, rec.Code, svc.calls)
		}
	}
	for _, contentType := range []string{"", "text/plain", "application/json-seq", "application/json; charset", "multipart/form-data; boundary=x"} {
		svc := &fakeRules{}
		req := rulesRequest{method: http.MethodPost, target: RulesImportPath + "?catalog=lakehouse", body: "{}", contentType: contentType, auth: ruleAuth}
		rec := serveRules(t, svc, discard(), req)
		assertResponse(t, rec, http.StatusUnsupportedMediaType, `{"error":"unsupported_media_type"}`)
		if len(svc.calls) != 0 {
			t.Errorf("%q: the service was called", contentType)
		}
	}
}

func TestRulesExport(t *testing.T) {
	tests := []struct {
		target, wantType, wantDisposition, wantFormat string
	}{
		{RulesExportPath + "?catalog=lakehouse", "application/json", `attachment; filename="lakehouse-rules.json"`, "json"},
		{RulesExportPath + "?catalog=lakehouse&format=json", "application/json", `attachment; filename="lakehouse-rules.json"`, "json"},
		{RulesExportPath + "?catalog=lakehouse&format=yaml", "application/yaml", `attachment; filename="lakehouse-rules.yaml"`, "yaml"},
		{RulesExportPath + "?catalog=" + `a%22%3B%20filename%3Devil.sh` + "&format=yaml", "application/yaml",
			`attachment; filename="rules.yaml"; filename*=UTF-8''a%22%3B%20filename%3Devil.sh-rules.yaml`, "yaml"},
	}
	for _, tc := range tests {
		t.Run(tc.target, func(t *testing.T) {
			svc := &fakeRules{data: []byte("the document")}
			rec := serveRules(t, svc, discard(), authed(http.MethodGet, tc.target, ""))
			if rec.Code != http.StatusOK || rec.Body.String() != "the document" {
				t.Fatalf("response = %d %s", rec.Code, rec.Body)
			}
			h := rec.Header()
			if h.Get("Content-Type") != tc.wantType || h.Get("Content-Disposition") != tc.wantDisposition || h.Get("Cache-Control") != "no-store" {
				t.Fatalf("headers = %v", h)
			}
			if len(svc.calls) != 1 || !strings.HasSuffix(svc.calls[0], " "+tc.wantFormat) {
				t.Fatalf("calls = %q", svc.calls)
			}
		})
	}
}

func TestAttachment(t *testing.T) {
	tests := map[string]string{
		"lakehouse-rules.json":  `attachment; filename="lakehouse-rules.json"`,
		"Sales_EU.2-rules.yaml": `attachment; filename="Sales_EU.2-rules.yaml"`,
		"körsbär-rules.json":    `attachment; filename="rules.json"; filename*=UTF-8''k%C3%B6rsb%C3%A4r-rules.json`,
		"a b\r\n-rules.json":    `attachment; filename="rules.json"; filename*=UTF-8''a%20b%0D%0A-rules.json`,
		"a!#$&+^`|~-rules.json": "attachment; filename=\"rules.json\"; filename*=UTF-8''a!#$&+^`|~-rules.json",
		"a\\'%-rules.json":      `attachment; filename="rules.json"; filename*=UTF-8''a%5C%27%25-rules.json`,
	}
	for name, want := range tests {
		if got := attachment(name); got != want {
			t.Errorf("attachment(%q) = %s, want %s", name, got, want)
		}
	}
}

func TestRulesHistory(t *testing.T) {
	at := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	prev := storedRule
	prev.Version, prev.UpdatedAt, prev.UpdatedBy = 0, time.Time{}, ""
	page := ruleapp.HistoryPage{Changes: []ruleapp.Change{
		{Seq: 9, RuleID: "r1", Namespace: []string{"sales", "eu"}, Table: "orders", Action: "delete", Actor: ruleapp.Actor{Subject: "sub-a", Name: "alice"}, At: at, Previous: &prev},
	}, NextBefore: 9}
	svc := &fakeRules{page: page}
	rec := serveRules(t, svc, discard(), authed(http.MethodGet, RulesHistoryPath+"?catalog=lakehouse&namespace=sales%1Feu&table=orders&rule_id=r1&before=10&limit=1", ""))
	want := `{"changes":[{"seq":9,"rule_id":"r1","namespace":["sales","eu"],"table":"orders","action":"delete","actor":{"subject":"sub-a","name":"alice"},` +
		`"at":"2026-12-06T10:00:00Z","previous":{"id":"0b5d6c1e-0000-4000-8000-000000000001","namespace":["sales","eu"],"table":"orders","kind":"row_filter",` +
		`"all_readers":true,"groups":null,"filter":"region = 'eu'","label":"portable"},"new":null}],"next_before":9}`
	assertResponse(t, rec, http.StatusOK, want)
	if strings.Join(svc.calls, "") != `History `+callerJWT+` lakehouse ["sales" "eu"] orders "r1" 10 1` {
		t.Fatalf("calls = %q", svc.calls)
	}

	svc = &fakeRules{}
	rec = serveRules(t, svc, discard(), authed(http.MethodGet, RulesHistoryPath+"?catalog=lakehouse", ""))
	assertResponse(t, rec, http.StatusOK, `{"changes":[],"next_before":null}`)
	if strings.Join(svc.calls, "") != `History `+callerJWT+` lakehouse <nil> "" 0 0` {
		t.Fatalf("calls = %q", svc.calls)
	}
}

// Every way a request's query can be wrong is refused before the service
// is called.
func TestRulesRefuseABadQuery(t *testing.T) {
	tests := []struct {
		method, target string
	}{
		{http.MethodGet, RulesPath},
		{http.MethodGet, RulesPath + "?catalog=lakehouse&namespace=sales"},
		{http.MethodGet, RulesPath + "?catalog=lakehouse&table=orders"},
		{http.MethodGet, RulesPath + "?catalog=&namespace=sales&table=orders"},
		{http.MethodGet, RulesPath + "?catalog=lakehouse&namespace=sales&table=orders&extra=1"},
		{http.MethodGet, RulesPath + "?catalog=lakehouse&catalog=other&namespace=sales&table=orders"},
		{http.MethodGet, RulesPath + "?catalog=lakehouse&namespace=sales%1F&table=orders"},
		{http.MethodGet, RulesPath + "?catalog=lakehouse&namespace=%1Fsales&table=orders"},
		{http.MethodGet, RulesPath + "?catalog=lakehouse&namespace=sales&table=orders&%zz"},
		{http.MethodGet, RulesPath + "?catalog=lakehouse&namespace=sales&table=orders;x=1"},
		{http.MethodPost, RulesPath + "?catalog=lakehouse&warehouse="},
		{http.MethodPost, RulesPath + "?catalog=lakehouse&id=r1"},
		{http.MethodPost, RulesPath},
		{http.MethodPut, RulesPath + "?catalog=lakehouse"},
		{http.MethodPut, RulesPath + "?catalog=lakehouse&id=r1&version=1"},
		{http.MethodDelete, RulesPath + "?catalog=lakehouse&id=r1"},
		{http.MethodDelete, RulesPath + "?catalog=lakehouse&id=r1&version=0"},
		{http.MethodDelete, RulesPath + "?catalog=lakehouse&id=r1&version=-1"},
		{http.MethodDelete, RulesPath + "?catalog=lakehouse&id=r1&version=x"},
		{http.MethodDelete, RulesPath + "?catalog=lakehouse&id=r1&version=1&version=1"},
		{http.MethodGet, RulesExportPath},
		{http.MethodGet, RulesExportPath + "?catalog=lakehouse&format=toml"},
		{http.MethodGet, RulesExportPath + "?catalog=lakehouse&format=JSON"},
		{http.MethodPost, RulesImportPath},
		{http.MethodPost, RulesImportPath + "?catalog=lakehouse&format=yaml"},
		{http.MethodGet, RulesHistoryPath},
		{http.MethodGet, RulesHistoryPath + "?catalog=lakehouse&namespace=sales"},
		{http.MethodGet, RulesHistoryPath + "?catalog=lakehouse&table=orders"},
		{http.MethodGet, RulesHistoryPath + "?catalog=lakehouse&namespace=a%1F%1Fb&table=orders"},
		{http.MethodGet, RulesHistoryPath + "?catalog=lakehouse&before=0"},
		{http.MethodGet, RulesHistoryPath + "?catalog=lakehouse&before=x"},
		{http.MethodGet, RulesHistoryPath + "?catalog=lakehouse&limit=0"},
		{http.MethodGet, RulesHistoryPath + "?catalog=lakehouse&limit=501"},
		{http.MethodGet, RulesHistoryPath + "?catalog=lakehouse&limit=1.5"},
		{http.MethodGet, RulesHistoryPath + "?catalog=lakehouse&id=r1"},
		{http.MethodGet, RulesStatusPath},
		{http.MethodGet, RulesStatusPath + "?catalog="},
		{http.MethodGet, RulesStatusPath + "?catalog=lakehouse&catalog=other"},
		{http.MethodGet, RulesStatusPath + "?catalog=lakehouse&warehouse=wh1"},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			svc := &fakeRules{}
			req := authed(tc.method, tc.target, filterBody)
			req.contentType = "application/json"
			rec := serveRules(t, svc, discard(), req)
			assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_query"}`)
			if len(svc.calls) != 0 {
				t.Fatalf("the service was called: %q", svc.calls)
			}
		})
	}
	svc := &fakeRules{}
	rec := serveRules(t, svc, discard(), authed(http.MethodGet, RulesHistoryPath+"?catalog=lakehouse&limit=500", ""))
	if rec.Code != http.StatusOK || !strings.HasSuffix(svc.calls[0], " 500") {
		t.Fatalf("limit 500 = %d %q", rec.Code, svc.calls)
	}
}

func TestRulesRefuseABadBody(t *testing.T) {
	versioned := strings.Replace(filterBody, "{", `{"version":3,`, 1)
	tests := []struct {
		name, method, target, body string
		wantStatus                 int
		wantBody                   string
	}{
		{"no body", http.MethodPost, RulesPath + "?catalog=lakehouse", "", http.StatusBadRequest, `{"error":"invalid_body"}`},
		{"not JSON", http.MethodPost, RulesPath + "?catalog=lakehouse", "region = 'eu'", http.StatusBadRequest, `{"error":"invalid_body"}`},
		{"two documents", http.MethodPost, RulesPath + "?catalog=lakehouse", filterBody + filterBody, http.StatusBadRequest, `{"error":"invalid_body"}`},
		{"too large", http.MethodPost, RulesPath + "?catalog=lakehouse", filterBody + strings.Repeat(" ", maxRuleBodyBytes), http.StatusRequestEntityTooLarge, `{"error":"body_too_large"}`},
		{"unknown field", http.MethodPost, RulesPath + "?catalog=lakehouse", strings.Replace(filterBody, "{", `{"owner":"x",`, 1), http.StatusBadRequest, `{"error":"invalid_rule"}`},
		{"repeated key", http.MethodPost, RulesPath + "?catalog=lakehouse", strings.Replace(filterBody, "{", `{"table":"x",`, 1), http.StatusBadRequest, `{"error":"invalid_rule"}`},
		{"bad expression", http.MethodPost, RulesPath + "?catalog=lakehouse", strings.Replace(filterBody, "region = 'eu'", "1; DROP TABLE x", 1), http.StatusBadRequest, `{"error":"invalid_expression"}`},
		{"quantified subquery", http.MethodPost, RulesPath + "?catalog=lakehouse",
			strings.Replace(filterBody, "region = 'eu'", "region IN (SELECT region FROM entitlements WHERE user_email = current_user)", 1), http.StatusBadRequest, unsafeSubqueryBody(7)},
		{"update to a quantified subquery", http.MethodPut, RulesPath + "?catalog=lakehouse&id=r1",
			strings.Replace(versioned, "region = 'eu'", "x = ANY (SELECT x FROM allowed)", 1), http.StatusBadRequest, unsafeSubqueryBody(4)},
		{"unknown mask", http.MethodPost, RulesPath + "?catalog=lakehouse",
			`{"namespace":["sales"],"table":"orders","kind":"column_mask","column":"email","mask":{"standard":"rot13"},"unmasked_for":[]}`, http.StatusBadRequest, `{"error":"unknown_mask"}`},
		{"update without a version", http.MethodPut, RulesPath + "?catalog=lakehouse&id=r1", filterBody, http.StatusBadRequest, `{"error":"invalid_body"}`},
		{"update at version 0", http.MethodPut, RulesPath + "?catalog=lakehouse&id=r1", strings.Replace(filterBody, "{", `{"version":0,`, 1), http.StatusBadRequest, `{"error":"invalid_body"}`},
		{"update at a string version", http.MethodPut, RulesPath + "?catalog=lakehouse&id=r1", strings.Replace(filterBody, "{", `{"version":"3",`, 1), http.StatusBadRequest, `{"error":"invalid_body"}`},
		{"update too large", http.MethodPut, RulesPath + "?catalog=lakehouse&id=r1", versioned + strings.Repeat(" ", maxRuleBodyBytes), http.StatusRequestEntityTooLarge, `{"error":"body_too_large"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := &fakeRules{}
			rec := serveRules(t, svc, discard(), authed(tc.method, tc.target, tc.body))
			assertResponse(t, rec, tc.wantStatus, tc.wantBody)
			if len(svc.calls) != 0 {
				t.Fatalf("the service was called: %q", svc.calls)
			}
		})
	}
}

func TestRulesImportBodyCap(t *testing.T) {
	svc := &fakeRules{}
	body := `{"version":1,"catalog":"lakehouse","rules":[]}` + strings.Repeat(" ", maxImportBodyBytes)
	req := rulesRequest{method: http.MethodPost, target: RulesImportPath + "?catalog=lakehouse", body: body, contentType: "application/json", auth: ruleAuth}
	assertResponse(t, serveRules(t, svc, discard(), req), http.StatusRequestEntityTooLarge, `{"error":"body_too_large"}`)
	if len(svc.calls) != 0 {
		t.Fatal("the service was called")
	}
	req.body = body[:maxImportBodyBytes]
	if rec := serveRules(t, svc, discard(), req); rec.Code != http.StatusOK {
		t.Fatalf("an import of exactly the cap = %d", rec.Code)
	}
}

// failingBody fails every read, as a client that disconnects does.
type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestRulesUnreadableBody(t *testing.T) {
	svc := &fakeRules{}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, RulesPath+"?catalog=lakehouse", failingBody{})
	r.Header.Set("Authorization", ruleAuth[0])
	rec := httptest.NewRecorder()
	NewRulesHandler(svc, discard()).ServeHTTP(rec, r)
	assertResponse(t, rec, http.StatusBadRequest, `{"error":"invalid_body"}`)
}

func TestRulesAuthentication(t *testing.T) {
	targets := []rulesRequest{
		{method: http.MethodGet, target: RulesPath + "?catalog=lakehouse&namespace=sales&table=orders"},
		{method: http.MethodPost, target: RulesPath + "?catalog=lakehouse", body: filterBody},
		{method: http.MethodPut, target: RulesPath + "?catalog=lakehouse&id=r1", body: filterBody},
		{method: http.MethodDelete, target: RulesPath + "?catalog=lakehouse&id=r1&version=1"},
		{method: http.MethodGet, target: RulesExportPath + "?catalog=lakehouse"},
		{method: http.MethodPost, target: RulesImportPath + "?catalog=lakehouse", body: "{}", contentType: "application/json"},
		{method: http.MethodGet, target: RulesHistoryPath + "?catalog=lakehouse"},
		{method: http.MethodGet, target: RulesStatusPath + "?catalog=lakehouse"},
	}
	for _, auth := range [][]string{nil, {"DPoP " + callerJWT}, {"Bearer " + callerJWT, "Bearer " + callerJWT}, {"Bearer "}} {
		for _, req := range targets {
			t.Run(fmt.Sprintf("%s %s %d", req.method, req.target, len(auth)), func(t *testing.T) {
				svc := &fakeRules{}
				req.auth = auth
				assertResponse(t, serveRules(t, svc, discard(), req), http.StatusUnauthorized, `{"error":"unauthorized"}`)
				if len(svc.calls) != 0 {
					t.Fatal("the service was called")
				}
			})
		}
	}
}

// Each error of the use case answers its status and code; only what may
// go back to the caller goes in the detail, and only unavailability is
// logged, never with the token.
func TestRulesErrorMapping(t *testing.T) {
	trino := &ruleapp.ExpressionRejectedError{Message: "line 1:8: Column 'nosuch' cannot be resolved"}
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantBody   string
		logged     bool
	}{
		{"invalid token", fmt.Errorf("%w: expired", ruleapp.ErrInvalidToken), 401, `{"error":"unauthorized"}`, false},
		{"forbidden", ruleapp.ErrForbidden, 403, `{"error":"forbidden"}`, false},
		{"not found", ruleapp.ErrRuleNotFound, 404, `{"error":"rule_not_found"}`, false},
		{"version conflict", ruleapp.ErrVersionConflict, 409, `{"error":"version_conflict"}`, false},
		{"duplicate mask", ruleapp.ErrDuplicateMask, 409, `{"error":"duplicate_mask"}`, false},
		{"duplicate mask in a document", &ruleapp.IndexError{Index: 2, Err: &rules.Error{Code: rules.CodeDuplicateMask, Detail: "rules[2] and rules[5] mask the same column"}},
			409, `{"error":"duplicate_mask","detail":"rules[2]"}`, false},
		{"catalog mismatch", ruleapp.ErrCatalogMismatch, 400, `{"error":"catalog_mismatch"}`, false},
		{"too many rules", ruleapp.ErrTooManyRules, 400, `{"error":"too_many_rules"}`, false},
		{"invalid rule", &rules.Error{Code: rules.CodeInvalidRule, Detail: `unknown field "secret"`}, 400, `{"error":"invalid_rule"}`, false},
		{"invalid expression", &rules.Error{Code: rules.CodeInvalidExpression, Detail: "x"}, 400, `{"error":"invalid_expression"}`, false},
		{"unknown mask", &rules.Error{Code: rules.CodeUnknownMask, Detail: "x"}, 400, `{"error":"unknown_mask"}`, false},
		{"unsafe subquery", &rules.Error{Code: rules.CodeUnsafeSubquery, Detail: "x"}, 400, `{"error":"unsafe_subquery","detail":"x"}`, false},
		{"unsafe subquery in an import", &ruleapp.IndexError{Index: 1, Err: &rules.Error{Code: rules.CodeUnsafeSubquery, Detail: "rules[1]: filter: x"}}, 400,
			`{"error":"unsafe_subquery","detail":"rules[1]: filter: x"}`, false},
		{"unknown column", &rules.Error{Code: rules.CodeUnknownColumn, Detail: "x"}, 422, `{"error":"unknown_column"}`, false},
		{"portable type mismatch", &rules.Error{Code: rules.CodeTypeMismatch, Detail: "x"}, 422, `{"error":"type_mismatch"}`, false},
		{"a code from a newer model", &rules.Error{Code: "new_code", Detail: "x"}, 400, `{"error":"new_code"}`, false},
		{"table not found", fmt.Errorf("x: %w", ruleapp.ErrTableNotFound), 422, `{"error":"table_not_found"}`, false},
		{"table forbidden", ruleapp.ErrTableForbidden, 422, `{"error":"table_forbidden"}`, false},
		{"type mismatch", &ruleapp.TypeMismatchError{Expected: "boolean", Actual: "bigint"}, 422, `{"error":"type_mismatch","detail":"expected boolean, got bigint"}`, false},
		{"unknown group", &ruleapp.UnknownGroupError{Field: "unmasked_for", Index: 1}, 422, `{"error":"unknown_group","detail":"unmasked_for[1]"}`, false},
		{"warehouse required", ruleapp.ErrWarehouseRequired, 422, `{"error":"warehouse_required"}`, false},
		{"warehouse unavailable", ruleapp.ErrWarehouseUnavailable, 422, `{"error":"warehouse_unavailable"}`, false},
		{"catalog not queryable", ruleapp.ErrCatalogNotQueryable, 422, `{"error":"catalog_not_queryable"}`, false},
		{"dry run refused", ruleapp.ErrDryRunRefused, 422, `{"error":"dry_run_refused"}`, false},
		{"expression rejected", fmt.Errorf("rules: dry run: %w", trino), 422, `{"error":"expression_rejected","detail":"line 1:8: Column 'nosuch' cannot be resolved"}`, false},
		{"expression rejected in an import", &ruleapp.IndexError{Index: 3, Err: trino}, 422,
			`{"error":"expression_rejected","detail":"rules[3]: line 1:8: Column 'nosuch' cannot be resolved"}`, false},
		{"type mismatch in an import", &ruleapp.IndexError{Index: 0, Err: &ruleapp.TypeMismatchError{Expected: "varchar", Actual: "integer"}}, 422,
			`{"error":"type_mismatch","detail":"rules[0]: expected varchar, got integer"}`, false},
		{"invalid rule in an import", &ruleapp.IndexError{Index: 12, Err: &rules.Error{Code: rules.CodeInvalidRule, Detail: `rules[12]: unknown field "secret"`}}, 400,
			`{"error":"invalid_rule","detail":"rules[12]"}`, false},
		{"store down", errors.New("rulestore: list: connection refused"), 503, `{"error":"rules_unavailable"}`, true},
		{"catalog down in an import", &ruleapp.IndexError{Index: 4, Err: errors.New("polaris: HTTP 500")}, 503, `{"error":"rules_unavailable"}`, true},
		{"import timed out", ruleapp.ErrImportTimeout, 504, `{"error":"import_timeout"}`, false},
		{"network policy not enforced", fmt.Errorf("x: %w", ruleapp.ErrNetworkPolicyNotEnforced), 409,
			`{"error":"network_policy_not_enforced","detail":"This cluster does not enforce the network policies that access rules depend on, ` +
				`so rules cannot be created until it does. An operator must install a network plugin that enforces NetworkPolicy."}`, false},
		{"gate closed: spark on", &ruleapp.UnavailableError{Code: ruleapp.CodeSparkEnabled, Detail: "Switch Spark off."}, 409,
			`{"error":"spark_enabled","detail":"Switch Spark off."}`, false},
		{"gate closed: principal present", &ruleapp.UnavailableError{Code: ruleapp.CodeSparkPrincipalPresent, Detail: "Re-apply the module."}, 409,
			`{"error":"spark_principal_present","detail":"Re-apply the module."}`, false},
		{"gate closed: check failed, wrapped", fmt.Errorf("rules: %w", &ruleapp.UnavailableError{Code: ruleapp.CodeSparkCheckFailed, Detail: "Try again."}), 409,
			`{"error":"spark_check_failed","detail":"Try again."}`, false},
		{"gate failing rather than closed", errors.New("rules: check whether rules may be written: boom"), 503, `{"error":"rules_unavailable"}`, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logs, nil))
			rec := serveRules(t, &fakeRules{err: tc.err}, log, authed(http.MethodGet, RulesPath+"?catalog=lakehouse&namespace=sales&table=orders", ""))
			assertResponse(t, rec, tc.wantStatus, tc.wantBody)
			if logged := logs.Len() > 0; logged != tc.logged {
				t.Fatalf("logged = %v, want %v: %s", logged, tc.logged, logs.String())
			}
			for _, leak := range []string{callerJWT, "nosuch", "secret"} {
				if strings.Contains(logs.String(), leak) {
					t.Fatalf("log carries %q: %s", leak, logs.String())
				}
			}
		})
	}
}

// Every endpoint answers its service's errors the same way.
func TestRulesEveryEndpointMapsErrors(t *testing.T) {
	for _, req := range []rulesRequest{
		authed(http.MethodPost, RulesPath+"?catalog=lakehouse", filterBody),
		authed(http.MethodPut, RulesPath+"?catalog=lakehouse&id=r1", strings.Replace(filterBody, "{", `{"version":3,`, 1)),
		authed(http.MethodDelete, RulesPath+"?catalog=lakehouse&id=r1&version=1", ""),
		authed(http.MethodGet, RulesExportPath+"?catalog=lakehouse", ""),
		{method: http.MethodPost, target: RulesImportPath + "?catalog=lakehouse", body: "{}", contentType: "application/json", auth: ruleAuth},
		authed(http.MethodGet, RulesHistoryPath+"?catalog=lakehouse", ""),
		authed(http.MethodGet, RulesStatusPath+"?catalog=lakehouse", ""),
	} {
		t.Run(req.method+" "+req.target, func(t *testing.T) {
			rec := serveRules(t, &fakeRules{err: ruleapp.ErrForbidden}, discard(), req)
			assertResponse(t, rec, http.StatusForbidden, `{"error":"forbidden"}`)
		})
	}
}

func TestRulesMethodsAndPaths(t *testing.T) {
	tests := []struct {
		method, path string
		want         int
	}{
		{http.MethodPatch, RulesPath, http.StatusMethodNotAllowed},
		{http.MethodPost, RulesExportPath, http.StatusMethodNotAllowed},
		{http.MethodPut, RulesImportPath, http.StatusMethodNotAllowed},
		{http.MethodGet, RulesImportPath, http.StatusMethodNotAllowed},
		{http.MethodDelete, RulesHistoryPath, http.StatusMethodNotAllowed},
		{http.MethodPost, RulesStatusPath, http.StatusMethodNotAllowed},
		{http.MethodPut, RulesStatusPath, http.StatusMethodNotAllowed},
		{http.MethodGet, RulesStatusPath + "/", http.StatusNotFound},
		{http.MethodGet, RulesPath + "/", http.StatusNotFound},
		{http.MethodGet, RulesPath + "/r1", http.StatusNotFound},
		{http.MethodGet, RulesExportPath + "/json", http.StatusNotFound},
		{http.MethodGet, "/api/allodium/v1/rule", http.StatusNotFound},
		{http.MethodGet, GroupsPath, http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			svc := &fakeRules{}
			if rec := serveRules(t, svc, discard(), authed(tc.method, tc.path+"?catalog=lakehouse", "")); rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			if len(svc.calls) != 0 {
				t.Fatal("the service was called")
			}
		})
	}
}

type fakeIdentity struct {
	err error
}

func (f fakeIdentity) Identity(context.Context, string) (string, string, error) {
	return "sub", "name", f.err
}

func TestRuleIdentity(t *testing.T) {
	sub, name, err := RuleIdentity(fakeIdentity{}).Identity(t.Context(), "t")
	if err != nil || sub != "sub" || name != "name" {
		t.Fatalf("Identity = %q, %q, %v", sub, name, err)
	}
	_, _, err = RuleIdentity(fakeIdentity{err: fmt.Errorf("%w: expired", ErrInvalidToken)}).Identity(t.Context(), "t")
	if !errors.Is(err, ruleapp.ErrInvalidToken) {
		t.Fatalf("err = %v, want ruleapp.ErrInvalidToken", err)
	}
	down := errors.New("jwks: HTTP 503")
	_, _, err = RuleIdentity(fakeIdentity{err: down}).Identity(t.Context(), "t")
	if !errors.Is(err, down) || errors.Is(err, ruleapp.ErrInvalidToken) {
		t.Fatalf("err = %v, want the key set failure", err)
	}
	var _ TokenIdentity = (*Verifier)(nil)
}

// The agent renders the rules routes onto the catalog host, and the gateway
// forwards only those exact paths here, so the two must agree.
// The verifier refuses every catalog-host write not on its allowlist, so a
// renamed rules path that the allowlist does not follow would refuse every
// rule write.
func TestRulesWritesAreOnTheCatalogWriteAllowlist(t *testing.T) {
	for _, w := range []struct{ method, path string }{
		{http.MethodPost, RulesPath}, {http.MethodPut, RulesPath}, {http.MethodDelete, RulesPath},
		{http.MethodPost, RulesImportPath},
	} {
		req := domain.Request{Method: w.method, Host: "catalog.dp.example.com", Path: w.path + "?catalog=c",
			ContentType: "application/json", Body: []byte("{}")}
		if err := domain.CheckCatalogWrite(req); err != nil {
			t.Errorf("%s %s refused by the catalog write guard: %v", w.method, w.path, err)
		}
	}
}

func TestRulesPathsMatchTheRouteRenderer(t *testing.T) {
	for _, p := range []struct{ handler, route string }{
		{RulesPath, gateway.GatewayRulesPath},
		{RulesExportPath, gateway.GatewayRulesExportPath},
		{RulesImportPath, gateway.GatewayRulesImportPath},
		{RulesHistoryPath, gateway.GatewayRulesHistoryPath},
		{RulesStatusPath, gateway.GatewayRulesStatusPath},
	} {
		if p.handler != p.route {
			t.Errorf("handler serves %q, route renderer routes %q", p.handler, p.route)
		}
	}
}

// unsafeSubqueryBody is the 400 body for a filter whose quantified subquery
// starts at offset: the rewrite advice, with no part of the expression.
func unsafeSubqueryBody(offset int) string {
	detail := fmt.Sprintf("filter: a quantified subquery (IN, ANY, SOME or ALL over a subquery) at offset %d "+
		"is planned as a semi-join, which lets a reader's own failing expressions run on rows the filter hides; "+
		"write it as a correlated EXISTS, such as EXISTS (SELECT 1 FROM entitlements e WHERE e.region = <table>.region "+
		"AND e.user_email = current_user)", offset)
	b, _ := json.Marshal(ruleErrorJSON{Error: "unsafe_subquery", Detail: detail})
	return string(b)
}
