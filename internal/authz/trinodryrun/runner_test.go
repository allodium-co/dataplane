package trinodryrun

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
)

const (
	testToken = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJl" //nolint:gosec // a made-up token for a fake coordinator
	// coordinator is where the template puts warehouse wh-abc12345 in
	// namespace compute.
	coordinator = "trino-wh-abc12.compute.svc.cluster.local:8080"
)

// fakeTrino plays a coordinator. Every connection the runner opens is dialed
// to it, whatever the address, and the address asked for is recorded, so a
// test sees both where the runner meant to go and what it sent.
type fakeTrino struct {
	srv    *httptest.Server
	handle http.HandlerFunc

	mu     sync.Mutex
	reqs   []recorded
	dialed []string
}

type recorded struct {
	method, uri, body string
	header            http.Header
}

func newFakeTrino(t *testing.T, handle http.HandlerFunc) *fakeTrino {
	t.Helper()
	f := &fakeTrino{handle: handle}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.reqs = append(f.reqs, recorded{method: r.Method, uri: r.RequestURI, body: string(body), header: r.Header.Clone()})
		f.mu.Unlock()
		f.handle(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// client dials every address to the fake.
func (f *fakeTrino) client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			f.mu.Lock()
			f.dialed = append(f.dialed, addr)
			f.mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, f.srv.Listener.Addr().String())
		},
	}}
}

func (f *fakeTrino) runner(t *testing.T, mod ...func(*Config)) *Runner {
	t.Helper()
	cfg := Config{Namespace: "compute", Catalog: "sales", HTTPClient: f.client()}
	for _, m := range mod {
		m(&cfg)
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (f *fakeTrino) requests() []recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recorded(nil), f.reqs...)
}

func (f *fakeTrino) dials() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.dialed...)
}

// pages answers the statement and each poll with the next of bodies, and
// a DELETE with 204. "NEXT" in a body becomes a nextUri on the
// coordinator, the host every request is sent to.
func pages(bodies ...string) http.HandlerFunc {
	var mu sync.Mutex
	n := 0
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		mu.Lock()
		i := n
		n++
		mu.Unlock()
		if i >= len(bodies) {
			http.Error(w, "no such page", http.StatusGone)
			return
		}
		next := "http://" + coordinator + "/v1/statement/executing/q1/slug/" + strconv.Itoa(i+1)
		_, _ = io.WriteString(w, strings.ReplaceAll(bodies[i], "NEXT", next))
	}
}

const describeColumns = `[{"name":"Column Name","type":"varchar"},{"name":"Catalog","type":"varchar"},` +
	`{"name":"Schema","type":"varchar"},{"name":"Table","type":"varchar"},{"name":"Type","type":"varchar"},` +
	`{"name":"Type Size","type":"bigint"},{"name":"Aliased","type":"boolean"}]`

func describeRow(trinoType string) string {
	t, _ := json.Marshal(trinoType)
	return `[["_col0","","","",` + string(t) + `,1,false]]`
}

// finished is a one-page answer: the query done, its output typed trinoType.
func finished(trinoType string) string {
	return `{"id":"q1","columns":` + describeColumns + `,"data":` + describeRow(trinoType) + `,"stats":{"state":"FINISHED"}}`
}

func dryRunRequest() ruleapp.DryRunRequest {
	return ruleapp.DryRunRequest{
		Warehouse: "wh-abc12345", Catalog: "sales", Namespace: []string{"crm"}, Table: "orders",
		Expression: "region = 'EU'", Bearer: testToken,
	}
}

func TestDryRunSendsTheStatement(t *testing.T) {
	f := newFakeTrino(t, pages(finished("boolean")))
	req := dryRunRequest()
	req.Namespace = []string{"crm", `ra"w`}
	req.Table = `or"ders`
	req.Expression = `"Region" = 'EU' AND amount IN (SELECT a FROM entitlements)`

	got, err := f.runner(t).DryRun(t.Context(), req)
	if err != nil || got != "boolean" {
		t.Fatalf("DryRun = %q, %v; want boolean", got, err)
	}
	if d := f.dials(); len(d) != 1 || d[0] != coordinator {
		t.Fatalf("dialed %v, want [%s]", d, coordinator)
	}
	reqs := f.requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	r := reqs[0]
	if r.method != http.MethodPost || r.uri != "/v1/statement" || r.body != "DESCRIBE OUTPUT allodium_rule_check" {
		t.Fatalf("request = %s %s %q", r.method, r.uri, r.body)
	}
	want := map[string]string{
		"Authorization":            "Bearer " + testToken,
		"X-Trino-Extra-Credential": "token=" + testToken,
		"X-Forwarded-Proto":        "https",
		"X-Trino-Catalog":          "lakehouse",
		"X-Trino-Schema":           `crm.ra"w`,
		"X-Trino-Source":           "allodium-rule-check",
	}
	for k, v := range want {
		if got := r.header.Values(k); len(got) != 1 || got[0] != v {
			t.Errorf("%s = %q, want [%q]", k, got, v)
		}
	}
	for _, k := range []string{"X-Trino-User", "X-Trino-Original-User", "X-Trino-Role", "X-Trino-Session"} {
		if v, ok := r.header[k]; ok {
			t.Errorf("%s = %q, want it absent", k, v)
		}
	}
	name, encoded, _ := strings.Cut(r.header.Get("X-Trino-Prepared-Statement"), "=")
	sql, err := url.QueryUnescape(encoded)
	if err != nil {
		t.Fatal(err)
	}
	wantSQL := `SELECT ("Region" = 'EU' AND amount IN (SELECT a FROM entitlements)) FROM "lakehouse"."crm.ra""w"."or""ders" WHERE false`
	if name != "allodium_rule_check" || sql != wantSQL {
		t.Fatalf("prepared statement %s =\n%s\nwant allodium_rule_check =\n%s", name, sql, wantSQL)
	}
	if strings.Contains(encoded, ",") {
		t.Errorf("the encoded statement %q holds a comma, which Trino splits the header on", encoded)
	}
}

func TestDryRunConfiguredPortAndCatalog(t *testing.T) {
	f := newFakeTrino(t, pages(finished("varchar")))
	r := f.runner(t, func(c *Config) { c.Port = 9090; c.TrinoCatalog = "lake_2" })
	if got, err := r.DryRun(t.Context(), dryRunRequest()); err != nil || got != "varchar" {
		t.Fatalf("DryRun = %q, %v; want varchar", got, err)
	}
	if d := f.dials(); d[0] != "trino-wh-abc12.compute.svc.cluster.local:9090" {
		t.Fatalf("dialed %v", d)
	}
	h := f.requests()[0].header
	if h.Get("X-Trino-Catalog") != "lake_2" || !strings.Contains(h.Get("X-Trino-Prepared-Statement"), url.QueryEscape(`"lake_2"`)) {
		t.Fatalf("catalog headers = %q, %q", h.Get("X-Trino-Catalog"), h.Get("X-Trino-Prepared-Statement"))
	}
}

func TestDryRunFollowsNextURI(t *testing.T) {
	f := newFakeTrino(t, pages(
		`{"id":"q1","nextUri":"NEXT","stats":{"state":"QUEUED"}}`,
		`{"id":"q1","nextUri":"NEXT","columns":`+describeColumns+`,"stats":{"state":"RUNNING"}}`,
		`{"id":"q1","nextUri":"NEXT","columns":`+describeColumns+`,"data":`+describeRow("decimal(10,2)")+`}`,
		`{"id":"q1","columns":`+describeColumns+`,"stats":{"state":"FINISHED"}}`,
	))
	got, err := f.runner(t).DryRun(t.Context(), dryRunRequest())
	if err != nil || got != "decimal(10,2)" {
		t.Fatalf("DryRun = %q, %v; want decimal(10,2)", got, err)
	}
	reqs := f.requests()
	if len(reqs) != 4 {
		t.Fatalf("requests = %d, want 4", len(reqs))
	}
	for i, r := range reqs[1:] {
		if want := "/v1/statement/executing/q1/slug/" + strconv.Itoa(i+1); r.method != http.MethodGet || r.uri != want {
			t.Errorf("poll %d = %s %s, want GET %s", i, r.method, r.uri, want)
		}
		if r.header.Get("Authorization") != "Bearer "+testToken || r.header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("poll %d headers = %v", i, r.header)
		}
		if r.header.Get("X-Trino-User") != "" {
			t.Errorf("poll %d sent X-Trino-User", i)
		}
	}
	for _, d := range f.dials() {
		if d != coordinator {
			t.Errorf("dialed %s", d)
		}
	}
}

func TestDryRunPicksTheTypeColumnByName(t *testing.T) {
	cols := `[{"name":"Type"},{"name":"Column Name"},{"name":"Aliased"}]`
	f := newFakeTrino(t, pages(`{"columns":`+cols+`,"data":[["varchar(3)","_col0",false]]}`))
	got, err := f.runner(t).DryRun(t.Context(), dryRunRequest())
	if err != nil || got != "varchar(3)" {
		t.Fatalf("DryRun = %q, %v; want varchar(3)", got, err)
	}
}

// The coordinator writes nextUri from X-Forwarded-Proto, so it names https
// while it listens on plain HTTP; it may also leave the port out. Either is
// followed on the coordinator's own origin.
func TestDryRunFollowsNextURIOnItsOwnOrigin(t *testing.T) {
	for name, next := range map[string]string{
		"https":   "https://" + coordinator + "/v1/statement/executing/q1/s/1?x=1",
		"no port": "https://trino-wh-abc12.compute.svc.cluster.local/v1/statement/executing/q1/s/1?x=1",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTrino(t, pages(`{"nextUri":"`+next+`"}`, finished("boolean")))
			if _, err := f.runner(t).DryRun(t.Context(), dryRunRequest()); err != nil {
				t.Fatal(err)
			}
			reqs := f.requests()
			if len(reqs) != 2 || reqs[1].uri != "/v1/statement/executing/q1/s/1?x=1" {
				t.Fatalf("requests = %+v", reqs)
			}
			for _, d := range f.dials() {
				if d != coordinator {
					t.Errorf("dialed %s, want only %s", d, coordinator)
				}
			}
		})
	}
}

func TestDryRunRefusesANextURIOffTheCoordinator(t *testing.T) {
	for name, next := range map[string]string{
		"other host":     "http://attacker.example:8080/v1/statement/executing/q1/s/1",
		"sibling":        "http://trino-wh-zzz99.compute.svc.cluster.local:8080/v1/statement/executing/q1/s/1",
		"other port":     "http://" + strings.Replace(coordinator, ":8080", ":9999", 1) + "/v1/statement/executing/q1/s/1",
		"user info":      "http://user:pw@" + coordinator + "/v1/statement/executing/q1/s/1",
		"other scheme":   "ftp://" + coordinator + "/v1/statement/executing/q1/s/1",
		"other path":     "http://" + coordinator + "/v1/node",
		"dot segments":   "http://" + coordinator + "/v1/statement/../node",
		"relative":       "/v1/statement/executing/q1/s/1",
		"fragment":       "http://" + coordinator + "/v1/statement/executing/q1/s/1#x",
		"does not parse": "http://[::1",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTrino(t, pages(`{"nextUri":`+jsonString(next)+`}`, finished("boolean")))
			_, err := f.runner(t).DryRun(t.Context(), dryRunRequest())
			if err == nil || isSentinel(err) {
				t.Fatalf("err = %v, want a plain error", err)
			}
			if reqs := f.requests(); len(reqs) != 1 {
				t.Fatalf("requests = %+v, want only the statement: the token must not follow the nextUri", reqs)
			}
			if d := f.dials(); len(d) != 1 || d[0] != coordinator {
				t.Fatalf("dialed %v, want only %s", d, coordinator)
			}
		})
	}
}

func TestDryRunFollowsNoRedirect(t *testing.T) {
	f := newFakeTrino(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://attacker.example/v1/statement", http.StatusTemporaryRedirect)
	})
	_, err := f.runner(t).DryRun(t.Context(), dryRunRequest())
	if err == nil || isSentinel(err) || !strings.Contains(err.Error(), "307") {
		t.Fatalf("err = %v, want a plain error naming the redirect", err)
	}
	if len(f.requests()) != 1 || len(f.dials()) != 1 {
		t.Fatalf("requests %d, dials %v: a redirect was followed", len(f.requests()), f.dials())
	}
}

func TestDryRunStatusMapping(t *testing.T) {
	tests := []struct {
		code        int
		unavailable bool
	}{
		{code: 401, unavailable: true},
		{code: 502, unavailable: true},
		{code: 503, unavailable: true},
		{code: 504, unavailable: true},
		{code: 404},
		{code: 431},
		{code: 500},
		{code: 302},
	}
	for _, tc := range tests {
		t.Run(http.StatusText(tc.code), func(t *testing.T) {
			f := newFakeTrino(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, "trino says "+testToken)
			})
			_, err := f.runner(t).DryRun(t.Context(), dryRunRequest())
			if got := errors.Is(err, ruleapp.ErrWarehouseUnavailable); err == nil || got != tc.unavailable {
				t.Fatalf("err = %v, want unavailable=%v", err, tc.unavailable)
			}
			assertNoLeak(t, err)
		})
	}
}

// Trino parses the prepared statement header before accepting the
// statement, so a syntax error in the expression is a plain-text 400 to the
// POST, not a query error.
func TestDryRunHeaderParseErrorIsARejection(t *testing.T) {
	const parse = "Invalid X-Trino-Prepared-Statement header: line 1:19: mismatched input 'FROM'. Expecting: <expression>"
	tests := []struct{ name, body, want string }{
		{"parse error", parse + "\n", parse},
		{"empty body", "", "Trino could not parse the expression"},
		{"body quoting the token", "bad header " + testToken, "Trino could not parse the expression"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTrino(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, tc.body)
			})
			_, err := f.runner(t).DryRun(t.Context(), dryRunRequest())
			var rej *ruleapp.ExpressionRejectedError
			if !errors.As(err, &rej) || rej.Message != tc.want {
				t.Fatalf("err = %v, want ExpressionRejectedError %q", err, tc.want)
			}
			if strings.Contains(rej.Message, testToken) {
				t.Fatal("the rejection quotes the token")
			}
		})
	}
}

// A 400 to a nextUri poll is the coordinator's problem, not the
// expression's.
func TestDryRunBadRequestOnAPollIsNoRejection(t *testing.T) {
	n := 0
	f := newFakeTrino(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		if n == 1 {
			_, _ = io.WriteString(w, `{"id":"q1","nextUri":"http://`+coordinator+`/v1/statement/executing/q1/slug/1"}`)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	})
	_, err := f.runner(t).DryRun(t.Context(), dryRunRequest())
	var rej *ruleapp.ExpressionRejectedError
	if err == nil || errors.As(err, &rej) {
		t.Fatalf("err = %v, want a plain error", err)
	}
}

func TestDryRunUnreachable(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closedAddr := closed.Listener.Addr().String()
	closed.Close()
	for name, noSuchHost := range map[string]bool{"refused": false, "no such host": true} {
		t.Run(name, func(t *testing.T) {
			dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
				if noSuchHost {
					return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}}
				}
				var d net.Dialer
				return d.DialContext(ctx, network, closedAddr)
			}
			r, err := New(Config{Namespace: "compute", Catalog: "sales", HTTPClient: &http.Client{Transport: &http.Transport{DialContext: dial}}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = r.DryRun(t.Context(), dryRunRequest())
			if !errors.Is(err, ruleapp.ErrWarehouseUnavailable) {
				t.Fatalf("err = %v, want ErrWarehouseUnavailable", err)
			}
			assertNoLeak(t, err)
		})
	}
}

func TestDryRunQueryErrors(t *testing.T) {
	tests := []struct {
		name, errorName, errorType, message string
		want                                error // ErrExpressionRejected: an *ExpressionRejectedError
	}{
		{name: "access control", errorName: "PERMISSION_DENIED", errorType: "USER_ERROR",
			message: "Access Denied: Cannot select from table crm.entitlements", want: ruleapp.ErrDryRunRefused},
		{name: "catalog refusal", errorName: "ICEBERG_CATALOG_ERROR", errorType: "EXTERNAL",
			message: "Failed to load table: Forbidden: Principal 'u' is not authorized for op LOAD_TABLE_WITH_READ_DELEGATION", want: ruleapp.ErrDryRunRefused},
		{name: "catalog error without refusal text", errorName: "ICEBERG_CATALOG_ERROR", errorType: "EXTERNAL",
			message: "Failed to load table: something else", want: ruleapp.ErrDryRunRefused},
		{name: "refusal text on another external error", errorName: "GENERIC_INTERNAL_ERROR", errorType: "INTERNAL_ERROR",
			message: "NotAuthorizedException: Not authorized: token rejected", want: ruleapp.ErrDryRunRefused},
		{name: "syntax error", errorName: "SYNTAX_ERROR", errorType: "USER_ERROR",
			message: "line 1:20: mismatched input 'FROM'", want: ruleapp.ErrExpressionRejected},
		{name: "column not found", errorName: "COLUMN_NOT_FOUND", errorType: "USER_ERROR",
			message: "line 1:9: Column 'regoin' cannot be resolved", want: ruleapp.ErrExpressionRejected},
		{name: "table not found", errorName: "TABLE_NOT_FOUND", errorType: "USER_ERROR",
			message: "line 1:40: Table 'lakehouse.crm.entitlementz' does not exist", want: ruleapp.ErrExpressionRejected},
		{name: "user error quoting forbidden", errorName: "TYPE_MISMATCH", errorType: "USER_ERROR",
			message: "line 1:9: Cannot apply operator: varchar = integer ('Forbidden')", want: ruleapp.ErrExpressionRejected},
		{name: "internal", errorName: "GENERIC_INTERNAL_ERROR", errorType: "INTERNAL_ERROR",
			message: "NullPointerException", want: ruleapp.ErrWarehouseUnavailable},
		{name: "resources", errorName: "EXCEEDED_GLOBAL_MEMORY_LIMIT", errorType: "INSUFFICIENT_RESOURCES",
			message: "Query exceeded memory", want: ruleapp.ErrWarehouseUnavailable},
		{name: "external", errorName: "HIVE_METASTORE_ERROR", errorType: "EXTERNAL",
			message: "metastore down", want: ruleapp.ErrWarehouseUnavailable},
		{name: "unknown type", errorName: "X", errorType: "SOMETHING_NEW", message: "an unheard-of failure", want: ruleapp.ErrWarehouseUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := json.Marshal(map[string]any{"message": tc.message, "errorCode": 1, "errorName": tc.errorName, "errorType": tc.errorType})
			f := newFakeTrino(t, pages(`{"nextUri":"NEXT"}`, `{"stats":{"state":"FAILED"},"error":`+string(e)+`}`))
			_, err := f.runner(t).DryRun(t.Context(), dryRunRequest())
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want != ruleapp.ErrExpressionRejected {
				assertNoLeak(t, err)
				if strings.Contains(err.Error(), tc.message) {
					t.Errorf("error %q carries Trino's message", err)
				}
				return
			}
			rejected, ok := errors.AsType[*ruleapp.ExpressionRejectedError](err)
			if !ok || rejected.Message != tc.message {
				t.Fatalf("err = %#v, want an ExpressionRejectedError with Trino's message", err)
			}
		})
	}
}

func TestDryRunBoundsTheRejectionMessage(t *testing.T) {
	long := "line 1:1: " + strings.Repeat("é", maxMessageBytes)
	e, _ := json.Marshal(map[string]any{"message": "  " + long + "  ", "errorName": "SYNTAX_ERROR", "errorType": "USER_ERROR"})
	f := newFakeTrino(t, pages(`{"error":`+string(e)+`}`))
	_, err := f.runner(t).DryRun(t.Context(), dryRunRequest())
	rejected, ok := errors.AsType[*ruleapp.ExpressionRejectedError](err)
	if !ok {
		t.Fatalf("err = %v, want an ExpressionRejectedError", err)
	}
	m := rejected.Message
	if len(m) > maxMessageBytes || !utf8.ValidString(m) || !strings.HasPrefix(long, m) || len(m) < maxMessageBytes-1 {
		t.Fatalf("message is %d bytes, valid=%v; want a prefix of at most %d", len(m), utf8.ValidString(m), maxMessageBytes)
	}
}

func TestDryRunTimesOutAndCancels(t *testing.T) {
	f := newFakeTrino(t, nil)
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			_, _ = io.WriteString(w, `{"nextUri":"http://`+coordinator+`/v1/statement/executing/q1/s/1"}`)
		case http.MethodGet:
			<-r.Context().Done() // a coordinator that never answers the poll
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		}
	}
	start := time.Now()
	_, err := f.runner(t, func(c *Config) { c.Timeout = 200 * time.Millisecond }).DryRun(t.Context(), dryRunRequest())
	if !errors.Is(err, ruleapp.ErrWarehouseUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want ErrWarehouseUnavailable for the deadline", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("took %v", elapsed)
	}
	assertCancelled(t, f, "/v1/statement/executing/q1/s/1")
}

func TestDryRunCancelsWhenTheCallerGivesUp(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	f := newFakeTrino(t, nil)
	f.handle = func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			_, _ = io.WriteString(w, `{"nextUri":"http://`+coordinator+`/v1/statement/queued/q1/s/1"}`)
		case http.MethodGet:
			cancel()
			<-r.Context().Done()
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		}
	}
	_, err := f.runner(t).DryRun(ctx, dryRunRequest())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the caller's cancellation", err)
	}
	assertCancelled(t, f, "/v1/statement/queued/q1/s/1")
}

func TestDryRunCancelsOnAnError(t *testing.T) {
	f := newFakeTrino(t, pages(`{"nextUri":"NEXT"}`, `{"nextUri":"NEXT","columns":`+describeColumns+`,"data":[[1],[2]]}`))
	if _, err := f.runner(t).DryRun(t.Context(), dryRunRequest()); err == nil {
		t.Fatal("two rows of output must fail")
	}
	assertCancelled(t, f, "/v1/statement/executing/q1/slug/1")
}

func TestDryRunSendsNoCancelBeforeANextURI(t *testing.T) {
	f := newFakeTrino(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	_, _ = f.runner(t).DryRun(t.Context(), dryRunRequest())
	if reqs := f.requests(); len(reqs) != 1 {
		t.Fatalf("requests = %+v, want only the statement", reqs)
	}
}

func assertCancelled(t *testing.T, f *fakeTrino, uri string) {
	t.Helper()
	reqs := f.requests()
	last := reqs[len(reqs)-1]
	if last.method != http.MethodDelete || last.uri != uri {
		t.Fatalf("last request = %s %s, want DELETE %s", last.method, last.uri, uri)
	}
	if last.header.Get("Authorization") != "Bearer "+testToken {
		t.Fatalf("cancel Authorization = %q", last.header.Get("Authorization"))
	}
}

func TestDryRunMalformedOutput(t *testing.T) {
	tests := map[string]http.HandlerFunc{
		"not json":        pages(`{"columns":`),
		"no rows":         pages(`{"columns":` + describeColumns + `,"data":[]}`),
		"two rows":        pages(`{"columns":` + describeColumns + `,"data":[["a","","","","boolean",1,false],["b","","","","boolean",1,false]]}`),
		"no Type column":  pages(`{"columns":[{"name":"Column Name"}],"data":[["_col0"]]}`),
		"short row":       pages(`{"columns":` + describeColumns + `,"data":[["_col0"]]}`),
		"Type not a name": pages(`{"columns":[{"name":"Type"}],"data":[[7]]}`),
		"empty Type":      pages(`{"columns":[{"name":"Type"}],"data":[[""]]}`),
		"page too large":  pages(`{"pad":"` + strings.Repeat("x", maxPageBytes) + `"}`),
	}
	for name, h := range tests {
		t.Run(name, func(t *testing.T) {
			f := newFakeTrino(t, h)
			got, err := f.runner(t).DryRun(t.Context(), dryRunRequest())
			if err == nil || isSentinel(err) {
				t.Fatalf("DryRun = %q, %v; want a plain error", got, err)
			}
			assertNoLeak(t, err)
		})
	}
}

func TestDryRunRefusesWithoutACall(t *testing.T) {
	tests := []struct {
		name string
		mod  func(*ruleapp.DryRunRequest)
		want error // nil: a plain error
	}{
		{"empty warehouse", func(r *ruleapp.DryRunRequest) { r.Warehouse = "" }, ruleapp.ErrWarehouseUnavailable},
		{"upper case", func(r *ruleapp.DryRunRequest) { r.Warehouse = "WH-1" }, ruleapp.ErrWarehouseUnavailable},
		{"underscore", func(r *ruleapp.DryRunRequest) { r.Warehouse = "wh_1" }, ruleapp.ErrWarehouseUnavailable},
		{"dot", func(r *ruleapp.DryRunRequest) { r.Warehouse = "wh.attacker.example" }, ruleapp.ErrWarehouseUnavailable},
		{"port", func(r *ruleapp.DryRunRequest) { r.Warehouse = "wh:80" }, ruleapp.ErrWarehouseUnavailable},
		{"path", func(r *ruleapp.DryRunRequest) { r.Warehouse = "wh/../x" }, ruleapp.ErrWarehouseUnavailable},
		{"leading hyphen", func(r *ruleapp.DryRunRequest) { r.Warehouse = "-wh" }, ruleapp.ErrWarehouseUnavailable},
		{"trailing hyphen", func(r *ruleapp.DryRunRequest) { r.Warehouse = "wh-" }, ruleapp.ErrWarehouseUnavailable},
		{"too long", func(r *ruleapp.DryRunRequest) { r.Warehouse = strings.Repeat("a", 64) }, ruleapp.ErrWarehouseUnavailable},
		{"other catalog", func(r *ruleapp.DryRunRequest) { r.Catalog = "marketing" }, ruleapp.ErrCatalogNotQueryable},
		{"breaks out", func(r *ruleapp.DryRunRequest) {
			r.Expression = "true) FROM t WHERE false UNION ALL SELECT (false"
		}, ruleapp.ErrExpressionRejected},
		{"two statements", func(r *ruleapp.DryRunRequest) { r.Expression = "true; DROP TABLE x" }, ruleapp.ErrExpressionRejected},
		{"comment", func(r *ruleapp.DryRunRequest) { r.Expression = "true --" }, ruleapp.ErrExpressionRejected},
		{"no namespace", func(r *ruleapp.DryRunRequest) { r.Namespace = nil }, nil},
		{"empty level", func(r *ruleapp.DryRunRequest) { r.Namespace = []string{"crm", ""} }, nil},
		{"control character", func(r *ruleapp.DryRunRequest) { r.Table = "orders\r\nX-Trino-User: admin" }, nil},
		{"no token", func(r *ruleapp.DryRunRequest) { r.Bearer = "" }, nil},
		{"comma in token", func(r *ruleapp.DryRunRequest) { r.Bearer = testToken + ",other=x" }, nil},
		{"space in token", func(r *ruleapp.DryRunRequest) { r.Bearer = "a b" }, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTrino(t, pages(finished("boolean")))
			req := dryRunRequest()
			tc.mod(&req)
			_, err := f.runner(t).DryRun(t.Context(), req)
			switch {
			case err == nil:
				t.Fatal("want an error")
			case tc.want != nil && !errors.Is(err, tc.want):
				t.Fatalf("err = %v, want %v", err, tc.want)
			case tc.want == nil && isSentinel(err):
				t.Fatalf("err = %v, want a plain error", err)
			}
			if len(f.requests()) != 0 || len(f.dials()) != 0 {
				t.Fatalf("requests %d, dials %v; want none", len(f.requests()), f.dials())
			}
		})
	}
}

func TestNew(t *testing.T) {
	bad := map[string]Config{
		"no namespace":          {Catalog: "sales"},
		"namespace not a label": {Namespace: "a.b", Catalog: "sales"},
		"no catalog":            {Namespace: "compute"},
		"port too high":         {Namespace: "compute", Catalog: "sales", Port: 70000},
		"negative port":         {Namespace: "compute", Catalog: "sales", Port: -1},
		"trino catalog quoted":  {Namespace: "compute", Catalog: "sales", TrinoCatalog: `lake"house`},
		"negative timeout":      {Namespace: "compute", Catalog: "sales", Timeout: -time.Second},
	}
	for name, cfg := range bad {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New accepted %+v", name, cfg)
		}
	}
	r, err := New(Config{Namespace: "compute", Catalog: "sales"})
	if err != nil {
		t.Fatal(err)
	}
	if r.port != "8080" || r.trinoCatalog != "lakehouse" || r.timeout != DefaultTimeout {
		t.Fatalf("defaults = %s, %s, %v", r.port, r.trinoCatalog, r.timeout)
	}
	tr, ok := r.http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatal("the default transport must use no proxy: one would see the caller's token")
	}
	if r.http.CheckRedirect == nil {
		t.Fatal("the default client must follow no redirect")
	}
}

func TestNewKeepsAnInjectedClientFromRedirecting(t *testing.T) {
	injected := &http.Client{Timeout: time.Hour}
	r, err := New(Config{Namespace: "compute", Catalog: "sales", HTTPClient: injected})
	if err != nil {
		t.Fatal(err)
	}
	if r.http == injected || r.http.CheckRedirect == nil || r.http.Timeout != 0 || injected.CheckRedirect != nil {
		t.Fatal("New must copy the injected client and replace its redirect policy and timeout")
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func isSentinel(err error) bool {
	for _, s := range []error{ruleapp.ErrWarehouseUnavailable, ruleapp.ErrCatalogNotQueryable, ruleapp.ErrDryRunRefused, ruleapp.ErrExpressionRejected} {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

// assertNoLeak checks a logged error carries none of the token, the
// coordinator's host or the SQL.
func assertNoLeak(t *testing.T, err error) {
	t.Helper()
	for _, s := range []string{testToken, "svc.cluster.local", "trino-wh", "SELECT", "region", "trino says"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error %q contains %q", err, s)
		}
	}
}
