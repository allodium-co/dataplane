package domain

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
)

const (
	testDomain   = "dp.example.com"
	testClientID = "etl-client"
	testSecret   = "s3cret:with:colons"
)

func basic(userPass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(userPass))
}

// machineRequest is a valid Basic statement submission to a warehouse host.
func machineRequest() Request {
	return Request{
		Method: "POST", Host: testHost, Path: testPath,
		Authorization: basic(testClientID + ":" + testSecret),
	}
}

func wantMachineCause(t *testing.T, err error, cause Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected a machine denial with cause %s, got no error", cause)
	}
	if ReasonOf(err) != ReasonMachineAccessDenied || CauseOf(err) != cause {
		t.Fatalf("reason, cause = %s, %s, want %s, %s (err: %v)", ReasonOf(err), CauseOf(err), ReasonMachineAccessDenied, cause, err)
	}
}

func TestIsBasic(t *testing.T) {
	for in, want := range map[string]bool{
		"Basic abc": true, "basic abc": true, "BASIC": true, "Basic": true,
		"DPoP abc": false, "Bearer abc": false, "": false, "Basicx abc": false, " Basic abc": false,
	} {
		if got := IsBasic(in); got != want {
			t.Errorf("IsBasic(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestMachinePrecheck(t *testing.T) {
	hosts := NewWarehouseHosts(testDomain)
	set := func(f func(r *Request)) Request {
		r := machineRequest()
		f(&r)
		return r
	}
	auth := func(h string) Request { return set(func(r *Request) { r.Authorization = h }) }
	onHost := func(h string) Request { return set(func(r *Request) { r.Host = h }) }

	valid := []struct {
		name string
		req  Request
		// id and rest are the client ID and what follows its colon.
		id, rest string
	}{
		{name: "statement submission", req: machineRequest(), id: testClientID, rest: testSecret},
		{name: "host in mixed case with a port", req: onHost("WH-ABC123.DP.Example.COM:8443"), id: testClientID, rest: testSecret},
		{name: "host with a trailing dot", req: onHost(testHost + "."), id: testClientID, rest: testSecret},
		{name: "scheme in lower case", req: auth("basic " + base64.StdEncoding.EncodeToString([]byte("a:b"))), id: "a", rest: "b"},
		{name: "unicode secret", req: auth(basic("a:pässwörd")), id: "a", rest: "pässwörd"},
		{name: "longest id and secret", req: auth(basic(strings.Repeat("i", 255) + ":" + strings.Repeat("s", 1024))),
			id: strings.Repeat("i", 255), rest: strings.Repeat("s", 1024)},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			c, err := MachinePrecheck(tc.req, hosts)
			if err != nil {
				t.Fatalf("MachinePrecheck: %v", err)
			}
			if c.ClientID != tc.id || c.Secret() != tc.rest {
				t.Fatalf("credentials = %q / %q, want %q / %q", c.ClientID, c.Secret(), tc.id, tc.rest)
			}
		})
	}

	refused := []struct {
		name  string
		req   Request
		cause Reason
	}{
		{"catalog host", onHost("catalog." + testDomain), ReasonBasicHostNotWarehouse},
		{"another domain", onHost("wh-x.other.com"), ReasonBasicHostNotWarehouse},
		{"prefix before wh-", onHost("xwh-a." + testDomain), ReasonBasicHostNotWarehouse},
		{"empty warehouse id", onHost("wh-." + testDomain), ReasonBasicHostNotWarehouse},
		{"extra label", onHost("wh-a.b." + testDomain), ReasonBasicHostNotWarehouse},
		{"query log host", onHost("query-log." + testDomain), ReasonBasicHostNotWarehouse},
		{"tool host", onHost("t-x." + testDomain), ReasonBasicHostNotWarehouse},
		{"the domain itself", onHost(testDomain), ReasonBasicHostNotWarehouse},
		{"domain as a prefix", onHost("wh-a." + testDomain + ".evil.com"), ReasonBasicHostNotWarehouse},
		{"no host", onHost(""), ReasonBasicHostNotWarehouse},
		{"DPoP header", set(func(r *Request) { r.DPoP = "x.y.z" }), ReasonBasicDPoPPresent},
		{"workspace origin", set(func(r *Request) { r.Origin = testOrigin }), ReasonBasicOriginPresent},
		{"foreign origin", set(func(r *Request) { r.Origin = "https://evil.example.com" }), ReasonBasicOriginPresent},
		{"two authorization headers", auth(basic("a:b") + "," + basic("c:d")), ReasonBasicComma},
		{"path refused before the credential is read", set(func(r *Request) {
			r.Path, r.Authorization = "/v1/query/1", "Basic !!!"
		}), ReasonBasicPathNotAllowed},
		{"not base64", auth("Basic !!!"), ReasonBasicMalformed},
		{"no credential", auth("Basic"), ReasonBasicMalformed},
		{"empty credential", auth("Basic "), ReasonBasicMalformed},
		{"two spaces", auth("Basic  " + base64.StdEncoding.EncodeToString([]byte("a:b"))), ReasonBasicMalformed},
		{"unpadded", auth("Basic " + base64.RawStdEncoding.EncodeToString([]byte("ab:c"))), ReasonBasicMalformed},
		{"URL-safe alphabet", auth("Basic " + base64.URLEncoding.EncodeToString([]byte("a:~~~"))), ReasonBasicMalformed},
		{"line break inside", auth("Basic " + insert(base64.StdEncoding.EncodeToString([]byte("abc:defgh")), 4, "\r\n")), ReasonBasicMalformed},
		{"no colon", auth(basic("client")), ReasonBasicMalformed},
		{"empty client id", auth(basic(":secret")), ReasonBasicMalformed},
		{"empty secret", auth(basic("client:")), ReasonBasicMalformed},
		{"client id too long", auth(basic(strings.Repeat("i", 256) + ":s")), ReasonBasicMalformed},
		{"secret too long", auth(basic("i:" + strings.Repeat("s", 1025))), ReasonBasicMalformed},
		{"header too large", auth(basic("i:" + strings.Repeat("s", 4<<10))), ReasonBasicMalformed},
		{"control character", auth(basic("client:sec\nret")), ReasonBasicMalformed},
		{"DEL", auth(basic("client:sec\x7fret")), ReasonBasicMalformed},
		{"invalid UTF-8", auth(basic("client:\xff\xfe")), ReasonBasicMalformed},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			c, err := MachinePrecheck(tc.req, hosts)
			wantMachineCause(t, err, tc.cause)
			if c != (ClientCredentials{}) {
				t.Fatal("a refused request returns credentials")
			}
		})
	}
}

// The client's address reaches the credential verifier, so it can record
// where a credential was used; a refused request carries none.
func TestMachinePrecheckCarriesTheClientIP(t *testing.T) {
	hosts := NewWarehouseHosts(testDomain)
	req := machineRequest()
	req.ClientIP = "203.0.113.7"
	c, err := MachinePrecheck(req, hosts)
	if err != nil {
		t.Fatalf("MachinePrecheck: %v", err)
	}
	if c.ClientIP != req.ClientIP {
		t.Fatalf("ClientIP = %q, want %q", c.ClientIP, req.ClientIP)
	}

	req.Authorization = "Basic !!!"
	if c, err := MachinePrecheck(req, hosts); err == nil || c.ClientIP != "" {
		t.Fatalf("malformed credential: ClientIP = %q, err = %v; want none and an error", c.ClientIP, err)
	}
}

func insert(s string, at int, what string) string { return s[:at] + what + s[at:] }

func TestWarehouseHostsZeroValueMatchesNothing(t *testing.T) {
	_, err := MachinePrecheck(machineRequest(), WarehouseHosts{})
	wantMachineCause(t, err, ReasonBasicHostNotWarehouse)
}

// The secret is in no string form of the credentials, and no log line.
func TestClientCredentialsHideTheSecret(t *testing.T) {
	c := NewClientCredentials(testClientID, testSecret)
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "creds", c)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "creds", c)
	out := fmt.Sprintf("%v %+v %#v %s %q", c, c, c, c, c) + buf.String()
	if strings.Contains(out, testSecret) || strings.Contains(out, "s3cret") {
		t.Fatalf("the secret is printed: %s", out)
	}
	if !strings.Contains(out, testClientID) {
		t.Fatalf("the client ID is not printed: %s", out)
	}
}

func TestMachinePathAllowed(t *testing.T) {
	cases := []struct {
		method, path string
		want         bool
	}{
		{"POST", "/v1/statement", true},
		{"POST", "/v1/statement?catalog=x", true},
		{"GET", "/v1/statement/queued/20261208_101010_00001_abcde/y1a2b3/1", true},
		{"GET", "/v1/statement/executing/20261208_101010_00001_abcde/y1a2b3/2", true},
		{"DELETE", "/v1/statement/executing/20261208_101010_00001_abcde/y1a2b3/2", true},
		{"DELETE", "/v1/statement/queued/q/s/1?x=1", true},
		{"GET", "/v1/info", true},

		{"GET", "/v1/statement", false},
		{"DELETE", "/v1/statement", false},
		{"PUT", "/v1/statement", false},
		{"POST", "/v1/statement/executing/q/s/1", false},
		{"POST", "/v1/statement/", false},
		{"HEAD", "/v1/statement/queued/q/s/1", false},
		{"OPTIONS", "/v1/statement", false},
		{"post", "/v1/statement", false},
		{"get", "/v1/info", false},
		{"POST", "/v1/info", false},
		{"GET", "/v1/info/state", false},
		{"GET", "/v1/statement/", false},
		{"GET", "/v1/statementx", false},
		{"GET", "/v1/statementx/a", false},
		{"GET", "/v1/query/20261208_101010_00001_abcde", false},
		{"GET", "/ui/", false},
		{"GET", "/ui/api/query", false},
		{"GET", "/v1/node", false},
		{"GET", "/v1/statement/../query/1", false},
		{"GET", "/v1/statement/queued/./1", false},
		{"GET", "/v1/statement//queued/1", false},
		{"GET", "/v1/statement/queued/1/", false},
		{"GET", "/v1/statement/%2e%2e/query/1", false},
		{"GET", "/v1/statement/a\\b", false},
		{"GET", "/V1/statement/a", false},
		{"GET", "", false},
		{"", "/v1/statement", false},
	}
	for _, tc := range cases {
		if got := MachinePathAllowed(tc.method, tc.path); got != tc.want {
			t.Errorf("MachinePathAllowed(%q, %q) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestMachineCacheKey(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	a := MachineCacheKey(key, NewClientCredentials("ab", "c"))
	if a != MachineCacheKey(key, NewClientCredentials("ab", "c")) {
		t.Fatal("the key is not deterministic")
	}
	if len(a) != 64 || strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("key %q is not hex SHA-256", a)
	}
	if a == MachineCacheKey([]byte("another key"), NewClientCredentials("ab", "c")) {
		t.Fatal("the key does not depend on the HMAC key")
	}
	others := []ClientCredentials{
		NewClientCredentials("a", "bc"), NewClientCredentials("ab", "d"), NewClientCredentials("abc", ""),
		NewClientCredentials("", "abc"), NewClientCredentials("ac", "c"),
	}
	for _, o := range others {
		if MachineCacheKey(key, o) == a {
			t.Errorf("%v shares a key with (ab, c)", o)
		}
	}
}

// Every refusal of a Basic request looks the same to the client: status,
// reason, body, content type and headers. Only Cause, which goes to the
// decision log alone, names the check.
func TestDenyMachineIsUniform(t *testing.T) {
	_, tokenErr := VerifyMachineToken(signToken(t, testKID, machineClaims(func(c map[string]any) { c["iss"] = "x" })),
		testKeySet(), testMachinePolicy(), testClientID, testNow)
	failures := []struct {
		err   error
		cause Reason
	}{
		{MachineDenied(ReasonBasicMalformed, "x"), ReasonBasicMalformed},
		{MachineDenied(ReasonBasicComma, "x"), ReasonBasicComma},
		{MachineDenied(ReasonBasicDPoPPresent, "x"), ReasonBasicDPoPPresent},
		{MachineDenied(ReasonBasicOriginPresent, "x"), ReasonBasicOriginPresent},
		{MachineDenied(ReasonBasicHostNotWarehouse, "x"), ReasonBasicHostNotWarehouse},
		{MachineDenied(ReasonBasicPathNotAllowed, "x"), ReasonBasicPathNotAllowed},
		{MachineDenied(ReasonCredentialRefused, "x"), ReasonCredentialRefused},
		{MachineDenied(ReasonTokenRefused, "x"), ReasonTokenRefused},
		{MachineDenied(ReasonMachineRole, "x"), ReasonMachineRole},
		{tokenErr, ReasonTokenIssuer},
		{NewError(ReasonTokenMalformed, "x"), ReasonTokenMalformed},
		{NewError(ReasonReplayQuotaExceeded, "x"), ReasonReplayQuotaExceeded},
		{errors.New("an error without a reason"), ReasonTokenMalformed},
	}
	want := Decision{Status: 401, Reason: ReasonMachineAccessDenied, Body: "unauthorized\n", ContentType: "text/plain; charset=utf-8"}
	for _, f := range failures {
		d := DenyMachine(f.err)
		if d.Cause != f.cause {
			t.Errorf("%v: Cause = %s, want %s", f.err, d.Cause, f.cause)
		}
		d.Cause = ""
		if !reflect.DeepEqual(d, want) {
			t.Errorf("%v: decision = %+v, want %+v", f.err, d, want)
		}
	}
}

func TestDenyMachineUnavailable(t *testing.T) {
	cases := []struct {
		err        error
		cause      Reason
		retryAfter string
	}{
		{NewError(ReasonMachineBackendUnavailable, "x"), ReasonMachineBackendUnavailable, ""},
		{NewRetryError(ReasonMachineBackendUnavailable, "x", 29500*time.Millisecond), ReasonMachineBackendUnavailable, "30"},
		{NewError(ReasonKeySourceUnavailable, "x"), ReasonKeySourceUnavailable, ""},
		{NewError(ReasonIdentitySyncUnavailable, "x"), ReasonIdentitySyncUnavailable, ""},
	}
	for _, tc := range cases {
		d := DenyMachine(tc.err)
		if d.Allow || d.Status != 503 || d.Reason != ReasonMachineBackendUnavailable || d.Cause != tc.cause ||
			d.Body != "service unavailable\n" || d.ContentType != "text/plain; charset=utf-8" || d.WWWAuthenticate != "" {
			t.Errorf("%v: decision = %+v", tc.err, d)
		}
		if got := d.ResponseHeaders["retry-after"]; got != tc.retryAfter || len(d.ResponseHeaders) > 1 {
			t.Errorf("%v: response headers = %v, want retry-after %q", tc.err, d.ResponseHeaders, tc.retryAfter)
		}
	}
}

func testMachinePolicy() MachinePolicy {
	return MachinePolicy{Issuer: testIssuer, Audience: testAudience, TokenAlgs: testConfig().TokenAlgs, Leeway: DefaultLeeway}
}

// machineClaims are the claims of a token the realm mints for the machine
// client testClientID, after mutate edits them.
func machineClaims(mutate func(map[string]any)) map[string]any {
	c := map[string]any{
		"iss": testIssuer, "sub": "service-account-etl", "aud": testAudience, "typ": "Bearer",
		"iat": testNow.Unix(), "exp": testNow.Add(time.Hour).Unix(),
		"azp": testClientID, tokenclaims.ClaimMachine: true,
		"groups": []string{"analysts"}, "allodium_roles": []string{"compute:user"},
		"preferred_username": "service-account-etl-client",
	}
	if mutate != nil {
		mutate(c)
	}
	return c
}

func TestVerifyMachineToken(t *testing.T) {
	set := func(k string, v any) func(map[string]any) { return func(c map[string]any) { c[k] = v } }
	del := func(k string) func(map[string]any) { return func(c map[string]any) { delete(c, k) } }
	cases := []struct {
		name   string
		mutate func(map[string]any)
		kid    string
		cause  Reason
	}{
		{name: "wrong issuer", mutate: set("iss", "https://idp.example.com/realms/other"), cause: ReasonTokenIssuer},
		{name: "wrong audience", mutate: set("aud", "other-service"), cause: ReasonTokenAudience},
		{name: "two audiences", mutate: set("aud", []string{testAudience, "other-service"}), cause: ReasonTokenAudience},
		{name: "DPoP token", mutate: set("typ", "DPoP"), cause: ReasonTokenType},
		{name: "ID token", mutate: set("typ", "ID"), cause: ReasonTokenType},
		{name: "expired", mutate: set("exp", testNow.Add(-time.Minute).Unix()), cause: ReasonTokenExpired},
		{name: "no exp", mutate: del("exp"), cause: ReasonTokenMalformed},
		{name: "not yet valid", mutate: set("nbf", testNow.Add(time.Minute).Unix()), cause: ReasonTokenNotYetValid},
		{name: "key binding", mutate: set("cnf", map[string]any{"jkt": jktOf(t, loadKeys().browser)}), cause: ReasonTokenBound},
		{name: "no marker", mutate: del(tokenclaims.ClaimMachine), cause: ReasonMachineMarker},
		{name: "marker false", mutate: set(tokenclaims.ClaimMachine, false), cause: ReasonMachineMarker},
		{name: "marker as a string", mutate: set(tokenclaims.ClaimMachine, "true"), cause: ReasonMachineMarker},
		{name: "marker as a number", mutate: set(tokenclaims.ClaimMachine, 1), cause: ReasonMachineMarker},
		{name: "azp of another client", mutate: set("azp", "other-client"), cause: ReasonMachineAZP},
		{name: "no azp", mutate: del("azp"), cause: ReasonMachineAZP},
		{name: "no preferred_username", mutate: del("preferred_username"), cause: ReasonMachineUsername},
		{name: "empty preferred_username", mutate: set("preferred_username", ""), cause: ReasonMachineUsername},
		{name: "no sub", mutate: del("sub"), cause: ReasonTokenMalformed},
		{name: "workspace admin", mutate: set("allodium_roles", []string{"compute:user", string(tokenclaims.RoleWorkspaceAdmin)}), cause: ReasonMachineRole},
		{name: "catalog admin", mutate: set("allodium_roles", []string{"compute:user", string(tokenclaims.RoleCatalogAdmin)}), cause: ReasonMachineRole},
		{name: "roles not an array", mutate: set("allodium_roles", "compute:user"), cause: ReasonTokenMalformed},
		{name: "unknown kid", kid: "rotated-away", cause: ReasonTokenSignature},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kid := testKID
			if tc.kid != "" {
				kid = tc.kid
			}
			raw := signToken(t, kid, machineClaims(tc.mutate))
			_, err := VerifyMachineToken(raw, testKeySet(), testMachinePolicy(), testClientID, testNow)
			wantMachineCause(t, err, tc.cause)
			if strings.Contains(err.Error(), raw) {
				t.Fatal("the error carries the token")
			}
		})
	}
}

// An unknown kid is a machine denial that still tells the app layer to
// refresh the key set once.
func TestVerifyMachineTokenUnknownKidRefreshes(t *testing.T) {
	_, err := VerifyMachineToken(signToken(t, "rotated-away", machineClaims(nil)), testKeySet(), testMachinePolicy(), testClientID, testNow)
	if !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("err = %v, want it to wrap ErrUnknownKeyID", err)
	}
	_, err = VerifyMachineToken("not.a.jws", testKeySet(), testMachinePolicy(), testClientID, testNow)
	wantMachineCause(t, err, ReasonTokenMalformed)
	if errors.Is(err, ErrUnknownKeyID) {
		t.Fatal("a malformed token reads as an unknown kid")
	}
}

// The JWS decoder skips line breaks, so a minted token carrying one would
// verify and reach Trino's headers; it is refused before that.
func TestVerifyMachineTokenRefusesStrayCharacters(t *testing.T) {
	raw := signToken(t, testKID, machineClaims(nil))
	for _, bad := range []string{raw + "\n", raw[:20] + "\r\n" + raw[20:], raw + " ", raw + ","} {
		_, err := VerifyMachineToken(bad, testKeySet(), testMachinePolicy(), testClientID, testNow)
		wantMachineCause(t, err, ReasonTokenMalformed)
	}
}

func TestVerifyMachineTokenRefusesAnEmptyClient(t *testing.T) {
	raw := signToken(t, testKID, machineClaims(func(c map[string]any) { delete(c, "azp") }))
	_, err := VerifyMachineToken(raw, testKeySet(), testMachinePolicy(), "", testNow)
	wantMachineCause(t, err, ReasonMachineAZP)
}

func TestVerifyMachineTokenAllows(t *testing.T) {
	raw := signToken(t, testKID, machineClaims(nil))
	tok, err := VerifyMachineToken(raw, testKeySet(), testMachinePolicy(), testClientID, testNow)
	if err != nil {
		t.Fatalf("VerifyMachineToken: %v", err)
	}
	if tok.Subject != "service-account-etl" || tok.JKT != "" || !slices.Equal(tok.Groups, []string{"analysts"}) ||
		!slices.Equal(tok.Roles, []string{"compute:user"}) || tok.PreferredUsername != "service-account-etl-client" ||
		!tok.Expiry.Equal(testNow.Add(time.Hour)) || tok.WorkspaceAdmin() {
		t.Fatalf("token = %+v", tok)
	}
	d := Allow(tok)
	if d.SetHeaders["authorization"] != "Bearer "+raw || d.SetHeaders["x-trino-extra-credential"] != "token="+raw {
		t.Fatalf("Allow does not forward the machine token: %v", d.SetHeaders)
	}
}

// The browser path never reads the machine claims, so an odd value in one
// does not make a browser token malformed.
func TestVerifyAccessTokenIgnoresMachineClaims(t *testing.T) {
	raw := newToken(t, func(c map[string]any) {
		c[tokenclaims.ClaimMachine] = "yes"
		c["azp"] = 42
	})
	if _, err := VerifyAccessToken(raw, testKeySet(), testConfig(), testNow); err != nil {
		t.Fatalf("VerifyAccessToken: %v", err)
	}
}

func TestValidServiceAccountClientID(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"svc-dbt", true},
		{"svc-a", true},
		{"svc-123-abc", true},
		{"svc-" + strings.Repeat("a", 59), true},
		{"svc-" + strings.Repeat("a", 60), false},
		{"etl-client", false},
		{"alm_svc_secretvalue", false},
		{"svc-bad-", false},
		{"svc-Bad", false},
		{"", false},
	} {
		if got := ValidServiceAccountClientID(tc.id); got != tc.want {
			t.Errorf("ValidServiceAccountClientID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}
