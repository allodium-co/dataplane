package extauthz

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"github.com/allodium-co/dataplane/internal/authz/domain"
	gateway "github.com/allodium-co/dataplane/internal/domain"
)

// fakeChecker records the request it was asked about and returns a fixed
// decision.
type fakeChecker struct {
	got      domain.Request
	called   bool
	decision domain.Decision
}

func (f *fakeChecker) Check(_ context.Context, req domain.Request) domain.Decision {
	f.got, f.called = req, true
	return f.decision
}

const (
	sampleJWT = "eyJ.token.sig"
	testProof = "eyJ.proof.sig"
)

func checkRequest() *authv3.CheckRequest {
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "POST",
			Host:   "wh-abc.example.com",
			Path:   "/v1/statement?user=secret-query-value",
			Headers: map[string]string{
				"authorization": "DPoP " + sampleJWT,
				"dpop":          testProof,
				"origin":        "https://acme.example.com",
				"x-other":       "ignored",
			},
		}},
	}}
}

func newServer(d domain.Decision) (*Server, *fakeChecker, *bytes.Buffer) {
	var logs bytes.Buffer
	fc := &fakeChecker{decision: d}
	return New(fc, slog.New(slog.NewJSONHandler(&logs, nil))), fc, &logs
}

func headerMap(opts []*corev3.HeaderValueOption) map[string]string {
	out := map[string]string{}
	for _, o := range opts {
		out[o.GetHeader().GetKey()] = o.GetHeader().GetValue()
	}
	return out
}

func assertOverwrite(t *testing.T, opts []*corev3.HeaderValueOption) {
	t.Helper()
	for _, o := range opts {
		if o.GetAppendAction() != corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD {
			t.Errorf("header %q: append action %v, want overwrite", o.GetHeader().GetKey(), o.GetAppendAction())
		}
	}
}

func logLine(t *testing.T, logs *bytes.Buffer) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("want exactly one log line, got %d: %q", len(lines), logs.String())
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &m); err != nil {
		t.Fatalf("log line is not JSON: %v", err)
	}
	return m
}

func assertNoSecrets(t *testing.T, logs *bytes.Buffer) {
	t.Helper()
	for _, s := range []string{sampleJWT, testProof, "secret-query-value", "/v1/statement"} {
		if strings.Contains(logs.String(), s) {
			t.Errorf("log contains %q: %s", s, logs.String())
		}
	}
}

func TestCheckMapsRequest(t *testing.T) {
	s, fc, _ := newServer(domain.Decision{Status: 401, Reason: domain.ReasonTokenExpired})
	if _, err := s.Check(t.Context(), checkRequest()); err != nil {
		t.Fatal(err)
	}
	want := domain.Request{
		Method:        "POST",
		Host:          "wh-abc.example.com",
		Path:          "/v1/statement?user=secret-query-value",
		Authorization: "DPoP " + sampleJWT,
		DPoP:          testProof,
		Origin:        "https://acme.example.com",
	}
	if !reflect.DeepEqual(fc.got, want) {
		t.Fatalf("request = %+v, want %+v", fc.got, want)
	}
}

// The client address is the x-envoy-external-address Envoy writes as the
// edge, and the decision log names it. Neither the CheckRequest's source
// address, which is the peer that connected (the ingress controller), nor
// an X-Forwarded-For header, which a client starts, is read.
func TestCheckMapsClientAddressAndScheme(t *testing.T) {
	s, fc, logs := newServer(domain.Decision{Status: 401, Reason: domain.ReasonTokenExpired})
	req := checkRequest()
	req.Attributes.Source = &authv3.AttributeContext_Peer{Address: &corev3.Address{
		Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
			Address:       "10.244.0.5",
			PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: 41052},
		}},
	}}
	headers := req.GetAttributes().GetRequest().GetHttp().GetHeaders()
	headers["x-envoy-external-address"] = "203.0.113.9"
	headers["x-forwarded-proto"] = "https"
	headers["x-forwarded-for"] = "6.6.6.6,203.0.113.9,10.244.0.5"
	if _, err := s.Check(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if fc.got.ClientIP != "203.0.113.9" || fc.got.ForwardedProto != "https" {
		t.Fatalf("client = %q, scheme = %q; want 203.0.113.9 and https", fc.got.ClientIP, fc.got.ForwardedProto)
	}
	if line := logLine(t, logs); line["client_ip"] != "203.0.113.9" {
		t.Fatalf("log line = %v, want client_ip 203.0.113.9", line)
	}
}

func TestCheckAllow(t *testing.T) {
	s, _, logs := newServer(domain.Decision{
		Allow:         true,
		Subject:       "user-123",
		SetHeaders:    map[string]string{"authorization": "Bearer " + sampleJWT, "x-a": "1"},
		RemoveHeaders: []string{"dpop", "x-trino-user"},
	})
	resp, err := s.Check(t.Context(), checkRequest())
	if err != nil {
		t.Fatal(err)
	}
	if code := resp.GetStatus().GetCode(); code != int32(codes.OK) {
		t.Fatalf("rpc code = %v, want OK", code)
	}
	ok := resp.GetOkResponse()
	if ok == nil {
		t.Fatalf("want an OkHttpResponse, got %v", resp.GetHttpResponse())
	}
	assertOverwrite(t, ok.GetHeaders())
	got := headerMap(ok.GetHeaders())
	if len(got) != 2 || got["authorization"] != "Bearer "+sampleJWT || got["x-a"] != "1" {
		t.Fatalf("set headers = %v", got)
	}
	if strings.Join(ok.GetHeadersToRemove(), ",") != "dpop,x-trino-user" {
		t.Fatalf("headers to remove = %v", ok.GetHeadersToRemove())
	}

	line := logLine(t, logs)
	if line["decision"] != "allow" || line["subject"] != "user-123" || line["status"] != float64(200) ||
		line["method"] != "POST" || line["host"] != "wh-abc.example.com" {
		t.Fatalf("log line = %v", line)
	}
	assertNoSecrets(t, logs)
}

func TestCheckDeny(t *testing.T) {
	tests := []struct {
		name      string
		decision  domain.Decision
		wantCode  int32
		wantWWW   string
		wantNoWWW bool
	}{
		{
			name:     "unauthorized with challenge",
			decision: domain.Decision{Status: 401, Reason: domain.ReasonProofATH, WWWAuthenticate: `DPoP algs="ES256", error="invalid_dpop_proof"`},
			wantCode: int32(codes.PermissionDenied),
			wantWWW:  `DPoP algs="ES256", error="invalid_dpop_proof"`,
		},
		{
			name:      "forbidden origin",
			decision:  domain.Decision{Status: 403, Reason: domain.ReasonOriginMismatch},
			wantCode:  int32(codes.PermissionDenied),
			wantNoWWW: true,
		},
		{
			name:      "dependency down",
			decision:  domain.Decision{Status: 503, Reason: domain.ReasonReplayStoreUnavailable},
			wantCode:  int32(codes.Unavailable),
			wantNoWWW: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _, logs := newServer(tc.decision)
			resp, err := s.Check(t.Context(), checkRequest())
			if err != nil {
				t.Fatal(err)
			}
			if code := resp.GetStatus().GetCode(); code != tc.wantCode {
				t.Fatalf("rpc code = %v, want %v", code, tc.wantCode)
			}
			den := resp.GetDeniedResponse()
			if den == nil {
				t.Fatalf("want a DeniedHttpResponse, got %v", resp.GetHttpResponse())
			}
			if int(den.GetStatus().GetCode()) != tc.decision.Status {
				t.Fatalf("http status = %v, want %d", den.GetStatus().GetCode(), tc.decision.Status)
			}
			if den.GetBody() != string(tc.decision.Reason) {
				t.Fatalf("body = %q, want the reason", den.GetBody())
			}
			assertOverwrite(t, den.GetHeaders())
			h := headerMap(den.GetHeaders())
			if h["content-type"] != "text/plain" {
				t.Fatalf("content-type = %q", h["content-type"])
			}
			if www, ok := h["www-authenticate"]; www != tc.wantWWW || ok == tc.wantNoWWW {
				t.Fatalf("www-authenticate = %q (present %v), want %q", www, ok, tc.wantWWW)
			}

			line := logLine(t, logs)
			if line["decision"] != "deny" || line["reason"] != string(tc.decision.Reason) ||
				line["status"] != float64(tc.decision.Status) {
				t.Fatalf("log line = %v", line)
			}
			assertNoSecrets(t, logs)
		})
	}
}

func TestCheckWithoutHTTPAttributes(t *testing.T) {
	for name, req := range map[string]*authv3.CheckRequest{
		"empty":        {},
		"no http":      {Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{}}},
		"nil request":  nil,
		"no attribute": {Attributes: &authv3.AttributeContext{}},
	} {
		t.Run(name, func(t *testing.T) {
			s, fc, logs := newServer(domain.Decision{Allow: true})
			resp, err := s.Check(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if fc.called {
				t.Fatal("checker must not be asked without HTTP attributes")
			}
			if code := resp.GetStatus().GetCode(); code != int32(codes.PermissionDenied) {
				t.Fatalf("rpc code = %v", code)
			}
			if got := resp.GetDeniedResponse().GetStatus().GetCode(); got != 403 {
				t.Fatalf("http status = %v, want 403", got)
			}
			if line := logLine(t, logs); line["reason"] != string(reasonNoHTTPAttributes) {
				t.Fatalf("log line = %v", line)
			}
		})
	}
}

// TestRegister drives the services over a real gRPC connection.
func TestRegister(t *testing.T) {
	lis := bufconn.Listen(1 << 20)
	g := grpc.NewServer()
	s, _, _ := newServer(domain.Decision{Status: 401, Reason: domain.ReasonMissingToken})
	Register(g, s)
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	resp, err := authv3.NewAuthorizationClient(conn).Check(t.Context(), checkRequest())
	if err != nil {
		t.Fatalf("Check over gRPC: %v", err)
	}
	if resp.GetDeniedResponse().GetBody() != string(domain.ReasonMissingToken) {
		t.Fatalf("response = %v", resp)
	}

	hc := healthpb.NewHealthClient(conn)
	for _, svc := range []string{"", authv3.Authorization_ServiceDesc.ServiceName} {
		h, err := hc.Check(t.Context(), &healthpb.HealthCheckRequest{Service: svc})
		if err != nil || h.GetStatus() != healthpb.HealthCheckResponse_SERVING {
			t.Fatalf("health %q = %v, %v", svc, h.GetStatus(), err)
		}
	}
}

const toolCookieValue = "SESSIONVALUEsessionvalueSESSIONVALUEsessio"

func toolCheckRequest() *authv3.CheckRequest {
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "GET",
			Host:   "t-s1.example.com",
			Path:   "/?__allodium_code=secret-sign-in-code",
			Headers: map[string]string{
				"cookie":         "a=1; __Host-allodium-tool=" + toolCookieValue,
				"upgrade":        "websocket",
				"origin":         "https://t-s1.example.com",
				"sec-fetch-dest": "iframe",
			},
		}},
		ContextExtensions: map[string]string{
			gateway.GatewayToolSessionIDKey: "s1",
			gateway.GatewayToolOwnerSubKey:  "user-42",
			"unrelated":                     "x",
		},
	}}
}

func assertNoToolSecrets(t *testing.T, logs *bytes.Buffer) {
	t.Helper()
	for _, s := range []string{toolCookieValue, "secret-sign-in-code", "a=1"} {
		if strings.Contains(logs.String(), s) {
			t.Errorf("log contains %q: %s", s, logs.String())
		}
	}
}

func TestCheckMapsToolRequest(t *testing.T) {
	s, fc, _ := newServer(domain.Decision{Status: 403, Reason: domain.ReasonToolAccessDenied})
	if _, err := s.Check(t.Context(), toolCheckRequest()); err != nil {
		t.Fatal(err)
	}
	want := domain.Request{
		Method:        "GET",
		Host:          "t-s1.example.com",
		Path:          "/?__allodium_code=secret-sign-in-code",
		Origin:        "https://t-s1.example.com",
		Cookie:        "a=1; __Host-allodium-tool=" + toolCookieValue,
		Upgrade:       "websocket",
		SecFetchDest:  "iframe",
		ToolSessionID: "s1",
		ToolOwnerSub:  "user-42",
	}
	if !reflect.DeepEqual(fc.got, want) {
		t.Fatalf("request = %+v, want %+v", fc.got, want)
	}
}

// The landing path comes from the route's context extension alone, never
// from anything the client sends.
func TestCheckMapsToolLandingPath(t *testing.T) {
	s, fc, _ := newServer(domain.Decision{Status: 403, Reason: domain.ReasonToolAccessDenied})
	req := toolCheckRequest()
	req.Attributes.Request.Http.Headers[gateway.GatewayToolLandingPathKey] = "/from-a-header"
	if _, err := s.Check(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if fc.got.ToolLandingPath != "" {
		t.Fatalf("landing path without the extension = %q, want none", fc.got.ToolLandingPath)
	}

	req.Attributes.ContextExtensions[gateway.GatewayToolLandingPathKey] = gateway.ToolKernelLoginPath
	if _, err := s.Check(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if fc.got.ToolLandingPath != gateway.ToolKernelLoginPath || fc.got.ToolSessionID != "s1" || fc.got.ToolOwnerSub != "user-42" {
		t.Fatalf("request = %+v, want the route's landing path, session and owner", fc.got)
	}
}

// The landing URL comes from the route's context extension alone, never
// from anything the client sends.
func TestCheckMapsToolLandingURL(t *testing.T) {
	s, fc, _ := newServer(domain.Decision{Status: 403, Reason: domain.ReasonToolAccessDenied})
	req := toolCheckRequest()
	req.Attributes.Request.Http.Headers[gateway.GatewayToolLandingURLKey] = "https://evil.example.com/"
	if _, err := s.Check(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if fc.got.ToolLandingURL != "" {
		t.Fatalf("landing URL without the extension = %q, want none", fc.got.ToolLandingURL)
	}

	landing := "https://k-s1.example.com" + gateway.ToolKernelLoginPath
	req.Attributes.ContextExtensions[gateway.GatewayToolLandingURLKey] = landing
	if _, err := s.Check(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if fc.got.ToolLandingURL != landing || fc.got.ToolLandingPath != "" || fc.got.ToolSessionID != "s1" || fc.got.ToolOwnerSub != "user-42" {
		t.Fatalf("request = %+v, want the route's landing URL, session and owner", fc.got)
	}
}

// The cookie-only mark comes from the route's context extension alone.
func TestCheckMapsToolCookieOnly(t *testing.T) {
	s, fc, _ := newServer(domain.Decision{Status: 403, Reason: domain.ReasonToolAccessDenied})
	req := toolCheckRequest()
	req.Attributes.Request.Http.Headers[gateway.GatewayToolCookieOnlyKey] = "true"
	if _, err := s.Check(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if fc.got.ToolCookieOnly {
		t.Fatal("cookie-only from a request header, want only from the route")
	}
	req.Attributes.ContextExtensions[gateway.GatewayToolCookieOnlyKey] = "true"
	if _, err := s.Check(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if !fc.got.ToolCookieOnly {
		t.Fatal("cookie-only extension not mapped")
	}
}

// kernelStatusCheckRequest is the workspace reading the kernel status route
// on session s1's identity host with its DPoP credentials.
func kernelStatusCheckRequest() *authv3.CheckRequest {
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "GET",
			Host:   "k-s1.example.com",
			Path:   gateway.ToolKernelStatusPath,
			Headers: map[string]string{
				"authorization": "DPoP " + sampleJWT,
				"dpop":          testProof,
				"origin":        "https://acme.example.com",
				"cookie":        "__Host-allodium-tool=" + toolCookieValue,
			},
		}},
		ContextExtensions: map[string]string{
			gateway.GatewayToolSessionIDKey:    "s1",
			gateway.GatewayToolOwnerSubKey:     "user-42",
			gateway.GatewayToolKernelStatusKey: "true",
		},
	}}
}

// The kernel status mark comes from the route's context extension alone:
// it is what lets the verifier read DPoP credentials on an identity host.
func TestCheckMapsToolKernelStatus(t *testing.T) {
	s, fc, _ := newServer(domain.Decision{Status: 403, Reason: domain.ReasonToolAccessDenied})
	req := kernelStatusCheckRequest()
	delete(req.Attributes.ContextExtensions, gateway.GatewayToolKernelStatusKey)
	req.Attributes.Request.Http.Headers[gateway.GatewayToolKernelStatusKey] = "true"
	if _, err := s.Check(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if fc.got.ToolKernelStatus {
		t.Fatal("kernel status from a request header, want only from the route")
	}

	if _, err := s.Check(t.Context(), kernelStatusCheckRequest()); err != nil {
		t.Fatal(err)
	}
	want := domain.Request{
		Method:           "GET",
		Host:             "k-s1.example.com",
		Path:             gateway.ToolKernelStatusPath,
		Authorization:    "DPoP " + sampleJWT,
		DPoP:             testProof,
		Origin:           "https://acme.example.com",
		Cookie:           "__Host-allodium-tool=" + toolCookieValue,
		ToolSessionID:    "s1",
		ToolOwnerSub:     "user-42",
		ToolKernelStatus: true,
	}
	if !reflect.DeepEqual(fc.got, want) {
		t.Fatalf("request = %+v, want %+v", fc.got, want)
	}
}

// An allowed kernel status read reaches the identity container without a
// credential: every one the request brought is removed and none is set.
func TestCheckToolKernelStatusAllowForwardsNoCredential(t *testing.T) {
	s, _, logs := newServer(domain.ToolKernelStatusAllow("user-42"))
	resp, err := s.Check(t.Context(), kernelStatusCheckRequest())
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetStatus().GetCode() != int32(codes.OK) || resp.GetOkResponse() == nil {
		t.Fatalf("response = %v, want OK", resp)
	}
	ok := resp.GetOkResponse()
	if len(ok.GetHeaders()) != 0 {
		t.Fatalf("headers set = %v, want none", headerMap(ok.GetHeaders()))
	}
	for _, h := range []string{"authorization", "dpop", "cookie", "x-trino-extra-credential", "x-trino-user", "x-trino-original-user"} {
		if !slices.Contains(ok.GetHeadersToRemove(), h) {
			t.Errorf("headers removed = %v lack %s", ok.GetHeadersToRemove(), h)
		}
	}
	if line := logLine(t, logs); line["decision"] != "allow" || line["subject"] != "user-42" {
		t.Fatalf("log line = %v", line)
	}
	assertNoSecrets(t, logs)
	assertNoToolSecrets(t, logs)
}

func TestCheckToolAllowRewritesCookie(t *testing.T) {
	for name, d := range map[string]domain.Decision{
		"other cookies kept": domain.ToolAllow("user-42", "a=1", time.Hour),
		"lone cookie":        domain.ToolAllow("user-42", "", time.Hour),
	} {
		t.Run(name, func(t *testing.T) {
			s, _, logs := newServer(d)
			resp, err := s.Check(t.Context(), toolCheckRequest())
			if err != nil {
				t.Fatal(err)
			}
			ok := resp.GetOkResponse()
			assertOverwrite(t, ok.GetHeaders())
			set := headerMap(ok.GetHeaders())
			removed := ok.GetHeadersToRemove()
			cookie, overwritten := set["cookie"]
			if overwritten == slices.Contains(removed, "cookie") {
				t.Fatalf("cookie must be either overwritten or removed: set %v, removed %v", set, removed)
			}
			if overwritten && cookie != "a=1" {
				t.Fatalf("cookie = %q", cookie)
			}
			if _, ok := set["authorization"]; ok || !slices.Contains(removed, "authorization") {
				t.Fatalf("a tool host must get no authorization: set %v, removed %v", set, removed)
			}
			// Overwritten, so a deadline the client sent cannot stand.
			if got := set[domain.ToolStreamDeadlineHeader]; got != "3600000m" || slices.Contains(removed, domain.ToolStreamDeadlineHeader) {
				t.Fatalf("stream deadline = %q, removed %v, want 3600000m set", got, removed)
			}
			assertNoToolSecrets(t, logs)
		})
	}
}

func TestCheckToolRedirect(t *testing.T) {
	d := domain.ToolRedirect("user-42", domain.ToolSignIn{Location: "https://t-s1.example.com/"}, toolCookieValue)
	s, _, logs := newServer(d)
	resp, err := s.Check(t.Context(), toolCheckRequest())
	if err != nil {
		t.Fatal(err)
	}
	if code := resp.GetStatus().GetCode(); code != int32(codes.PermissionDenied) {
		t.Fatalf("rpc code = %v, want PERMISSION_DENIED so Envoy answers itself", code)
	}
	den := resp.GetDeniedResponse()
	if den.GetStatus().GetCode() != 302 {
		t.Fatalf("http status = %v, want 302", den.GetStatus().GetCode())
	}
	assertOverwrite(t, den.GetHeaders())
	want := map[string]string{
		"content-type":  "text/plain",
		"location":      "https://t-s1.example.com/",
		"set-cookie":    "__Host-allodium-tool=" + toolCookieValue + "; Path=/; Secure; HttpOnly; SameSite=Lax",
		"cache-control": "no-store",
	}
	if got := headerMap(den.GetHeaders()); !maps.Equal(got, want) {
		t.Fatalf("headers = %v, want %v", got, want)
	}
	if d.ResponseHeaders["content-type"] != "" {
		t.Fatal("denied must not write into the Decision's headers")
	}
	line := logLine(t, logs)
	if line["status"] != float64(302) || line["reason"] != string(domain.ReasonToolSignedIn) {
		t.Fatalf("log line = %v", line)
	}
	assertNoToolSecrets(t, logs)
}

func TestCheckToolDenyLogsCauseOnly(t *testing.T) {
	d := domain.ToolDeny(domain.NewError(domain.ReasonToolOwnerMismatch, "x"))
	s, _, logs := newServer(d)
	resp, err := s.Check(t.Context(), toolCheckRequest())
	if err != nil {
		t.Fatal(err)
	}
	den := resp.GetDeniedResponse()
	if den.GetStatus().GetCode() != 403 || den.GetBody() != string(domain.ReasonToolAccessDenied) {
		t.Fatalf("response = %v", den)
	}
	if strings.Contains(resp.String(), string(domain.ReasonToolOwnerMismatch)) {
		t.Fatalf("the cause leaked into the response: %v", resp)
	}
	line := logLine(t, logs)
	if line["reason"] != string(domain.ReasonToolAccessDenied) || line["cause"] != string(domain.ReasonToolOwnerMismatch) {
		t.Fatalf("log line = %v", line)
	}
	assertNoToolSecrets(t, logs)
}

// A denial with a body of its own, a tool host's no-session page, is
// answered with that body and its content type, and its own headers; the
// Decision is left as it was.
func TestCheckDeniedWritesTheDecisionsBody(t *testing.T) {
	d := domain.Decision{
		Status: 403, Reason: domain.ReasonToolAccessDenied, Cause: domain.ReasonToolCookieMissing,
		ResponseHeaders: map[string]string{"cache-control": "no-store", "content-security-policy": "default-src 'none'"},
		Body:            "<!doctype html><p>page</p>",
		ContentType:     "text/html; charset=utf-8",
	}
	s, _, logs := newServer(d)
	resp, err := s.Check(t.Context(), toolCheckRequest())
	if err != nil {
		t.Fatal(err)
	}
	den := resp.GetDeniedResponse()
	if den.GetStatus().GetCode() != 403 || den.GetBody() != d.Body {
		t.Fatalf("response = %v, want the decision's own body", den)
	}
	assertOverwrite(t, den.GetHeaders())
	want := map[string]string{
		"content-type":            "text/html; charset=utf-8",
		"cache-control":           "no-store",
		"content-security-policy": "default-src 'none'",
	}
	if got := headerMap(den.GetHeaders()); !maps.Equal(got, want) {
		t.Fatalf("headers = %v, want %v", got, want)
	}
	if _, ok := d.ResponseHeaders["content-type"]; ok {
		t.Fatal("denied must not write into the Decision's headers")
	}
	if line := logLine(t, logs); line["cause"] != string(domain.ReasonToolCookieMissing) || strings.Contains(logs.String(), "page") {
		t.Fatalf("log line = %v, want the cause and no body", line)
	}
}

// TestToolDenialsAreIdenticalOnTheWire compares whole responses: whatever
// the cause, a tool host refusal is byte for byte the same.
func TestToolDenialsAreIdenticalOnTheWire(t *testing.T) {
	first := denied(domain.ToolDeny(domain.NewError(domain.ReasonToolCookieMissing, "a")))
	for _, cause := range []domain.Reason{
		domain.ReasonToolOwnerMismatch, domain.ReasonToolSessionUnknown, domain.ReasonToolCodeUnknown,
		domain.ReasonToolOriginMismatch, domain.ReasonToolNotRouted, domain.ReasonToolCookieDuplicate,
	} {
		got := denied(domain.ToolDeny(domain.NewError(cause, "b")))
		if !proto.Equal(got, first) {
			t.Errorf("%s: response %v differs from %v", cause, got, first)
		}
	}
}

func TestCheckDecisionLogHasEmptyCauseOnDPoPDenials(t *testing.T) {
	s, _, logs := newServer(domain.Decision{Status: 401, Reason: domain.ReasonTokenExpired})
	if _, err := s.Check(t.Context(), checkRequest()); err != nil {
		t.Fatal(err)
	}
	if line := logLine(t, logs); line["cause"] != "" {
		t.Fatalf("log line = %v", line)
	}
}

const catalogBody = `{"updates":[{"action":"set-properties","updates":{"secret-body-value":"x"}}]}`

func catalogCheckRequest() *authv3.CheckRequest {
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "POST",
			Host:   "catalog.example.com",
			Path:   "/api/catalog/v1/acme/namespaces/sales/tables/orders",
			Headers: map[string]string{
				"authorization":             "DPoP " + sampleJWT,
				"dpop":                      testProof,
				"content-type":              "application/json",
				"content-encoding":          "gzip",
				"content-length":            "77",
				"x-envoy-auth-partial-body": "true",
			},
			RawBody: []byte(catalogBody),
		}},
		ContextExtensions: map[string]string{gateway.GatewayCatalogGuardKey: "true"},
	}}
}

// A catalog route's request reaches the checker with its body, the headers
// that say how to read it, and the route's guard mark; the body is never
// logged.
func TestCheckMapsCatalogRequest(t *testing.T) {
	s, fc, logs := newServer(domain.Decision{Status: 403, Reason: domain.ReasonCatalogWriteRefused})
	if _, err := s.Check(t.Context(), catalogCheckRequest()); err != nil {
		t.Fatal(err)
	}
	want := domain.Request{
		Method:          "POST",
		Host:            "catalog.example.com",
		Path:            "/api/catalog/v1/acme/namespaces/sales/tables/orders",
		Authorization:   "DPoP " + sampleJWT,
		DPoP:            testProof,
		ContentType:     "application/json",
		ContentEncoding: "gzip",
		ContentLength:   "77",
		Body:            []byte(catalogBody),
		BodyPartial:     true,
		CatalogGuard:    true,
	}
	if !reflect.DeepEqual(fc.got, want) {
		t.Fatalf("request = %+v, want %+v", fc.got, want)
	}
	if strings.Contains(logs.String(), "secret-body-value") {
		t.Fatalf("log contains the body: %s", logs.String())
	}
}

// Without raw_body, the body string a filter without pack_as_bytes sends is
// the body; with both, raw_body wins; with neither there is none.
func TestCheckMapsCatalogBodyFallback(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
		body string
		want []byte
	}{
		{name: "body string only", body: catalogBody, want: []byte(catalogBody)},
		{name: "raw body wins", raw: []byte(catalogBody), body: "other", want: []byte(catalogBody)},
		{name: "neither", want: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, fc, _ := newServer(domain.Decision{Status: 403, Reason: domain.ReasonCatalogWriteRefused})
			req := catalogCheckRequest()
			req.Attributes.Request.Http.RawBody = tc.raw
			req.Attributes.Request.Http.Body = tc.body
			if _, err := s.Check(t.Context(), req); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(fc.got.Body, tc.want) || (tc.want == nil) != (fc.got.Body == nil) {
				t.Fatalf("body = %q, want %q", fc.got.Body, tc.want)
			}
		})
	}
}

// The guard mark comes from the route's context extension alone, and a
// partial body only from the header saying so.
func TestCheckMapsCatalogGuardFromTheRouteOnly(t *testing.T) {
	s, fc, _ := newServer(domain.Decision{Status: 403, Reason: domain.ReasonCatalogWriteRefused})
	req := catalogCheckRequest()
	req.Attributes.ContextExtensions = nil
	req.Attributes.Request.Http.Headers[gateway.GatewayCatalogGuardKey] = "true"
	req.Attributes.Request.Http.Headers["x-envoy-auth-partial-body"] = "false"
	if _, err := s.Check(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if fc.got.CatalogGuard || fc.got.BodyPartial {
		t.Fatalf("request = %+v, want no guard mark from a header and a whole body", fc.got)
	}
}
