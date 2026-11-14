package extauthz

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/test/bufconn"

	"github.com/allodium-co/dataplane/internal/authz/domain"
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
	if fc.got != want {
		t.Fatalf("request = %+v, want %+v", fc.got, want)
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
