// Package extauthz is the auth gateway's Envoy adapter: an ext_authz v3 gRPC
// Authorization service that turns Envoy's CheckRequest into a
// domain.Request, asks the checker, and turns the Decision back into the
// response Envoy acts on.
package extauthz

import (
	"context"
	"log/slog"
	"maps"
	"net/http"
	"slices"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/allodium-co/dataplane/internal/authz/domain"
	gateway "github.com/allodium-co/dataplane/internal/domain"
)

// Checker decides one request. *app.Checker satisfies it.
type Checker interface {
	Check(ctx context.Context, req domain.Request) domain.Decision
}

// reasonNoHTTPAttributes denies a CheckRequest without HTTP attributes. Only
// a misconfigured Envoy (a network-level ext_authz filter rather than the
// HTTP one) sends one, and nothing in it could be checked.
const reasonNoHTTPAttributes domain.Reason = "http_attributes_missing"

// Server implements Envoy's Authorization service.
type Server struct {
	authv3.UnimplementedAuthorizationServer
	checker Checker
	log     *slog.Logger
}

// New returns a Server deciding with checker and logging one line per
// decision to log.
func New(checker Checker, log *slog.Logger) *Server {
	return &Server{checker: checker, log: log}
}

// Register adds the Authorization service and the standard gRPC health
// service to g. It returns the health server so the caller can mark the
// service not serving on shutdown.
func Register(g *grpc.Server, s *Server) *health.Server {
	authv3.RegisterAuthorizationServer(g, s)
	hs := health.NewServer()
	hs.SetServingStatus(authv3.Authorization_ServiceDesc.ServiceName, healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(g, hs)
	return hs
}

// Check answers one ext_authz call. It never returns a gRPC error: every
// outcome, including a malformed call, is a response Envoy can act on, so a
// deny is never mistaken for a transport failure.
func (s *Server) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	httpReq := req.GetAttributes().GetRequest().GetHttp()
	if httpReq == nil {
		d := domain.Decision{Status: http.StatusForbidden, Reason: reasonNoHTTPAttributes}
		s.logDecision(ctx, d, domain.Request{})
		return denied(d), nil
	}
	r := toDomain(httpReq, req.GetAttributes().GetContextExtensions())
	d := s.checker.Check(ctx, r)
	s.logDecision(ctx, d, r)
	if d.Allow {
		return allowed(d), nil
	}
	return denied(d), nil
}

// toDomain copies what the checker needs: the request's method, host, path
// and headers, and the context extensions its route set. Envoy lower-cases
// header names, so the lookups are exact. The extensions come from Envoy's
// route configuration, never from the client; their keys are the ones the
// gateway's route renderer writes.
func toDomain(h *authv3.AttributeContext_HttpRequest, ext map[string]string) domain.Request {
	headers := h.GetHeaders()
	return domain.Request{
		Method:          h.GetMethod(),
		Host:            h.GetHost(),
		Path:            h.GetPath(),
		Authorization:   headers["authorization"],
		DPoP:            headers["dpop"],
		Origin:          headers["origin"],
		Cookie:          headers["cookie"],
		Upgrade:         headers["upgrade"],
		ToolSessionID:   ext[gateway.GatewayToolSessionIDKey],
		ToolOwnerSub:    ext[gateway.GatewayToolOwnerSubKey],
		ToolLandingPath: ext[gateway.GatewayToolLandingPathKey],
		ToolLandingURL:  ext[gateway.GatewayToolLandingURLKey],
		ToolCookieOnly:  ext[gateway.GatewayToolCookieOnlyKey] != "",
	}
}

// logDecision writes one line per decision. It names the request by method
// and host only: the path can carry a query string with user data or a
// sign-in code, and the Authorization, DPoP and Cookie headers are bearer
// credentials. cause is the specific reason behind a deliberately vague
// public one; it never reaches the response.
func (s *Server) logDecision(ctx context.Context, d domain.Decision, r domain.Request) {
	verdict, status := "deny", d.Status
	if d.Allow {
		verdict, status = "allow", http.StatusOK
	}
	s.log.InfoContext(ctx, "authz decision",
		"decision", verdict,
		"reason", string(d.Reason),
		"cause", string(d.Cause),
		"status", status,
		"subject", d.Subject,
		"method", r.Method,
		"host", r.Host,
	)
}

// allowed forwards the request with the Decision's header changes. Set
// headers overwrite, never append: the browser's DPoP Authorization header
// must be replaced by the Bearer one, and a tool host's Cookie header by the
// cookies without the session cookie, not joined to them.
func allowed(d domain.Decision) *authv3.CheckResponse {
	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{
			Headers:         overwrite(d.SetHeaders),
			HeadersToRemove: d.RemoveHeaders,
		}},
	}
}

// denied answers the browser directly. The body is the public reason code
// alone, so a client can tell a retryable 503 from a credential problem
// without learning anything about the token; Cause never goes in it. The
// Decision's response headers carry a tool host's redirect and cookie; the
// content type is always the gateway's own.
func denied(d domain.Decision) *authv3.CheckResponse {
	headers := maps.Clone(d.ResponseHeaders)
	if headers == nil {
		headers = map[string]string{}
	}
	headers["content-type"] = "text/plain"
	body := string(d.Reason)
	if d.Reason == domain.ReasonToolAccessDenied {
		headers["content-type"] = "text/html; charset=utf-8"
		body = spikeNoSessionPage
	}
	if d.WWWAuthenticate != "" {
		headers["www-authenticate"] = d.WWWAuthenticate
	}
	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{Code: rpcCode(d.Status), Message: string(d.Reason)},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: &authv3.DeniedHttpResponse{
			Status:  &typev3.HttpStatus{Code: typev3.StatusCode(d.Status)}, //nolint:gosec // an HTTP status code, 302..503
			Headers: overwrite(headers),
			Body:    body,
		}},
	}
}

// rpcCode is the gRPC status for a denial: UNAVAILABLE when a dependency is
// down, PERMISSION_DENIED otherwise. Envoy denies on either; the code keeps
// its own stats honest about which is which. A tool host's sign-in redirect
// is PERMISSION_DENIED too: any status but OK makes Envoy answer with the
// DeniedHttpResponse, whose 302 it sends as is, instead of forwarding.
func rpcCode(httpStatus int) int32 {
	if httpStatus == http.StatusServiceUnavailable {
		return int32(codes.Unavailable)
	}
	return int32(codes.PermissionDenied)
}

// overwrite turns headers into options that replace any existing value, in
// key order so responses are deterministic.
func overwrite(headers map[string]string) []*corev3.HeaderValueOption {
	keys := slices.Sorted(maps.Keys(headers))
	out := make([]*corev3.HeaderValueOption, len(keys))
	for i, k := range keys {
		out[i] = &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: k, Value: headers[k]},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		}
	}
	return out
}

// spikeNoSessionPage is the throwaway spike's tool-host refusal: framed by
// the stand-in workspace, it tells the parent there is no session, and
// offers the Storage Access API. Spike only.
const spikeNoSessionPage = `<!doctype html><meta charset="utf-8"><title>No session</title>
<body style="font:14px system-ui;margin:2em">
<p id="msg">ext_authz: tool_access_denied (no session in this frame)</p>
<button id="sa">Allow access to the tool's session</button>
<pre id="out"></pre>
<script>
const parentOrigin = "` + gateway.SpikeStandinOrigin + `";
const out = (m) => { document.getElementById("out").textContent += m + "\n"; };
const tell = (m) => { if (window.top !== window) window.parent.postMessage(Object.assign({allodium: "spike"}, m), parentOrigin); };
const has = document.hasStorageAccess ? document.hasStorageAccess() : Promise.resolve("unsupported");
has.then((h) => { out("hasStorageAccess=" + h); tell({kind: "no-session", hasStorageAccess: String(h)}); },
         (e) => { out("hasStorageAccess error " + e); tell({kind: "no-session", hasStorageAccess: "error " + e}); });
document.getElementById("sa").onclick = () => {
  if (!document.requestStorageAccess) { out("requestStorageAccess unsupported"); tell({kind: "storage-access", result: "unsupported"}); return; }
  document.requestStorageAccess().then(() => { out("granted"); tell({kind: "storage-access", result: "granted"}); },
                                       (e) => { out("denied " + e); tell({kind: "storage-access", result: "denied " + e}); });
};
</script>`
