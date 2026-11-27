// Package kernelidp is the gateway's IdP route for notebook kernels: the
// one way a tool pod's identity container reaches the IdP's token
// endpoint. The container holds a DPoP key and a refresh token bound to it;
// it redeems its authorization code and refreshes its access token here,
// with a proof of its own key on every request.
//
// The route is a narrow relay, not a client of the IdP. The verifier holds
// no credential for the IdP and adds none: a request goes upstream with
// only the parameters of the two grants a public client needs, the pod's
// own DPoP header, and nothing else from the pod. Anything that would make
// it more than that (another grant, another client, client authentication)
// is refused before the IdP is asked.
package kernelidp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	gateway "github.com/allodium-co/dataplane/internal/domain"
)

// Path is the only path the route serves. Tool pods are given
// http://<gateway-idp service>:<port>/token as their token URL.
const Path = "/token"

const (
	// maxRequestBodyBytes caps a token request. An authorization code
	// request, the larger of the two, is a code, a PKCE verifier and a
	// redirect URI: well under 2 KiB.
	maxRequestBodyBytes = 8 << 10
	// maxResponseBodyBytes caps what the route relays back. A token
	// response is a few KiB of JWTs; anything larger is not one, and is
	// not passed on.
	maxResponseBodyBytes = 64 << 10
)

// grantParams is, per grant the route relays, exactly the parameters a
// request for it carries, every one required. A public client
// authenticates with nothing but its client_id, so no client secret or
// assertion is among them, and no scope or audience either: a refresh
// keeps the scope the code was issued with.
var grantParams = map[string][]string{
	"authorization_code": {"grant_type", "client_id", "code", "code_verifier", "redirect_uri"},
	"refresh_token":      {"grant_type", "client_id", "refresh_token"},
}

// clientIDPattern is the shape of a workspace's kernel client. The
// verifier relays for exactly one, its own workspace's.
var clientIDPattern = regexp.MustCompile(`^` + regexp.QuoteMeta(gateway.ToolKernelClientIDPrefix) + `[A-Za-z0-9-]+$`)

// ValidateClientID accepts a workspace's kernel client ID.
func ValidateClientID(id string) error {
	if !clientIDPattern.MatchString(id) {
		return fmt.Errorf("kernelidp: client ID %q must be %s followed by letters, digits and '-'", id, gateway.ToolKernelClientIDPrefix)
	}
	return nil
}

// ValidateTokenEndpoint accepts only an absolute https URL with no user
// info, query or fragment. The requests carry authorization codes and
// refresh tokens, so they must not travel in clear text, and user info
// would make the HTTP client send it as a credential the route must never
// add. The error names the endpoint without its password, if it has one,
// and does not name one that fails to parse, since that could hold one.
func ValidateTokenEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return errors.New("kernelidp: token endpoint is not a URL; it must be an absolute https:// URL")
	}
	if !bareHTTPS(u) {
		return fmt.Errorf("kernelidp: token endpoint %q must be an absolute https:// URL without user info, query or fragment", u.Redacted())
	}
	return nil
}

func bareHTTPS(u *url.URL) bool {
	return u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

// Proxy serves POST Path. Build one with New.
type Proxy struct {
	clientID      string
	tokenEndpoint string
	client        *http.Client
	log           *slog.Logger
}

// New returns the route relaying for clientID to tokenEndpoint through
// client. The route uses its own copy of client that follows no redirect,
// since a followed redirect would re-send a code or refresh token to
// wherever it points, and keeps no cookies. A nil log means slog.Default().
func New(clientID, tokenEndpoint string, client *http.Client, log *slog.Logger) (*Proxy, error) {
	if err := ValidateClientID(clientID); err != nil {
		return nil, err
	}
	if err := ValidateTokenEndpoint(tokenEndpoint); err != nil {
		return nil, err
	}
	if client == nil {
		return nil, errors.New("kernelidp: an http client is required")
	}
	if log == nil {
		log = slog.Default()
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.Jar = nil
	return &Proxy{clientID: clientID, tokenEndpoint: tokenEndpoint, client: &c, log: log}, nil
}

// refusal is a request the route answers itself, without asking the IdP.
// reason is for the log only.
type refusal struct {
	status int
	code   string
	reason string
}

func refuse(status int, code, reason string) *refusal {
	return &refusal{status: status, code: code, reason: reason}
}

// ServeHTTP relays an admissible token request and answers every other
// itself, with an OAuth-style error. It logs one line per request, never
// with the body, a code, a verifier, a token, the DPoP header or the query.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	params, grant, ref := p.admit(w, r)
	if ref != nil {
		writeError(w, ref.status, ref.code)
		p.logResult(r, slog.LevelInfo, ref.reason, ref.status, grant, 0, nil)
		return
	}
	p.relay(w, r, params, grant)
}

// admit returns the parameters to send upstream and the grant type, or why
// the request is refused. grant is set only once it is one of the two the
// route relays, so nothing a client makes up reaches the log.
func (p *Proxy) admit(w http.ResponseWriter, r *http.Request) (url.Values, string, *refusal) {
	if ref := checkRoute(r); ref != nil {
		return nil, "", ref
	}
	if ref := checkHeaders(r); ref != nil {
		return nil, "", ref
	}
	form, ref := readForm(w, r)
	if ref != nil {
		return nil, "", ref
	}
	return p.checkForm(form)
}

func checkRoute(r *http.Request) *refusal {
	switch {
	case r.URL.Path != Path:
		return refuse(http.StatusNotFound, "not_found", "unknown_path")
	case r.Method != http.MethodPost:
		return refuse(http.StatusMethodNotAllowed, "invalid_request", "method_not_allowed")
	}
	return nil
}

// checkHeaders refuses a query string, which the form must not be split
// across, any Authorization header, which would be client authentication
// or a credential meant for somewhere else, a DPoP header that is missing
// or repeated, and a body that is not a form.
func checkHeaders(r *http.Request) *refusal {
	switch {
	case r.URL.RawQuery != "" || r.URL.ForceQuery:
		return refuse(http.StatusBadRequest, "invalid_request", "query_string")
	case len(r.Header.Values("Authorization")) > 0:
		return refuse(http.StatusBadRequest, "invalid_request", "authorization_header")
	case !singleProof(r.Header.Values("DPoP")):
		return refuse(http.StatusBadRequest, "invalid_dpop_proof", "dpop_header")
	case !formContentType(r.Header.Values("Content-Type")):
		return refuse(http.StatusUnsupportedMediaType, "invalid_request", "content_type")
	}
	return nil
}

// singleProof reports whether values is exactly one non-empty DPoP proof.
// A compact JWS has no comma, so one means several proofs folded into one
// header line.
func singleProof(values []string) bool {
	return len(values) == 1 && strings.TrimSpace(values[0]) != "" && !strings.Contains(values[0], ",")
}

// formContentType reports whether values is one form media type; parameters
// such as charset are allowed.
func formContentType(values []string) bool {
	if len(values) != 1 {
		return false
	}
	mt, _, err := mime.ParseMediaType(values[0])
	return err == nil && mt == "application/x-www-form-urlencoded"
}

// readForm parses the body as a form of at most maxRequestBodyBytes in
// which no parameter appears twice. It reads the body itself rather than
// through Request.ParseForm, which would merge in the URL's query.
func readForm(w http.ResponseWriter, r *http.Request) (url.Values, *refusal) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBodyBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return nil, refuse(http.StatusRequestEntityTooLarge, "invalid_request", "body_too_large")
	case err != nil:
		return nil, refuse(http.StatusBadRequest, "invalid_request", "body_unreadable")
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, refuse(http.StatusBadRequest, "invalid_request", "body_not_a_form")
	}
	for _, vs := range form {
		if len(vs) != 1 {
			return nil, refuse(http.StatusBadRequest, "invalid_request", "repeated_parameter")
		}
	}
	return form, nil
}

// checkForm admits a form of one of the two grants, carrying exactly that
// grant's parameters and the configured client ID, and returns the
// parameters rebuilt from that list alone.
func (p *Proxy) checkForm(form url.Values) (url.Values, string, *refusal) {
	grant := form.Get("grant_type")
	params, ok := grantParams[grant]
	switch {
	case grant == "":
		return nil, "", refuse(http.StatusBadRequest, "invalid_request", "missing_parameter")
	case !ok:
		return nil, "", refuse(http.StatusBadRequest, "unsupported_grant_type", "unsupported_grant_type")
	}
	if ref := exactParams(form, params); ref != nil {
		return nil, grant, ref
	}
	if form.Get("client_id") != p.clientID {
		return nil, grant, refuse(http.StatusBadRequest, "unauthorized_client", "unauthorized_client")
	}
	out := make(url.Values, len(params))
	for _, k := range params {
		out.Set(k, form.Get(k))
	}
	return out, grant, nil
}

// exactParams refuses a form missing one of params, or carrying anything
// else. readForm has already refused repeats, so with every one of params
// present, a form of another length has a parameter that is not listed.
func exactParams(form url.Values, params []string) *refusal {
	for _, k := range params {
		if form.Get(k) == "" {
			return refuse(http.StatusBadRequest, "invalid_request", "missing_parameter")
		}
	}
	if len(form) != len(params) {
		return refuse(http.StatusBadRequest, "invalid_request", "unexpected_parameter")
	}
	return nil
}

// relay sends params upstream and passes the IdP's answer back: its
// status, Content-Type, DPoP-Nonce (an IdP that demands a nonce in the
// proof says so in that header, and only the pod can sign a new proof) and
// body. An IdP that cannot be reached, or answers with more than a token
// response could hold, is a 502.
func (p *Proxy) relay(w http.ResponseWriter, r *http.Request, params url.Values, grant string) {
	resp, err := p.send(r, params)
	if err != nil {
		writeError(w, http.StatusBadGateway, "temporarily_unavailable")
		p.logResult(r, slog.LevelWarn, "upstream_unavailable", http.StatusBadGateway, grant, 0, err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if ref := checkUpstreamBody(body, err); ref != nil {
		writeError(w, ref.status, ref.code)
		p.logResult(r, slog.LevelWarn, ref.reason, ref.status, grant, resp.StatusCode, err)
		return
	}
	copyHeader(w.Header(), resp.Header, "Content-Type")
	copyHeader(w.Header(), resp.Header, "DPoP-Nonce")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
	p.logResult(r, slog.LevelInfo, "relayed", resp.StatusCode, grant, resp.StatusCode, nil)
}

// send POSTs params to the token endpoint with only the headers a token
// request needs and the pod's own proof. Nothing else from the pod's
// request goes upstream: no cookie, no forwarding header, no user agent.
func (p *Proxy) send(r *http.Request, params url.Values) (*http.Response, error) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, p.tokenEndpoint, strings.NewReader(params.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("DPoP", r.Header.Get("DPoP"))
	// An empty User-Agent stops net/http from sending its own.
	req.Header.Set("User-Agent", "")
	return p.client.Do(req)
}

// checkUpstreamBody refuses an upstream body that could not be read in
// full or exceeds maxResponseBodyBytes.
func checkUpstreamBody(body []byte, err error) *refusal {
	switch {
	case err != nil:
		return refuse(http.StatusBadGateway, "temporarily_unavailable", "upstream_unreadable")
	case len(body) > maxResponseBodyBytes:
		return refuse(http.StatusBadGateway, "server_error", "upstream_too_large")
	}
	return nil
}

// copyHeader copies the first value of name from src to dst, if src has one.
func copyHeader(dst, src http.Header, name string) {
	if v := src.Get(name); v != "" {
		dst.Set(name, v)
	}
}

type errorJSON struct {
	Error string `json:"error"`
}

// writeError answers status with an OAuth-style error body.
func writeError(w http.ResponseWriter, status int, code string) {
	if status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", http.MethodPost)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorJSON{Error: code})
}

// logResult logs one request's outcome and the status it was answered
// with. grant is empty unless it is one the route relays, upstream is 0
// unless the IdP answered, and err never carries request data: it comes
// from the HTTP client, which names only the configured endpoint.
func (p *Proxy) logResult(r *http.Request, level slog.Level, outcome string, status int, grant string, upstream int, err error) {
	attrs := []slog.Attr{slog.String("outcome", outcome), slog.Int("status", status)}
	if grant != "" {
		attrs = append(attrs, slog.String("grant_type", grant))
	}
	if upstream != 0 {
		attrs = append(attrs, slog.Int("upstream_status", upstream))
	}
	if err != nil {
		attrs = append(attrs, slog.Any("err", err))
	}
	p.log.LogAttrs(r.Context(), level, "authz: kernel token request", attrs...)
}
