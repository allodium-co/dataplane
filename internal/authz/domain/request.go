// Package domain holds the pure rules of the data-plane auth gateway: the
// decision Envoy's ext_authz filter asks for before it forwards a browser
// request to a warehouse at https://wh-<warehouse-id>.<domain>.
//
// Browsers present a short-lived access token bound to a browser-held key
// with DPoP (RFC 9449). Trino can verify the token's signature but not the
// DPoP binding, so the gateway verifies both and hands Trino a plain Bearer
// token. Everything here is a function of its inputs: no network, no clock,
// no framework. The key set, the replay store and the clock are supplied by
// the app layer (internal/authz/app).
package domain

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// Request is what the ext_authz adapter extracts from Envoy's CheckRequest.
// Header values are raw: absent headers are "", and Envoy joins duplicate
// headers with ',' so a value can carry more than one occurrence.
type Request struct {
	// Method is the HTTP method, e.g. "POST".
	Method string
	// Host is :authority as received; it may include a port.
	Host string
	// Path is :path as received; it may include a ?query.
	Path string
	// Authorization is the raw Authorization header value.
	Authorization string
	// DPoP is the raw DPoP header value. A comma means the browser sent more
	// than one, which RFC 9449 §4.3 requires us to reject.
	DPoP string
	// Origin is the raw Origin header value.
	Origin string
	// Cookie is the raw Cookie header value. Only tool hosts read it; a
	// warehouse or catalog request is decided on its DPoP credentials alone.
	Cookie string
	// Upgrade is the raw Upgrade header value, e.g. "websocket".
	Upgrade string
	// SecFetchDest is the raw Sec-Fetch-Dest header value, e.g. "iframe".
	// Only a tool host's refusal reads it, to tell a framed navigation from
	// any other request; it admits nothing.
	SecFetchDest string
	// ToolSessionID and ToolOwnerSub are the context extensions a tool
	// session's route hands the verifier: the session the host serves and
	// the subject of the user who owns it. Both are "" on every other route.
	ToolSessionID string
	ToolOwnerSub  string
	// ToolLandingPath is the context extension the identity host's
	// catch-all route adds: the path on that host a sign-in code redeemed
	// there sends the browser to. It is "" on every other route.
	ToolLandingPath string
	// ToolLandingURL is the context extension the tool route of a session
	// with a kernel identity adds: the URL on the session's identity host
	// that a sign-in code redeemed on the tool host is chained to. It is ""
	// on every other route.
	ToolLandingURL string
	// ToolCookieOnly is set by the context extension of a tool route that
	// admits by session cookie alone and never redeems a sign-in code, so a
	// "code" query parameter on it is the upstream's, not the gateway's.
	ToolCookieOnly bool
	// ToolKernelStatus is set by the context extension of the identity
	// host's kernel status route, which the workspace reads with its DPoP
	// credentials rather than a session cookie, and which forwards none.
	ToolKernelStatus bool
	// ContentType, ContentEncoding and ContentLength are the raw
	// Content-Type, Content-Encoding and Content-Length header values. Only
	// the catalog write guard reads them, to make sure the body it checks is
	// the body Polaris will parse.
	ContentType     string
	ContentEncoding string
	ContentLength   string
	// Body is the request body as Envoy buffered it, on the routes that
	// have it buffered; nil everywhere else. It is user data: it is never
	// logged.
	Body []byte
	// BodyPartial is set when Envoy sent only the start of the body.
	BodyPartial bool
	// CatalogGuard is set by the context extension of a catalog route that
	// forwards to Polaris: its writes must pass CheckCatalogWrite.
	CatalogGuard bool
	// ClientIP is the client's address as Envoy derived it, the raw
	// x-envoy-external-address header Envoy writes as the edge: the
	// X-Forwarded-For entry the gateway's trusted hop count points at,
	// which is the address the ingress observed. The verifier never parses
	// X-Forwarded-For itself.
	ClientIP string
	// ForwardedProto is the raw X-Forwarded-Proto header value: the scheme
	// the ingress received the request on, which Envoy keeps from its
	// nearest hop.
	ForwardedProto string
}

// Reason is a stable machine-readable code for why a request was denied. It
// goes to logs and metrics, so values must not change once shipped.
type Reason string

// Deny reasons, grouped by the check that produces them.
const (
	ReasonOriginMismatch Reason = "origin_mismatch"

	ReasonMissingToken  Reason = "missing_token"
	ReasonBadAuthScheme Reason = "bad_auth_scheme"

	ReasonTokenMalformed         Reason = "token_malformed"
	ReasonTokenSignature         Reason = "token_signature"
	ReasonTokenIssuer            Reason = "token_issuer"
	ReasonTokenAudience          Reason = "token_audience"
	ReasonTokenType              Reason = "token_type"
	ReasonTokenExpired           Reason = "token_expired"
	ReasonTokenNotYetValid       Reason = "token_not_yet_valid" //nolint:gosec // G101: a reason code, not a credential value
	ReasonTokenUnbound           Reason = "token_unbound"
	ReasonProofMissing           Reason = "proof_missing"
	ReasonProofMalformed         Reason = "proof_malformed"
	ReasonProofTyp               Reason = "proof_typ"
	ReasonProofAlg               Reason = "proof_alg"
	ReasonProofSignature         Reason = "proof_signature"
	ReasonProofHTM               Reason = "proof_htm"
	ReasonProofHTU               Reason = "proof_htu"
	ReasonProofIAT               Reason = "proof_iat"
	ReasonProofATH               Reason = "proof_ath"
	ReasonProofKeyMismatch       Reason = "proof_key_mismatch"
	ReasonProofReplayed          Reason = "proof_replayed"
	ReasonReplayStoreUnavailable Reason = "replay_store_unavailable"
	ReasonKeySourceUnavailable   Reason = "key_source_unavailable"
	// ReasonReplayStoreWarming is a request that arrived while the replay
	// store cannot vouch for what it has seen: it came back empty, and a
	// proof used before that could pass as unused until every such proof is
	// too old to verify. The name has no "proof_" prefix because the proof is
	// not at fault: a challenge would send the browser to re-authenticate.
	ReasonReplayStoreWarming Reason = "replay_store_warming"
	// ReasonReplayQuotaExceeded is a proof beyond the number one subject may
	// spend in a replay window, so that a single token holder cannot fill the
	// shared replay store. Not a "proof_" reason either: the proof is valid,
	// and only waiting fixes it.
	ReasonReplayQuotaExceeded Reason = "replay_quota_exceeded"
	// ReasonIdentitySyncUnavailable is a request bound for Polaris, a catalog
	// request or a warehouse statement, whose principal and role assignments
	// could not be brought in line with the token.
	ReasonIdentitySyncUnavailable Reason = "identity_sync_unavailable"

	// ReasonToolAccessDenied is every refusal on a tool host. It names no
	// cause, so a caller probing a host learns nothing about whose session
	// it is or why it was refused; the cause goes to Decision.Cause.
	ReasonToolAccessDenied Reason = "tool_access_denied"
	// ReasonToolStoreUnavailable is a tool host request that could not be
	// decided because the session store (or the random source) failed.
	ReasonToolStoreUnavailable Reason = "tool_store_unavailable"
	// ReasonToolSignedIn is the redirect that follows a redeemed sign-in
	// code; it is answered by the gateway, never forwarded.
	ReasonToolSignedIn Reason = "tool_signed_in"

	// ReasonCatalogWriteRefused is a write on the catalog host that is not
	// one the workspace UI makes; see CheckCatalogWrite. It names no rule,
	// and the rule that refused it goes to Decision.Cause.
	ReasonCatalogWriteRefused Reason = "catalog_write_refused"
	// ReasonProtectedTableRename is a table rename on the catalog host whose
	// source or destination has access rules; see CheckRename. It is its own
	// reason, not a cause of ReasonCatalogWriteRefused, so the workspace can
	// tell the user why the rename was refused.
	ReasonProtectedTableRename Reason = "protected_table_rename"
	// ReasonRuleStoreUnavailable is a table rename that could not be decided
	// because the rule store could not say which tables have access rules.
	ReasonRuleStoreUnavailable Reason = "rule_store_unavailable"
	// ReasonComputeRoleRequired is a request to a warehouse host whose token
	// names no role that lets its holder run queries; see CheckComputeRole.
	ReasonComputeRoleRequired Reason = "compute_role_required"
)

// HTTP statuses a Decision carries. Plain ints keep net/http out of the domain.
const (
	statusFound              = 302
	statusUnauthorized       = 401
	statusForbidden          = 403
	statusTooManyRequests    = 429
	statusServiceUnavailable = 503
)

// Status is the HTTP status a denial with this reason returns. A foreign
// Origin is a 403 because no credential would make it acceptable; a
// dependency outage is a 503 so clients retry rather than re-authenticate;
// every credential problem is a 401 with a DPoP challenge. A tool host
// refusal is a 403 without a challenge: tool hosts take no DPoP credential.
// A refused catalog write is a 403 without a challenge too: its credentials
// verified, and no other credential would make the write acceptable; so is
// a rename refused for the access rules on its tables, and a warehouse
// request whose token names no compute role, which no other credential the
// client holds would change. A subject over its replay quota is a 429 and a
// warming replay store a 503, neither with a challenge: the credentials are
// fine, and the client is to wait out the Retry-After and send a fresh
// proof.
func (r Reason) Status() int {
	switch r {
	case ReasonOriginMismatch, ReasonToolAccessDenied, ReasonCatalogWriteRefused, ReasonProtectedTableRename,
		ReasonComputeRoleRequired:
		return statusForbidden
	case ReasonReplayQuotaExceeded:
		return statusTooManyRequests
	case ReasonReplayStoreUnavailable, ReasonReplayStoreWarming, ReasonKeySourceUnavailable,
		ReasonIdentitySyncUnavailable, ReasonToolStoreUnavailable, ReasonRuleStoreUnavailable,
		ReasonMachineBackendUnavailable:
		return statusServiceUnavailable
	case ReasonToolSignedIn:
		return statusFound
	default:
		return statusUnauthorized
	}
}

// Error is a failed check. It carries the Reason so callers map it to a
// Decision without parsing strings. Its message never contains token or
// proof contents: those are bearer credentials and must not reach logs.
type Error struct {
	Reason Reason
	// code is the specific check behind a Reason that deliberately names
	// none, such as ReasonCatalogWriteRefused; "" when Reason says it all.
	// It goes to Decision.Cause, never to a response.
	code   Reason
	detail string
	// cause is an internal distinction the public Reason deliberately does
	// not make, such as ErrUnknownKeyID. Callers reach it with errors.Is.
	cause error
	// retryAfter is how long the caller should wait before trying again,
	// for a denial that ends on its own; 0 for every other denial.
	retryAfter time.Duration
}

// NewError returns an Error for reason. detail must be a fixed description,
// never request contents.
func NewError(reason Reason, detail string) *Error {
	return &Error{Reason: reason, detail: detail}
}

// NewRetryError returns an Error for a denial that ends by itself after
// retryAfter, which the denial sends as Retry-After. A retryAfter under a
// second is raised to one: the header counts whole seconds, and a 0 would
// tell the client to retry at once into the same denial.
func NewRetryError(reason Reason, detail string, retryAfter time.Duration) *Error {
	return &Error{Reason: reason, detail: detail, retryAfter: max(retryAfter, time.Second)}
}

func (e *Error) Error() string {
	return "authz: " + string(e.Reason) + ": " + e.detail
}

// Unwrap exposes the internal cause, if any, to errors.Is.
func (e *Error) Unwrap() error {
	return e.cause
}

// CauseOf returns the specific check behind err's Reason, or "" when err
// carries none.
func CauseOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.code
	}
	return ""
}

// retryAfterOf returns how long err says to wait before retrying, or 0 when
// err says nothing.
func retryAfterOf(err error) time.Duration {
	var e *Error
	if errors.As(err, &e) {
		return e.retryAfter
	}
	return 0
}

// ReasonOf returns the Reason carried by err. An error without one is treated
// as malformed input, so an unexpected failure still denies (fail closed).
func ReasonOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ReasonTokenMalformed
}

// Decision is the verdict handed back to Envoy.
type Decision struct {
	Allow bool
	// Status is 0 on allow; on deny 401, 403, 429 or 503, or 302 for the
	// redirect a tool host answers once a sign-in code is redeemed.
	Status int
	// Reason is the public reason code, sent as a denial's body unless the
	// denial carries a Body of its own.
	Reason Reason
	// Cause is the specific reason behind a Reason that deliberately says
	// less, such as ReasonToolAccessDenied. It is for the decision log only
	// and must never reach a response.
	Cause Reason
	// WWWAuthenticate is set on 401 only (RFC 9449 §7.1).
	WWWAuthenticate string
	// Subject is the token's sub on allow, for access logs.
	Subject string
	// SetHeaders are the request headers Envoy sets before forwarding.
	SetHeaders map[string]string
	// RemoveHeaders are the lower-case request headers Envoy strips before
	// forwarding.
	RemoveHeaders []string
	// ResponseHeaders are the lower-case headers a denial sends to the
	// browser besides its content type, e.g. location, set-cookie and
	// retry-after.
	ResponseHeaders map[string]string
	// Body and ContentType are a denial's own response body and its media
	// type. A denial without a Body answers with Reason as text/plain.
	Body        string
	ContentType string
}

// Deny is the Decision for a request that failed with reason. cfg supplies
// the proof algorithms advertised in the challenge.
func Deny(reason Reason, cfg Config) Decision {
	d := Decision{Status: reason.Status(), Reason: reason}
	if d.Status == statusUnauthorized {
		d.WWWAuthenticate = challenge(reason, cfg)
	}
	return d
}

// DenyError is the Decision for a request that failed with err: Deny for
// err's Reason, with the check behind it, if err names one, as the Cause,
// and the wait it names, if any, as Retry-After.
func DenyError(err error, cfg Config) Decision {
	d := Deny(ReasonOf(err), cfg)
	d.Cause = CauseOf(err)
	if after := retryAfterOf(err); after > 0 {
		d.ResponseHeaders = map[string]string{"retry-after": retryAfterSeconds(after)}
	}
	return d
}

// retryAfterSeconds is d as a Retry-After delay (RFC 9110 §10.2.3): whole
// seconds, rounded up so a client that waits exactly that long does not
// arrive a fraction early.
func retryAfterSeconds(d time.Duration) string {
	return strconv.FormatInt(int64((d+time.Second-1)/time.Second), 10)
}

// challenge builds the DPoP WWW-Authenticate value. A request with no
// credentials at all gets no error code (RFC 6750 §3.1); proof failures are
// invalid_dpop_proof and everything else about the credential invalid_token.
func challenge(reason Reason, cfg Config) string {
	c := `DPoP algs="` + strings.Join(cfg.ProofAlgs, " ") + `"`
	switch {
	case reason == ReasonMissingToken:
		return c
	case strings.HasPrefix(string(reason), "proof_"):
		return c + `, error="invalid_dpop_proof"`
	default:
		return c + `, error="invalid_token"`
	}
}

// Allow is the Decision for a request whose token and proof verified.
//
// Trino receives the access token as a plain Bearer token and verifies it
// again on its side. The DPoP proof is useless past the gateway. The Trino
// impersonation headers are stripped because access policy belongs to the
// customer and is enforced in the catalog: a user must never choose the
// identity Trino runs a query as.
//
// The same verified token also goes to Trino as the extra credential
// "token", which is the bearer Trino presents to Polaris for the query's
// catalog calls when its catalog runs with session=USER, so Polaris
// authorizes the querying user. Trino does not tie that credential to the
// user it authenticated, so only the gateway may set it: set headers
// overwrite every value the client sent, so no client-supplied extra
// credential survives, whatever its name. It is set on every allowed request,
// whatever the host: one that is not a warehouse ignores it, and it carries
// nothing the request's Authorization header does not.
//
// Trino's trace token is set to the token's sub, for the query log. Trino
// runs a query as the token's username, and its query-completed event names
// nothing else about who sent it, but a username can change and can later
// belong to someone else, so the log keys a user's own queries on the sub,
// which it reads from the event's trace token. Only the gateway may set it,
// like the extra credential, so a user cannot file a query under another
// user's sub; a token without a sub strips the header instead. The sub is
// not a secret, and SQL cannot read the trace token, so current_user stays
// the only identity a query sees.
func Allow(token AccessToken) Decision {
	d := Decision{
		Allow:   true,
		Subject: token.Subject,
		SetHeaders: map[string]string{
			"authorization":            "Bearer " + token.raw,
			trinoExtraCredentialHeader: trinoTokenCredential + "=" + token.raw,
		},
		RemoveHeaders: []string{
			"dpop",
			"x-trino-user",
			"x-trino-original-user",
		},
	}
	if token.Subject != "" {
		d.SetHeaders[trinoTraceTokenHeader] = token.Subject
	} else {
		d.RemoveHeaders = append(d.RemoveHeaders, trinoTraceTokenHeader)
	}
	return d
}

// trinoTraceTokenHeader is the header Trino records as a query's trace
// token, in its query events.
const trinoTraceTokenHeader = "x-trino-trace-token" //nolint:gosec // G101: a header name, not a credential value

// trinoExtraCredentialHeader carries Trino's per-query extra credentials as
// comma-separated name=value pairs. The gateway's value is a single pair, and
// Precheck has already refused a token containing a comma or whitespace.
const trinoExtraCredentialHeader = "x-trino-extra-credential" //nolint:gosec // G101: a header name, not a credential value

// trinoTokenCredential is the extra credential the Iceberg REST catalog, in
// a user session, uses as the bearer token for Polaris instead of exchanging
// one of its own.
const trinoTokenCredential = "token"

// Credentials are the raw access token and DPoP proof a request carries,
// after the structural checks Precheck makes.
type Credentials struct {
	Token string
	Proof string
}

// Precheck runs the checks that need no keys and no crypto: the Origin, the
// Authorization scheme and the shape of the DPoP header. They come first so
// a request that is wrong on its face costs nothing else.
func Precheck(req Request, cfg Config) (Credentials, error) {
	if req.Origin != "" && req.Origin != cfg.AllowedOrigin {
		return Credentials{}, NewError(ReasonOriginMismatch, "origin is not the workspace origin")
	}
	token, err := parseAuthorization(req.Authorization)
	if err != nil {
		return Credentials{}, err
	}
	proof, err := parseDPoPHeader(req.DPoP)
	if err != nil {
		return Credentials{}, err
	}
	return Credentials{Token: token, Proof: proof}, nil
}

// parseAuthorization accepts exactly "DPoP <token>". Only the browser path
// exists: a Bearer token, which anyone who copied it could replay, is
// refused outright.
func parseAuthorization(h string) (string, error) {
	if h == "" {
		return "", NewError(ReasonMissingToken, "no authorization header")
	}
	scheme, token, _ := strings.Cut(h, " ")
	if !strings.EqualFold(scheme, "DPoP") {
		return "", NewError(ReasonBadAuthScheme, "authorization scheme must be DPoP")
	}
	if token == "" || len(token) > maxTokenBytes || strings.ContainsAny(token, " \t\r\n,") {
		return "", NewError(ReasonTokenMalformed, "authorization header is not DPoP <token>")
	}
	return token, nil
}

// parseDPoPHeader requires exactly one DPoP header value of bounded size.
func parseDPoPHeader(h string) (string, error) {
	switch {
	case h == "":
		return "", NewError(ReasonProofMissing, "no DPoP header")
	case strings.Contains(h, ","):
		return "", NewError(ReasonProofMalformed, "more than one DPoP header")
	case len(h) > maxProofBytes:
		return "", NewError(ReasonProofMalformed, "DPoP proof too large")
	}
	return h, nil
}
