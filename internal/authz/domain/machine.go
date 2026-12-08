package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The machine path: a client that cannot hold a browser key, such as dbt, a
// JDBC driver or a BI tool, sends its client ID and secret with HTTP Basic
// (RFC 7617) to a warehouse host. The gateway checks the credential, swaps
// it for an access token the issuer mints for that client, and forwards the
// request as the browser path does, so Trino sees a Bearer token either way
// and the secret goes no further than the gateway.

// Reasons of the machine path. Every refusal answers with the same public
// reason, so a client probing the gateway cannot tell an unknown client from
// a wrong secret, a refused path or a misprovisioned token; the check that
// refused it goes to Decision.Cause.
const (
	// ReasonMachineAccessDenied is every refusal of a Basic request.
	ReasonMachineAccessDenied Reason = "machine_access_denied"
	// ReasonMachineBackendUnavailable is a Basic request that could not be
	// decided because the credential verifier or the token issuer failed.
	ReasonMachineBackendUnavailable Reason = "machine_backend_unavailable"
)

// Causes behind ReasonMachineAccessDenied, for the decision log only. A
// refused token also names the token check that failed, e.g.
// ReasonTokenIssuer or ReasonTokenExpired.
const (
	ReasonBasicMalformed        Reason = "basic_malformed"
	ReasonBasicComma            Reason = "basic_comma"
	ReasonBasicDPoPPresent      Reason = "basic_dpop_present"
	ReasonBasicOriginPresent    Reason = "basic_origin_present"
	ReasonBasicHostNotWarehouse Reason = "basic_host_not_warehouse"
	ReasonBasicPathNotAllowed   Reason = "basic_path_not_allowed"
	ReasonCredentialRefused     Reason = "credential_refused" //nolint:gosec // a reason code, not a credential value
	ReasonTokenRefused          Reason = "token_refused"      //nolint:gosec // a reason code, not a credential value
	ReasonMachineMarker         Reason = "machine_marker"
	ReasonMachineAZP            Reason = "machine_azp"
	ReasonMachineRole           Reason = "machine_role"
	ReasonMachineUsername       Reason = "machine_username"
	ReasonTokenBound            Reason = "token_bound"
)

// The bodies of the machine path's denials. They are fixed, so no two
// refusals differ in anything a client sees.
const (
	machineDeniedBody      = "unauthorized\n"
	machineUnavailableBody = "service unavailable\n"
	machineContentType     = "text/plain; charset=utf-8"
)

const (
	// MachineTokenMaxAge is how long after it was minted a cached machine
	// token is still served while the issuer is answering. It bounds how
	// long a change to the client's roles or groups at the issuer takes to
	// reach a query, without a mint per request.
	MachineTokenMaxAge = 5 * time.Minute
	// MachineTokenMinLifetime is the lifetime a freshly minted machine token
	// is expected to have at least. One that expires sooner is still served,
	// with a warning: it shortens how long a cached token can carry clients
	// through an issuer outage.
	MachineTokenMinLifetime = 60 * time.Minute
)

// Size caps on a Basic credential, enforced before decoding so a hostile
// header cannot make the gateway decode or hash megabytes.
const (
	maxBasicHeaderBytes  = 4 << 10
	maxClientIDBytes     = 255
	maxClientSecretBytes = 1024
)

// IsBasic reports whether authorization uses the Basic scheme, compared
// case-insensitively as RFC 9110 §11.1 has schemes compared.
func IsBasic(authorization string) bool {
	scheme, _, _ := strings.Cut(authorization, " ")
	return strings.EqualFold(scheme, "Basic")
}

// ClientCredentials are a machine client's ID and secret from a Basic
// header. The secret is unexported, and String and LogValue leave it out,
// so printing or logging the struct cannot leak it.
type ClientCredentials struct {
	ClientID string
	// ClientIP is the client's address as the request's ClientIP carries
	// it, raw and unparsed. It is for recording where a credential was
	// used, never for deciding whether to accept it.
	ClientIP string
	secret   string
}

// NewClientCredentials returns the credentials of clientID with secret.
func NewClientCredentials(clientID, secret string) ClientCredentials {
	return ClientCredentials{ClientID: clientID, secret: secret}
}

// Secret is the client secret, for the credential verifier alone.
func (c ClientCredentials) Secret() string { return c.secret }

// String names the client without its secret.
func (c ClientCredentials) String() string { return "client " + strconv.Quote(c.ClientID) }

// GoString is String, so %#v does not print the secret either.
func (c ClientCredentials) GoString() string { return c.String() }

// LogValue logs the client ID alone.
func (c ClientCredentials) LogValue() slog.Value {
	return slog.GroupValue(slog.String("client_id", c.ClientID))
}

// WarehouseHosts matches the hosts of a data plane's warehouses,
// wh-<id>.<domain>. Its zero value matches nothing.
type WarehouseHosts struct {
	re *regexp.Regexp
}

// NewWarehouseHosts returns the matcher for the warehouses under domain, a
// lower-case DNS name without a port.
func NewWarehouseHosts(domain string) WarehouseHosts {
	return WarehouseHosts{re: regexp.MustCompile(`^wh-[a-z0-9-]+\.` + regexp.QuoteMeta(domain) + `$`)}
}

// Match reports whether host, as a Host header carries it, is a warehouse
// host. It is compared in lower case, without a port or a trailing dot, as
// the gateway's routes match it.
func (w WarehouseHosts) Match(host string) bool {
	return w.re != nil && w.re.MatchString(bareHost(host))
}

// bareHost reduces a Host header to the bare host: lower case, with any
// port and trailing dot removed.
func bareHost(h string) string {
	h = strings.ToLower(h)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

// MachineDenied returns the machine denial whose cause is the check that
// refused it. detail must be a fixed description, never request contents.
func MachineDenied(cause Reason, detail string) *Error {
	return &Error{Reason: ReasonMachineAccessDenied, code: cause, detail: detail}
}

// MachinePrecheck runs the checks on a Basic request that need no backend,
// cheapest first, and returns the credentials it carries.
//
// Only a warehouse host takes a Basic credential: the catalog and every other
// host serve the workspace, whose browser always uses DPoP. A DPoP or Origin
// header means a browser is sending it, and a browser must never be able to
// send a stored Basic credential on a page's behalf. The path is checked
// before the credential is parsed, so a refused path reveals nothing about
// the credential.
func MachinePrecheck(req Request, warehouses WarehouseHosts) (ClientCredentials, error) {
	switch {
	case !warehouses.Match(req.Host):
		return ClientCredentials{}, MachineDenied(ReasonBasicHostNotWarehouse, "Basic credentials are only taken on a warehouse host")
	case req.DPoP != "":
		return ClientCredentials{}, MachineDenied(ReasonBasicDPoPPresent, "a Basic request carries a DPoP header")
	case req.Origin != "":
		return ClientCredentials{}, MachineDenied(ReasonBasicOriginPresent, "a Basic request carries an Origin header")
	case strings.Contains(req.Authorization, ","):
		return ClientCredentials{}, MachineDenied(ReasonBasicComma, "more than one authorization header")
	case !MachinePathAllowed(req.Method, req.Path):
		return ClientCredentials{}, MachineDenied(ReasonBasicPathNotAllowed, "path is not part of the statement API")
	}
	creds, err := parseBasic(req.Authorization)
	if err != nil {
		return ClientCredentials{}, err
	}
	creds.ClientIP = req.ClientIP
	return creds, nil
}

// parseBasic accepts exactly "Basic " and the padded standard base64 of
// "<client id>:<secret>" (RFC 7617 §2), both non-empty and bounded, as valid
// UTF-8 without control characters. The client ID ends at the first colon;
// the secret may hold more.
func parseBasic(h string) (ClientCredentials, error) {
	decoded, ok := decodeBasic(h)
	id, secret, _ := strings.Cut(decoded, ":")
	if !ok || !boundedNonEmpty(id, maxClientIDBytes) || !boundedNonEmpty(secret, maxClientSecretBytes) {
		return ClientCredentials{}, MachineDenied(ReasonBasicMalformed, "authorization header is not Basic <base64 id:secret>")
	}
	return ClientCredentials{ClientID: id, secret: secret}, nil
}

// decodeBasic returns the decoded user-pass of a Basic header of bounded
// size, or false when it is not one.
func decodeBasic(h string) (string, bool) {
	scheme, encoded, _ := strings.Cut(h, " ")
	if len(h) > maxBasicHeaderBytes || !strings.EqualFold(scheme, "Basic") || !isBase64Text(encoded) {
		return "", false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || !isPrintableUTF8(decoded) {
		return "", false
	}
	return string(decoded), true
}

func boundedNonEmpty(s string, maxBytes int) bool {
	return s != "" && len(s) <= maxBytes
}

// isBase64Text reports whether s is non-empty and only the standard base64
// alphabet and padding. The decoder skips CR and LF, so without this a
// header with line breaks in it would decode.
func isBase64Text(s string) bool {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	return s != "" && strings.Trim(s, alphabet) == ""
}

// isPrintableUTF8 reports whether b is valid UTF-8 without control
// characters, which no client ID or secret has and which could split a log
// line or a header downstream.
func isPrintableUTF8(b []byte) bool {
	return utf8.Valid(b) && strings.IndexFunc(string(b), unicode.IsControl) < 0
}

// machinePathPattern is /v1/statement followed by one or more segments of
// RFC 3986 unreserved characters: the shape of every nextUri Trino hands out.
// It admits no percent-encoding, which could hide a dot segment or a slash,
// and no empty segment.
var machinePathPattern = regexp.MustCompile(`^/v1/statement(/[A-Za-z0-9._~-]+)+$`)

// MachinePathAllowed reports whether a machine client may send method to
// path (its query ignored): submitting a statement, following the nextUri
// Trino returns for it, cancelling it, and reading the server's info.
// Nothing else of Trino's HTTP API, its query list and web UI included, is
// any statement client's business. Methods are compared exactly, upper case,
// as Envoy passes them.
func MachinePathAllowed(method, path string) bool {
	path, _, _ = strings.Cut(path, "?")
	switch method {
	case "POST":
		return path == "/v1/statement"
	case "GET":
		return path == "/v1/info" || isStatementSubpath(path)
	case "DELETE":
		return isStatementSubpath(path)
	}
	return false
}

// isStatementSubpath reports whether path is under /v1/statement/ with no
// dot segment.
func isStatementSubpath(path string) bool {
	if !machinePathPattern.MatchString(path) {
		return false
	}
	for seg := range strings.SplitSeq(path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// MachineCacheKey is the key a client's minted token is cached under: the
// hex HMAC-SHA256, under hmacKey, of the client ID and the secret, each
// prefixed with its length so no two pairs encode alike. Keying on the
// secret as well means a rotated secret never reaches a token cached for the
// old one; the HMAC means the key alone does not let anyone test guesses at
// the secret.
func MachineCacheKey(hmacKey []byte, c ClientCredentials) string {
	var msg []byte
	for _, part := range []string{c.ClientID, c.secret} {
		msg = binary.BigEndian.AppendUint64(msg, uint64(len(part)))
		msg = append(msg, part...)
	}
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write(msg) // a hash.Hash never fails to write
	return hex.EncodeToString(mac.Sum(nil))
}

// DenyMachine is the Decision for a Basic request that failed with err.
//
// An outage, of the credential verifier, the token issuer, the issuer's key
// set or the catalog identity sync, is a 503 so the client retries rather
// than suspect its credential, with the Retry-After err names. Every other
// failure, an error without a Reason included (fail closed), is the same
// 401: same body, same content type, no headers. It carries no challenge at
// all: a Basic challenge would invite a browser to prompt for and store a
// credential, and a DPoP one is meaningless to a machine client. The check
// that failed goes to Cause, for the decision log alone.
func DenyMachine(err error) Decision {
	reason := ReasonOf(err)
	cause := CauseOf(err)
	if cause == "" {
		cause = reason
	}
	if reason.Status() == statusServiceUnavailable {
		return machineUnavailable(cause, retryAfterOf(err))
	}
	return Decision{
		Status: statusUnauthorized, Reason: ReasonMachineAccessDenied, Cause: cause,
		Body: machineDeniedBody, ContentType: machineContentType,
	}
}

// machineUnavailable is the 503 of a machine request that could not be
// decided, with Retry-After when after is set.
func machineUnavailable(cause Reason, after time.Duration) Decision {
	d := Decision{
		Status: statusServiceUnavailable, Reason: ReasonMachineBackendUnavailable, Cause: cause,
		Body: machineUnavailableBody, ContentType: machineContentType,
	}
	if after > 0 {
		d.ResponseHeaders = map[string]string{"retry-after": retryAfterSeconds(after)}
	}
	return d
}
