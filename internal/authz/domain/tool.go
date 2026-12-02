package domain

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"maps"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// A tool host, t-<sid>.<domain>, is one user's notebook UI pod. The pod runs
// with its own login off and holds its owner's token, so reaching the host is
// holding the owner's identity: the checks here are the whole boundary.
//
// A tool host takes no DPoP credential. The browser arrives by a top-level
// navigation carrying a single-use sign-in code in the namespaced
// toolCodeParam query parameter, which the gateway exchanges for a
// server-side session named by an opaque cookie. Every later request
// presents the cookie, and the session must belong to the route's owner and
// to the route's session ID. Every other query parameter belongs to the
// tool.
//
// A session with a kernel identity also has an identity host,
// k-<sid>.<domain>, which serves only the identity container, so that the
// kernel's authorization code never reaches the origin the notebook's
// script runs on. It is checked the same way, with a cookie of its own:
// a sign-in code redeemed on the tool host is chained to the identity host
// with a new single-use code for the same grant, which the identity host
// redeems for its cookie.
//
// The workspace can also show a tool host in a frame. A browser holds a
// framed site's cookies only partitioned under the top-level site, so a
// code is issued framed or not, never chosen by its URL: a framed code is
// redeemed on the tool host alone, for a partitioned cookie, and is not
// chained, since the identity host refuses to be framed. A framed request
// that is refused gets a page telling the workspace there is no session,
// so it can open the tool in a window of its own instead.
//
// One route on the identity host is decided the other way round: the
// kernel status route, which the workspace reads to learn whether the
// kernel has signed in. It takes the owner's DPoP credentials, verified as
// on a warehouse, never a cookie or a sign-in code, and forwards no
// credential at all, so the identity container learns nothing but that the
// owner asked.
//
// A session ends with its tool session without being deleted: once the
// tool's route is gone Envoy never asks about that host again, and a session
// is bound to its sid, which is never reused, so no later route accepts it.

// ToolCookieName names the session cookie. The __Host- prefix makes the
// browser refuse it unless it is Secure, has Path=/ and no Domain, so no
// other host under the gateway's domain, another user's tool host included,
// can set or overwrite it.
const ToolCookieName = "__Host-allodium-tool"

// toolCodeParam is the query parameter that carries a sign-in code. It is
// namespaced so that every ordinary name, an OAuth callback's code
// included, belongs to the tool and reaches the pod.
const toolCodeParam = "__allodium_code"

// Lifetimes of the sign-in code and the session. The idle expiry matches
// the tool route's idle timeout, so a session outlives no silent websocket.
const (
	ToolCodeTTL       = 30 * time.Second
	ToolSessionIdle   = time.Hour
	ToolSessionMaxAge = 12 * time.Hour
)

// ToolSessionTouchInterval is how long a session's recorded last use may
// lag behind its real one. A page load sends a burst of asset requests,
// and writing the last use for each would double what the burst costs the
// store for no gain on an idle expiry of ToolSessionIdle. The price is that
// the idle expiry runs from the last recorded use, so a session can expire
// up to this much before ToolSessionIdle has passed since it was last used.
const ToolSessionTouchInterval = time.Minute

// ToolTokenBytes is the number of random bytes in a sign-in code or a
// session ID, which travel base64url-encoded without padding.
const ToolTokenBytes = 32

// toolTokenLen is the encoded length of ToolTokenBytes random bytes.
const toolTokenLen = (ToolTokenBytes*8 + 5) / 6

// toolHostPrefix starts the first label of every tool host, and
// toolIdentityHostPrefix that of every identity host. Neither starts that of
// a warehouse, the catalog or any other gateway host.
const (
	toolHostPrefix         = "t-"
	toolIdentityHostPrefix = "k-"
)

// maxToolSessionIDLen keeps toolHostPrefix+sid and toolIdentityHostPrefix+sid
// each within one 63-octet DNS label.
const maxToolSessionIDLen = 63 - max(len(toolHostPrefix), len(toolIdentityHostPrefix))

// toolLandingURLScheme is the only scheme a landing URL may have.
const toolLandingURLScheme = "https://"

// toolSessionIDPattern is an RFC 1123 label: the same rule the gateway's
// route renderer applies before it routes a tool host.
var toolSessionIDPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// toolLandingPathPattern is one or more "/"-led segments of RFC 3986 path
// characters (unreserved, sub-delims, ":" and "@"). It admits no query,
// fragment, backslash or percent-encoding, which could hide a dot segment
// or a slash, and no control character that could split the Location
// header the path ends up in.
var toolLandingPathPattern = regexp.MustCompile(`^(/[A-Za-z0-9._~!$&'()*+,;=:@-]*)+$`)

// Causes behind ReasonToolAccessDenied, for the decision log only.
const (
	ReasonToolNotRouted       Reason = "tool_not_routed"
	ReasonToolOwnerMissing    Reason = "tool_owner_missing"
	ReasonToolSessionIDBad    Reason = "tool_session_id_invalid"
	ReasonToolHostMismatch    Reason = "tool_host_mismatch"
	ReasonToolOriginMismatch  Reason = "tool_origin_mismatch"
	ReasonToolDisabled        Reason = "tool_sessions_disabled"
	ReasonToolCodeMalformed   Reason = "tool_code_malformed"
	ReasonToolCodeMethod      Reason = "tool_code_method"
	ReasonToolCodeUnknown     Reason = "tool_code_unknown"
	ReasonToolCodeSession     Reason = "tool_code_session_mismatch"
	ReasonToolCodeOwner       Reason = "tool_code_owner_mismatch"
	ReasonToolCodeFramed      Reason = "tool_code_framed_off_tool_host"
	ReasonToolCookieMissing   Reason = "tool_cookie_missing"
	ReasonToolCookieDuplicate Reason = "tool_cookie_duplicate"
	ReasonToolCookieMalformed Reason = "tool_cookie_malformed"
	ReasonToolSessionUnknown  Reason = "tool_session_unknown"
	ReasonToolSessionMismatch Reason = "tool_session_mismatch"
	ReasonToolOwnerMismatch   Reason = "tool_owner_mismatch"
	ReasonToolSessionExpired  Reason = "tool_session_expired"
	ReasonToolSessionIdle     Reason = "tool_session_idle"
	ReasonToolLandingPathBad  Reason = "tool_landing_path_invalid"
	ReasonToolLandingURLBad   Reason = "tool_landing_url_invalid"
	// ReasonToolKernelStatusBad is a kernel status route that also names a
	// landing or admits by cookie, which the route renderer never writes.
	ReasonToolKernelStatusBad Reason = "tool_kernel_status_route_invalid"
	// ReasonToolKernelStatusMethod is a request to the kernel status route
	// other than a plain GET.
	ReasonToolKernelStatusMethod Reason = "tool_kernel_status_method"
)

// ToolRoute is what Envoy's route vouches for: the session the host serves
// and the subject of the user who owns it. A route sets at most one of
// LandingPath and LandingURL, which a session with a kernel identity uses
// so that signing in to the tool signs the kernel in too.
type ToolRoute struct {
	SessionID string
	OwnerSub  string
	// LandingPath is the path on the request's own host that a redeemed
	// sign-in code sends the browser to, instead of the URL the code
	// arrived on.
	LandingPath string
	// LandingURL is the absolute URL on the session's identity host that a
	// sign-in code redeemed here is chained to, with a new code for the
	// same grant.
	LandingURL string
	// CookieOnly marks a route that admits by session cookie alone: a
	// sign-in code is never looked for, let alone spent, on it.
	CookieOnly bool
	// KernelStatus marks the identity host's kernel status route, decided
	// by the owner's DPoP credentials instead of a cookie or a sign-in code.
	// It names no landing and is not cookie-only.
	KernelStatus bool
}

// ToolGrant is what a sign-in code was issued for: one session, one user.
type ToolGrant struct {
	SessionID string
	Subject   string
	// Framed marks a code issued for the tool host shown in the workspace's
	// frame. It is fixed when the code is issued, so nothing in the URL the
	// code arrives on can partition a cookie or skip the identity host.
	Framed bool
}

// ToolSession is the server-side state a session cookie names.
type ToolSession struct {
	SessionID  string
	Subject    string
	CreatedAt  time.Time
	LastUsedAt time.Time
	// ExpiresAt is the absolute end, CreatedAt plus ToolSessionMaxAge.
	ExpiresAt time.Time
}

// ValidToolSessionID reports whether id can name a tool host: an RFC 1123
// label short enough that "t-"+id and "k-"+id are each still one label.
func ValidToolSessionID(id string) bool {
	return len(id) <= maxToolSessionIDLen && toolSessionIDPattern.MatchString(id)
}

// IsToolRequest reports whether req must be decided as a tool host request:
// it carries any tool context extension, or its host's first label starts
// with "t-" or "k-". Matching generously is the safe direction: a
// tool-looking host without a tool route is refused on the tool path
// instead of being let through to DPoP, whose allow would forward a user
// token into the pod.
func IsToolRequest(req Request) bool {
	if hasToolExtension(req) {
		return true
	}
	label, _, _ := strings.Cut(strings.ToLower(req.Host), ".")
	return strings.HasPrefix(label, toolHostPrefix) || strings.HasPrefix(label, toolIdentityHostPrefix)
}

// hasToolExtension reports whether req carries any context extension only
// a tool route sets.
func hasToolExtension(req Request) bool {
	return req.ToolSessionID != "" || req.ToolOwnerSub != "" || req.ToolLandingPath != "" ||
		req.ToolLandingURL != "" || req.ToolCookieOnly || req.ToolKernelStatus
}

// PrecheckTool runs the checks that need no store: the route's extensions,
// the Host against the route, the landing URL against the Host, and the
// Origin a state-changing request must carry.
func PrecheckTool(req Request) (ToolRoute, error) {
	route := ToolRoute{
		SessionID:    req.ToolSessionID,
		OwnerSub:     req.ToolOwnerSub,
		LandingPath:  req.ToolLandingPath,
		LandingURL:   req.ToolLandingURL,
		CookieOnly:   req.ToolCookieOnly,
		KernelStatus: req.ToolKernelStatus,
	}
	if err := route.validate(); err != nil {
		return ToolRoute{}, err
	}
	if err := route.checkHost(req.Host); err != nil {
		return ToolRoute{}, err
	}
	if err := route.checkLandingURL(req.Host); err != nil {
		return ToolRoute{}, err
	}
	if needsOrigin(req) && req.Origin != "https://"+req.Host {
		return ToolRoute{}, NewError(ReasonToolOriginMismatch, "origin is not the tool host")
	}
	return route, nil
}

// checkHost requires host to be this route's session's tool host or
// identity host, and the identity host alone for the kernel status route.
// The route renderer puts that route nowhere else, and every path on the
// tool host belongs to the notebook, whose script runs on that origin, so
// a kernel status mark there is a misrendered route and is refused.
func (r ToolRoute) checkHost(host string) error {
	if !r.onHost(toolHostPrefix, host) && !r.onHost(toolIdentityHostPrefix, host) {
		return NewError(ReasonToolHostMismatch, "host is not the route's tool or identity host")
	}
	if r.KernelStatus && !r.onHost(toolIdentityHostPrefix, host) {
		return NewError(ReasonToolHostMismatch, "kernel status is served on the identity host alone")
	}
	return nil
}

// onHost reports whether host is prefix+sid of this route's session, under
// any domain: Envoy matched the whole name to the route's exact virtual
// host.
func (r ToolRoute) onHost(prefix, host string) bool {
	return strings.HasPrefix(strings.ToLower(host), prefix+r.SessionID+".")
}

func (r ToolRoute) validate() error {
	switch {
	case r.SessionID == "":
		return NewError(ReasonToolNotRouted, "no tool route for this host")
	case r.OwnerSub == "":
		return NewError(ReasonToolOwnerMissing, "tool route names no owner")
	case !ValidToolSessionID(r.SessionID):
		return NewError(ReasonToolSessionIDBad, "tool route's session ID is not a host label")
	}
	if err := r.validateKernelStatus(); err != nil {
		return err
	}
	return r.validateLandingPath()
}

// validateKernelStatus refuses a kernel status route that also names a
// landing or is cookie-only: the route would be decided one way and
// rendered for another, so neither is safe to pick.
func (r ToolRoute) validateKernelStatus() error {
	if r.KernelStatus && (r.LandingPath != "" || r.LandingURL != "" || r.CookieOnly) {
		return NewError(ReasonToolKernelStatusBad, "kernel status route names a landing or is cookie-only")
	}
	return nil
}

// validateLandingPath checks the landing path on its own; the landing URL
// also needs the request's host, so PrecheckTool checks it against that.
func (r ToolRoute) validateLandingPath() error {
	switch {
	case r.LandingPath == "":
		return nil
	case !validToolLandingPath(r.LandingPath):
		return NewError(ReasonToolLandingPathBad, "tool route's landing path is not a plain absolute path")
	case r.LandingURL != "":
		return NewError(ReasonToolLandingURLBad, "tool route names both a landing path and a landing URL")
	}
	return nil
}

// checkLandingURL requires the route's landing URL, if any, to name the
// session's identity host under the domain of host, the request's.
func (r ToolRoute) checkLandingURL(host string) error {
	if r.LandingURL == "" || validToolLandingURL(r.LandingURL, r.SessionID, host) {
		return nil
	}
	return NewError(ReasonToolLandingURLBad, "tool route's landing URL is not the session's identity host")
}

// validToolLandingURL reports whether u is exactly
// https://k-<sessionID>.<domain><path>, where domain is requestHost with its
// first label removed and path passes validToolLandingPath. That leaves no
// room for a port, user info, query or fragment, so the URL can only name a
// page on the session's own identity host under the gateway's domain.
func validToolLandingURL(u, sessionID, requestHost string) bool {
	rest, ok := strings.CutPrefix(u, toolLandingURLScheme)
	if !ok {
		return false
	}
	host, path, ok := strings.Cut(rest, "/")
	want := expectedToolIdentityHost(sessionID, requestHost)
	return ok && want != "" && host == want && validToolLandingPath("/"+path)
}

// expectedToolIdentityHost is the identity host of sessionID under requestHost's
// domain, or "" when requestHost has no domain or carries a port or user
// info, which a landing URL may not.
func expectedToolIdentityHost(sessionID, requestHost string) string {
	_, domain, _ := strings.Cut(strings.ToLower(requestHost), ".")
	if domain == "" || strings.ContainsAny(domain, ":@") {
		return ""
	}
	return toolIdentityHostPrefix + sessionID + "." + domain
}

// validToolLandingPath reports whether p is a plain absolute path that can
// only ever name a path on the tool host itself: not "//", which a browser
// would read as another host, and no "." or ".." segment.
func validToolLandingPath(p string) bool {
	if !toolLandingPathPattern.MatchString(p) || strings.HasPrefix(p, "//") {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// needsOrigin reports whether req could change state on the user's behalf,
// so must come from the tool's own page. SameSite=Lax still sends the cookie
// on a cross-site top-level GET, and a websocket handshake is a GET that
// browsers send cross-site with cookies, so neither SameSite nor the method
// alone protects them. Any Upgrade at all requires an Origin, which covers
// every spelling of websocket.
func needsOrigin(req Request) bool {
	if req.Upgrade != "" {
		return true
	}
	switch req.Method {
	case "GET", "HEAD", "OPTIONS":
		return false
	}
	return true
}

// ToolSignIn is a sign-in code found in a request's query, and the URL to
// send the browser to once it is redeemed: the route's landing URL when it
// names one, else its landing path on the request's host when it names
// one, otherwise the same URL without the code.
//
// Whether the code is framed is known only once it is spent, so a sign-in
// carries where either kind goes, and RedeemToolSignIn picks one.
type ToolSignIn struct {
	Code     string
	Location string
	// Chain is set when Location is the route's landing URL, on another
	// host: the browser holds no cookie there yet, so the redirect must
	// carry a new sign-in code for the same grant (ChainToolSignIn).
	Chain bool
	// FramedLocation is where a framed code sends the browser: the URL it
	// arrived on without the code. It is "" off a tool host, where a framed
	// code is refused.
	FramedLocation string
	// Framed is set once a framed code was redeemed: the redirect sets the
	// partitioned cookie, and goes to FramedLocation.
	Framed bool
}

// ChainToolSignIn is s with the new single-use code appended to its
// Location, the landing URL, which PrecheckTool has checked carries no
// query of its own. The code travels in toolCodeParam, so the identity
// host redeems it whatever cookie the browser already holds there.
func ChainToolSignIn(s ToolSignIn, code string) ToolSignIn {
	s.Location += "?" + toolCodeParam + "=" + code
	return s
}

// ParseToolSignIn looks for a sign-in code in toolCodeParam of req's query,
// for route, which PrecheckTool returned for req. found is false when there
// is none. A code is redeemed only by a plain GET, and must appear once and
// be well formed. Its redirect drops toolCodeParam alone, so every other
// parameter reaches the tool.
func ParseToolSignIn(req Request, route ToolRoute) (s ToolSignIn, found bool, err error) {
	path, query, _ := strings.Cut(req.Path, "?")
	codes, kept := splitQuery(query, toolCodeParam)
	if len(codes) == 0 {
		return ToolSignIn{}, false, nil
	}
	if req.Method != "GET" || req.Upgrade != "" {
		return ToolSignIn{}, true, NewError(ReasonToolCodeMethod, "sign-in code on a request other than a plain GET")
	}
	if len(codes) > 1 || !validToolToken(codes[0]) || !strings.HasPrefix(path, "/") {
		return ToolSignIn{}, true, NewError(ReasonToolCodeMalformed, "sign-in code or its URL is malformed")
	}
	return newToolSignIn(codes[0], req.Host, path, kept, route), true, nil
}

// newToolSignIn pairs code with where its redemption sends the browser: the
// route's landing URL, chained, when it names one, else toolLocation; and,
// for a framed code, framedToolLocation.
func newToolSignIn(code, host, path string, kept []string, route ToolRoute) ToolSignIn {
	s := ToolSignIn{Code: code, FramedLocation: framedToolLocation(host, path, kept)}
	if route.LandingURL != "" {
		s.Location, s.Chain = route.LandingURL, true
		return s
	}
	s.Location = toolLocation(host, path, kept, route.LandingPath)
	return s
}

// framedToolLocation is the URL a framed code arrived on, without the code,
// when host is a tool host, and "" otherwise. A framed sign-in ignores the
// route's landing: the landing URL is on the identity host, which refuses to
// be framed, and a landing path is only ever the identity host's.
func framedToolLocation(host, path string, kept []string) string {
	if !onToolHost(host) {
		return ""
	}
	return toolLocation(host, path, kept, "")
}

// onToolHost reports whether host's first label is a tool host's, not an
// identity host's.
func onToolHost(host string) bool {
	return strings.HasPrefix(strings.ToLower(host), toolHostPrefix)
}

// RedeemToolSignIn checks that g, the grant s's code was just spent for, may
// sign in on route, and returns s as g redeems it. A framed grant goes to
// s's FramedLocation, unchained, and is refused off a tool host: only a tool
// host is ever framed, so only a tool host ever sets a partitioned cookie.
func RedeemToolSignIn(s ToolSignIn, g ToolGrant, route ToolRoute) (ToolSignIn, error) {
	if err := CheckToolGrant(g, route); err != nil {
		return ToolSignIn{}, err
	}
	if !g.Framed {
		return s, nil
	}
	if s.FramedLocation == "" {
		return ToolSignIn{}, NewError(ReasonToolCodeFramed, "framed sign-in code off the tool host")
	}
	return ToolSignIn{Code: s.Code, Location: s.FramedLocation, FramedLocation: s.FramedLocation, Framed: true}, nil
}

// splitQuery returns the values of every key parameter in a raw query and
// the other parameters as they were, in order.
func splitQuery(query, key string) (values, kept []string) {
	if query == "" {
		return nil, nil
	}
	for part := range strings.SplitSeq(query, "&") {
		k, v, _ := strings.Cut(part, "=")
		if k == key {
			values = append(values, v)
			continue
		}
		kept = append(kept, part)
	}
	return values, kept
}

// toolLocation is the absolute URL of the tool host's path with the kept
// query parameters or, when the route names a landing path, of that path
// alone: the original path and query are dropped, since the landing page
// does not serve them. It is absolute so that no path, "//evil.example"
// say, can turn it into a redirect to another host. The Host is trusted:
// Envoy matched it to the tool's exact virtual host and PrecheckTool to the
// route, which also checked the landing path.
func toolLocation(host, path string, kept []string, landingPath string) string {
	if landingPath != "" {
		return "https://" + host + landingPath
	}
	loc := "https://" + host + path
	if len(kept) > 0 {
		loc += "?" + strings.Join(kept, "&")
	}
	return loc
}

// ParseToolCookie finds the session cookie in a raw Cookie header. It
// returns the session ID and the header with the session cookie removed,
// for the request the pod receives.
//
// Finding the session cookie splits on ';' and on ',': a value of ours
// contains neither, and Envoy joins repeated headers with ',', so ours may
// share a ';' segment with another cookie. The name is matched exactly: a
// cookie that differs only in case is not ours, so it can neither stand in
// for ours nor make ours look duplicated.
//
// Forwarding does not rebuild the header from those pieces. The pod's own
// cookies may carry ',' in their values, which RFC 6265 §4.1.1 forbids but
// apps set anyway, and splitting there would hand the pod two cookies for
// one. So only ours is cut out: a ';' segment without it is forwarded as
// sent, and one with it keeps the rest of its text as sent.
func ParseToolCookie(header string) (sessionID, rest string, err error) {
	var ours, kept []string
	for segment := range strings.SplitSeq(header, ";") {
		found, left := cutToolCookie(segment)
		ours = append(ours, found...)
		if left != "" {
			kept = append(kept, left)
		}
	}
	if err := oneToolCookie(ours); err != nil {
		return "", "", err
	}
	return ours[0], strings.Join(kept, "; "), nil
}

// cutToolCookie splits one ';' segment of a Cookie header into the values
// of the session cookies in it and the text left for the pod. A segment
// without one is left whole, trimmed, unless it holds nothing but
// separators. A segment with one keeps the text around it, ',' and all,
// as Envoy joined it, so a pod cookie whose value has a ',' stays whole
// even next to ours; the ',' that joined ours to it goes with ours.
func cutToolCookie(segment string) (ours []string, left string) {
	var others []string
	for part := range strings.SplitSeq(segment, ",") {
		if name, value, _ := strings.Cut(strings.TrimSpace(part), "="); strings.TrimSpace(name) == ToolCookieName {
			ours = append(ours, value)
			continue
		}
		others = append(others, part)
	}
	if len(ours) == 0 && strings.TrimFunc(segment, isCommaOrSpace) != "" {
		// A leading ',' is an Envoy join after an empty cookie and can
		// never start a cookie name; a trailing one may end a value.
		return nil, strings.TrimRightFunc(strings.TrimLeftFunc(segment, isCommaOrSpace), unicode.IsSpace)
	}
	return ours, strings.TrimFunc(strings.Join(others, ","), isCommaOrSpace)
}

func isCommaOrSpace(r rune) bool { return r == ',' || unicode.IsSpace(r) }

// oneToolCookie requires exactly one well-formed session cookie. Two or more
// mean the browser holds cookies the gateway did not set the way it sets
// them, and which one the pod or a later check would see is a guess.
func oneToolCookie(values []string) error {
	switch {
	case len(values) == 0:
		return NewError(ReasonToolCookieMissing, "no session cookie")
	case len(values) > 1:
		return NewError(ReasonToolCookieDuplicate, "more than one session cookie")
	case !validToolToken(values[0]):
		return NewError(ReasonToolCookieMalformed, "session cookie is malformed")
	}
	return nil
}

// validToolToken reports whether s is ToolTokenBytes random bytes encoded
// as unpadded base64url, the only shape the gateway issues.
func validToolToken(s string) bool {
	if len(s) != toolTokenLen {
		return false
	}
	return strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}

// ToolSetCookie is the Set-Cookie value that gives the browser sessionID.
// SameSite is Lax, not Strict: the browser arrives by a cross-site top-level
// navigation from the workspace and is redirected, and Strict would drop the
// cookie from that redirected request. It carries no Max-Age, so it ends with
// the browser session at the latest; the server enforces the real expiry.
func ToolSetCookie(sessionID string) string {
	return ToolCookieName + "=" + sessionID + "; Path=/; Secure; HttpOnly; SameSite=Lax"
}

// ToolFramedSetCookie is the Set-Cookie value a framed sign-in gives the
// browser. In a frame on the workspace, another site, a browser sends only
// a SameSite=None cookie, and keeps it only when it is Partitioned under the
// workspace's site. Only a framed sign-in gets it: Safari drops a
// partitioned cookie on a top-level navigation back from another site, which
// every other sign-in, the kernel's included, relies on.
func ToolFramedSetCookie(sessionID string) string {
	return ToolCookieName + "=" + sessionID + "; Path=/; Secure; HttpOnly; SameSite=None; Partitioned"
}

// setCookie is the Set-Cookie value s's redirect gives the browser.
func (s ToolSignIn) setCookie(sessionID string) string {
	if s.Framed {
		return ToolFramedSetCookie(sessionID)
	}
	return ToolSetCookie(sessionID)
}

// CheckToolGrant requires a redeemed code to have been issued for this
// route's session and this route's owner. The route is authoritative: the
// code was issued to whoever asked for it, and only here is it tied to the
// user the tool actually belongs to.
func CheckToolGrant(g ToolGrant, route ToolRoute) error {
	if g.SessionID != route.SessionID {
		return NewError(ReasonToolCodeSession, "sign-in code is for another tool session")
	}
	if g.Subject != route.OwnerSub {
		return NewError(ReasonToolCodeOwner, "sign-in code is for another user")
	}
	return nil
}

// NewToolSession is the session a grant redeemed at now starts.
func NewToolSession(g ToolGrant, now time.Time) ToolSession {
	return ToolSession{
		SessionID:  g.SessionID,
		Subject:    g.Subject,
		CreatedAt:  now,
		LastUsedAt: now,
		ExpiresAt:  now.Add(ToolSessionMaxAge),
	}
}

// ToolSessionLife is how long a session checked live at some instant lasts
// from then.
type ToolSessionLife struct {
	// Idle is how long the session may sit unused: the idle expiry, cut
	// short by the absolute one. It is the store's expiry for the session.
	Idle time.Duration
	// Left is how long until the session's absolute end, however busy it
	// is. It is the deadline of every stream the request opens.
	Left time.Duration
}

// CheckToolSession requires s to belong to the route's session and owner and
// to be live at now, and returns how long from now it lasts.
func CheckToolSession(s ToolSession, route ToolRoute, now time.Time) (ToolSessionLife, error) {
	if s.SessionID != route.SessionID {
		return ToolSessionLife{}, NewError(ReasonToolSessionMismatch, "session is for another tool session")
	}
	if s.Subject != route.OwnerSub {
		return ToolSessionLife{}, NewError(ReasonToolOwnerMismatch, "session belongs to another user")
	}
	return s.life(now)
}

// life applies both expiries. A session with no times at all is long
// expired.
func (s ToolSession) life(now time.Time) (ToolSessionLife, error) {
	end := s.end()
	if !now.Before(end) {
		return ToolSessionLife{}, NewError(ReasonToolSessionExpired, "session has reached its maximum age")
	}
	if !now.Before(s.LastUsedAt.Add(ToolSessionIdle)) {
		return ToolSessionLife{}, NewError(ReasonToolSessionIdle, "session has been idle too long")
	}
	left := end.Sub(now)
	return ToolSessionLife{Idle: min(ToolSessionIdle, left), Left: left}, nil
}

// NeedsTouch reports whether a request at now must record its use: when
// the recorded last use is ToolSessionTouchInterval old or more. A last use
// later than now, written by a replica whose clock runs ahead, is recorded
// again as well, so the lag stays bounded by the interval however far the
// clocks differ.
func (s ToolSession) NeedsTouch(now time.Time) bool {
	since := now.Sub(s.LastUsedAt)
	return since < 0 || since >= ToolSessionTouchInterval
}

// end is the session's absolute end: never later than CreatedAt plus
// ToolSessionMaxAge, whatever ExpiresAt says.
func (s ToolSession) end() time.Time {
	end := s.CreatedAt.Add(ToolSessionMaxAge)
	if s.ExpiresAt.Before(end) {
		return s.ExpiresAt
	}
	return end
}

// ToolStreamDeadlineHeader is the request header in which an allowed tool
// request names how long any stream it opens may last. The verifier checks
// a session only when a stream opens, so a websocket would otherwise outlive
// the session that let it in. Envoy reads this header as the stream's
// deadline on the tool route, capped at ToolSessionMaxAge, and the route
// strips it before the request goes upstream.
const ToolStreamDeadlineHeader = "grpc-timeout"

// toolStreamDeadline renders left as a grpc-timeout value: whole
// milliseconds with the unit "m", which Envoy parses only up to 8 digits.
// It rounds up, so a live session never names 0, on which Envoy would end
// the stream at once, and it is capped at ToolSessionMaxAge, 43200000m, so
// a session whose CreatedAt lies ahead of this replica's clock still names
// a value Envoy can parse.
func toolStreamDeadline(left time.Duration) string {
	left = min(max(left, 0), ToolSessionMaxAge)
	ms := (left + time.Millisecond - 1) / time.Millisecond
	return strconv.FormatInt(int64(ms), 10) + "m"
}

// toolCredentialHeaders are the request headers a tool host never forwards.
// The pod runs user code, so no user token may reach it: not the browser's
// Authorization or DPoP, not a Trino extra credential, and no Trino identity
// a client chose.
var toolCredentialHeaders = []string{
	"authorization",
	"dpop",
	trinoExtraCredentialHeader,
	"x-trino-user",
	"x-trino-original-user",
}

// ToolAllow is the Decision for a request whose session checked out with
// left until its absolute end. Unlike Allow it sets no credential. It
// replaces the Cookie header with otherCookies, the request's cookies
// without the session cookie, so the pod never sees the session ID; with no
// other cookies the header is removed. It sets ToolStreamDeadlineHeader to
// left, overwriting any value the client sent, so every stream the request
// opens ends with the session. A header is either set or removed, never
// both, because the order Envoy applies the two lists in could strip the
// gateway's own value.
func ToolAllow(subject, otherCookies string, left time.Duration) Decision {
	d := Decision{
		Allow:         true,
		Subject:       subject,
		SetHeaders:    map[string]string{ToolStreamDeadlineHeader: toolStreamDeadline(left)},
		RemoveHeaders: append([]string(nil), toolCredentialHeaders...),
	}
	if otherCookies == "" {
		d.RemoveHeaders = append(d.RemoveHeaders, "cookie")
	} else {
		d.SetHeaders["cookie"] = otherCookies
	}
	return d
}

// CheckToolKernelStatusMethod requires a kernel status request to be a
// plain GET. A CORS preflight is answered by Envoy before it asks the
// verifier, so an OPTIONS that gets here is refused like any other method.
func CheckToolKernelStatusMethod(req Request) error {
	if req.Method != "GET" || req.Upgrade != "" {
		return NewError(ReasonToolKernelStatusMethod, "kernel status is read by a plain GET alone")
	}
	return nil
}

// CheckToolKernelStatusOwner requires the verified token to be the route's
// owner's. The route is authoritative: a valid token of anyone else learns
// nothing about whose session this is or whether its kernel signed in.
func CheckToolKernelStatusOwner(token AccessToken, route ToolRoute) error {
	if token.Subject != route.OwnerSub {
		return NewError(ReasonToolOwnerMismatch, "access token belongs to another user")
	}
	return nil
}

// ToolKernelStatusAllow is the Decision for the owner's verified request to
// the kernel status route. It forwards no credential and sets no header:
// the identity container answers whether its kernel is signed in from its
// own state, so the token, the proof, the session cookie and every Trino
// credential are stripped.
func ToolKernelStatusAllow(subject string) Decision {
	return Decision{
		Allow:         true,
		Subject:       subject,
		RemoveHeaders: append(append([]string(nil), toolCredentialHeaders...), "cookie"),
	}
}

// ToolRedirect is the answer to a redeemed sign-in code: a 302 to the
// sign-in's location, setting the session cookie for the request's host,
// partitioned for a framed sign-in. The location never carries the code
// just spent; a chained one carries the new code for the identity host.
// no-store keeps the response, its Set-Cookie and any new code, out of
// every cache.
func ToolRedirect(subject string, s ToolSignIn, sessionID string) Decision {
	return Decision{
		Status:  statusFound,
		Reason:  ReasonToolSignedIn,
		Subject: subject,
		ResponseHeaders: map[string]string{
			"location":      s.Location,
			"set-cookie":    s.setCookie(sessionID),
			"cache-control": "no-store",
		},
	}
}

// ToolDeny is the Decision for a tool host request that failed with err. A
// dependency outage, the session store's or, on the kernel status route,
// the key source's or the replay store's, is a 503 under its own reason,
// which says nothing about any session; so is the replay quota's 429, which
// is about the caller's own subject. Both send the Retry-After err names.
// Every other failure is the same 403, whatever its cause, a credential
// problem included, so a refusal reveals neither whose host it is nor
// whether a session or code exists and never challenges for a credential;
// the cause goes to Cause for the log. An error without a Reason is still a
// 403 (fail closed).
func ToolDeny(err error) Decision {
	cause := ReasonOf(err)
	reason := ReasonToolAccessDenied
	headers := map[string]string{"cache-control": "no-store"}
	if s := cause.Status(); s == statusServiceUnavailable || s == statusTooManyRequests {
		reason = cause
		if after := retryAfterOf(err); after > 0 {
			headers["retry-after"] = retryAfterSeconds(after)
		}
	}
	return Decision{
		Status:          reason.Status(),
		Reason:          reason,
		Cause:           cause,
		ResponseHeaders: headers,
	}
}

// toolNoSessionScript is the whole script of the no-session page. It is a
// constant, so its CSP hash is one too, and it reads the workspace origin
// from the page rather than carrying it. It tells the frame's parent only
// that there is no session, and only when the parent is the workspace's
// origin: never "*", so no other page framing the tool host learns even
// that.
const toolNoSessionScript = `if (window.parent !== window) {` +
	` window.parent.postMessage({kind: "no-session"}, document.documentElement.dataset.workspaceOrigin); }`

// toolNoSessionScriptHash is the CSP source that admits toolNoSessionScript
// and no other script.
var toolNoSessionScriptHash = cspHash(toolNoSessionScript)

// cspHash is the CSP hash source for an inline script's exact text.
func cspHash(script string) string {
	sum := sha256.Sum256([]byte(script))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// toolNoSessionPage is the no-session page for the workspace at origin. It
// holds the script, the origin and one line for a person, and nothing about
// the request, its host or why it was refused.
func toolNoSessionPage(origin string) string {
	return `<!doctype html><html data-workspace-origin="` + html.EscapeString(origin) + `">` +
		`<head><meta charset="utf-8"><title>Not signed in</title></head>` +
		`<body><p>This tool session is not signed in here. Open it again from the workspace.</p>` +
		`<script>` + toolNoSessionScript + `</script></body></html>`
}

// toolNoSessionCSP lets the no-session page run its own script, load
// nothing, and be framed by the workspace at origin alone.
func toolNoSessionCSP(origin string) string {
	return "default-src 'none'; script-src " + toolNoSessionScriptHash +
		"; base-uri 'none'; form-action 'none'; frame-ancestors " + origin
}

// ToolFramedRefusal is d, the decision for req, with the no-session page
// for the workspace at workspaceOrigin when d refuses a framed navigation
// to a tool host: a plain GET, without Upgrade, whose Sec-Fetch-Dest is
// iframe. The page stays a 403, and every cause of the 403 gets the same
// page, so it reveals no more than the 403 does. Any other decision, the
// 503 of a store outage and every refusal on an identity host included, is
// returned as it is.
func ToolFramedRefusal(req Request, d Decision, workspaceOrigin string) Decision {
	if d.Reason != ReasonToolAccessDenied || !framedToolNavigation(req) {
		return d
	}
	headers := maps.Clone(d.ResponseHeaders)
	if headers == nil {
		headers = map[string]string{}
	}
	headers["cache-control"] = "no-store"
	headers["x-content-type-options"] = "nosniff"
	headers["referrer-policy"] = "no-referrer"
	headers["content-security-policy"] = toolNoSessionCSP(workspaceOrigin)
	d.ResponseHeaders = headers
	d.Body, d.ContentType = toolNoSessionPage(workspaceOrigin), "text/html; charset=utf-8"
	return d
}

// framedToolNavigation reports whether req is a browser loading a tool
// host's page into a frame.
func framedToolNavigation(req Request) bool {
	return req.SecFetchDest == "iframe" && req.Method == "GET" && req.Upgrade == "" && onToolHost(req.Host)
}
