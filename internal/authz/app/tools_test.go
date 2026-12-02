package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/domain"
	gateway "github.com/allodium-co/dataplane/internal/domain"
)

// --- fake tool session store ---

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type entry[T any] struct {
	v       T
	expires time.Time
}

// fakeToolStore behaves like the Valkey store on a test clock: entries
// expire after their ttl, SpendCode is GETDEL, and err fails every call.
type fakeToolStore struct {
	clock    *clock
	codes    map[string]entry[domain.ToolGrant]
	sessions map[string]entry[domain.ToolSession]
	err      error
	calls    int
	spends   int
	ttls     []time.Duration
}

func newFakeToolStore(c *clock) *fakeToolStore {
	return &fakeToolStore{clock: c, codes: map[string]entry[domain.ToolGrant]{}, sessions: map[string]entry[domain.ToolSession]{}}
}

func live[T any](m map[string]entry[T], k string, now time.Time) (T, bool) {
	e, ok := m[k]
	if !ok || !now.Before(e.expires) {
		var zero T
		return zero, false
	}
	return e.v, true
}

func (f *fakeToolStore) PutCode(_ context.Context, code string, g domain.ToolGrant, ttl time.Duration) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	if _, ok := live(f.codes, code, f.clock.t); ok {
		return errors.New("code exists")
	}
	f.ttls = append(f.ttls, ttl)
	f.codes[code] = entry[domain.ToolGrant]{g, f.clock.t.Add(ttl)}
	return nil
}

func (f *fakeToolStore) SpendCode(_ context.Context, code string) (domain.ToolGrant, bool, error) {
	f.calls++
	f.spends++
	if f.err != nil {
		return domain.ToolGrant{}, false, f.err
	}
	g, ok := live(f.codes, code, f.clock.t)
	delete(f.codes, code)
	return g, ok, nil
}

func (f *fakeToolStore) CreateSession(_ context.Context, id string, s domain.ToolSession, ttl time.Duration) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	f.ttls = append(f.ttls, ttl)
	f.sessions[id] = entry[domain.ToolSession]{s, f.clock.t.Add(ttl)}
	return nil
}

func (f *fakeToolStore) LoadSession(_ context.Context, id string) (domain.ToolSession, bool, error) {
	f.calls++
	if f.err != nil {
		return domain.ToolSession{}, false, f.err
	}
	s, ok := live(f.sessions, id, f.clock.t)
	return s, ok, nil
}

func (f *fakeToolStore) TouchSession(_ context.Context, id string, s domain.ToolSession, ttl time.Duration) (bool, error) {
	f.calls++
	if f.err != nil {
		return false, f.err
	}
	if _, ok := live(f.sessions, id, f.clock.t); !ok {
		return false, nil
	}
	f.ttls = append(f.ttls, ttl)
	f.sessions[id] = entry[domain.ToolSession]{s, f.clock.t.Add(ttl)}
	return true, nil
}

// vanishingStore loses a session between LoadSession and TouchSession.
type vanishingStore struct{ *fakeToolStore }

func (v vanishingStore) TouchSession(context.Context, string, domain.ToolSession, time.Duration) (bool, error) {
	return false, nil
}

// --- fixtures ---

const (
	toolSID          = "s1"
	toolOwner        = "user-42"
	toolHost         = "t-s1.dp.example.com"
	toolIdentityHost = "k-s1.dp.example.com"
	// toolLandingURL is what the route renderer sends on the tool route of
	// a session with a kernel identity.
	toolLandingURL = "https://" + toolIdentityHost + gateway.ToolKernelLoginPath
)

type toolRig struct {
	checker *Checker
	store   *fakeToolStore
	clock   *clock
	keys    *fakeKeys
	replay  *fakeReplay
	logs    *bytes.Buffer
}

func newToolRig(t *testing.T) *toolRig {
	t.Helper()
	r := &toolRig{clock: &clock{t: now}, keys: &fakeKeys{set: keySet()}, replay: &fakeReplay{}, logs: &bytes.Buffer{}}
	c, err := NewChecker(domain.Config{Issuer: issuer, Audience: audience, AllowedOrigin: origin}, r.keys, r.replay, r.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	c.log = slog.New(slog.NewTextHandler(r.logs, nil))
	r.store = newFakeToolStore(r.clock)
	if err := c.EnableToolSessions(r.store, nil); err != nil {
		t.Fatal(err)
	}
	r.checker = c
	return r
}

func toolReq(mod func(r *domain.Request)) domain.Request {
	r := domain.Request{Method: "GET", Host: toolHost, Path: "/", ToolSessionID: toolSID, ToolOwnerSub: toolOwner}
	if mod != nil {
		mod(&r)
	}
	return r
}

func (r *toolRig) issue(t *testing.T, subject, sid string) string {
	t.Helper()
	return r.issueAs(t, subject, sid, false)
}

// issueFramed is a code for the owner's session, issued for the tool host
// shown in the workspace's frame.
func (r *toolRig) issueFramed(t *testing.T) string {
	t.Helper()
	return r.issueAs(t, toolOwner, toolSID, true)
}

func (r *toolRig) issueAs(t *testing.T, subject, sid string, framed bool) string {
	t.Helper()
	code, err := r.checker.IssueSignInCode(t.Context(), subject, sid, framed)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// signIn redeems a fresh code for the owner and returns the session cookie.
func (r *toolRig) signIn(t *testing.T) string {
	t.Helper()
	code := r.issue(t, toolOwner, toolSID)
	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) { q.Path = "/?__allodium_code=" + code }))
	if d.Status != 302 {
		t.Fatalf("sign-in = %+v, want 302", d)
	}
	v, ok := strings.CutPrefix(d.ResponseHeaders["set-cookie"], domain.ToolCookieName+"=")
	if !ok {
		t.Fatalf("set-cookie = %q", d.ResponseHeaders["set-cookie"])
	}
	id, _, _ := strings.Cut(v, ";")
	return id
}

func withCookie(id string) func(r *domain.Request) {
	return func(r *domain.Request) { r.Cookie = domain.ToolCookieName + "=" + id }
}

func assertToolDenied(t *testing.T, d domain.Decision, cause domain.Reason) {
	t.Helper()
	if d.Allow || d.Status != 403 || d.Reason != domain.ReasonToolAccessDenied || d.Cause != cause {
		t.Fatalf("decision = %+v, want the 403 caused by %s", d, cause)
	}
}

// --- tests ---

func TestToolRedirect(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)

	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) { q.Path = "/nb/x?a=1&__allodium_code=" + code + "&b=2" }))

	if d.Allow || d.Status != 302 || d.Reason != domain.ReasonToolSignedIn || d.Subject != toolOwner {
		t.Fatalf("decision = %+v", d)
	}
	if got := d.ResponseHeaders["location"]; got != "https://"+toolHost+"/nb/x?a=1&b=2" {
		t.Fatalf("location = %q", got)
	}
	if got := d.ResponseHeaders["cache-control"]; got != "no-store" {
		t.Fatalf("cache-control = %q", got)
	}
	setCookie := d.ResponseHeaders["set-cookie"]
	value, attrs, _ := strings.Cut(setCookie, "; ")
	if attrs != "Path=/; Secure; HttpOnly; SameSite=Lax" {
		t.Fatalf("cookie attributes = %q", attrs)
	}
	id, ok := strings.CutPrefix(value, domain.ToolCookieName+"=")
	if !ok {
		t.Fatalf("cookie = %q", value)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(id); err != nil || len(raw) != 32 {
		t.Fatalf("session ID %q is not 32 bytes of base64url: %v", id, err)
	}
	if id == code {
		t.Fatal("the session ID must not be the code")
	}
	s, ok := r.store.sessions[id]
	if !ok {
		t.Fatal("no session stored under the cookie's ID")
	}
	want := domain.ToolSession{SessionID: toolSID, Subject: toolOwner, CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(12 * time.Hour)}
	if s.v != want || s.expires != now.Add(time.Hour) {
		t.Fatalf("stored session = %+v until %v", s.v, s.expires)
	}
}

// The identity host's catch-all route lands every sign-in on the kernel's
// login path on that host, dropping the URL the code arrived on, and the
// session works as any other afterwards.
func TestToolRedirectToTheLandingPath(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	landing := func(q *domain.Request) { q.Host, q.ToolLandingPath = toolIdentityHost, gateway.ToolKernelLoginPath }

	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		landing(q)
		q.Path = "/nb/x?a=1&__allodium_code=" + code + "&b=2"
	}))

	if d.Allow || d.Status != 302 || d.Reason != domain.ReasonToolSignedIn || d.Subject != toolOwner {
		t.Fatalf("decision = %+v", d)
	}
	if got, want := d.ResponseHeaders["location"], "https://"+toolIdentityHost+gateway.ToolKernelLoginPath; got != want {
		t.Fatalf("location = %q, want %q", got, want)
	}
	id, ok := strings.CutPrefix(strings.SplitN(d.ResponseHeaders["set-cookie"], ";", 2)[0], domain.ToolCookieName+"=")
	if !ok || len(r.store.sessions) != 1 {
		t.Fatalf("set-cookie = %q with %d sessions stored", d.ResponseHeaders["set-cookie"], len(r.store.sessions))
	}
	follow := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		landing(q)
		q.Path = gateway.ToolKernelLoginPath
		withCookie(id)(q)
	}))
	if !follow.Allow || follow.Subject != toolOwner {
		t.Fatalf("the redirected request = %+v, want allowed for the owner", follow)
	}
}

// On a cookie-only route, the identity host's kernel callback, a "code"
// query parameter is the IdP's authorization code on its way to the
// identity container: the request is decided by the session cookie alone,
// passed on with its query intact, and no sign-in code is looked up or
// spent.
func TestToolCookieOnlyRouteDecidesByCookie(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	signInCode := r.issue(t, toolOwner, toolSID)
	cookieOnly := func(path string) func(q *domain.Request) {
		return func(q *domain.Request) {
			q.Host = toolIdentityHost
			q.ToolCookieOnly = true
			q.Path = path
		}
	}
	callback := gateway.ToolKernelCallbackPath + "?state=s1&code=an-idp-authorization-code"

	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		cookieOnly(callback)(q)
		withCookie(id)(q)
	}))
	if !d.Allow || d.Subject != toolOwner {
		t.Fatalf("callback with the owner's cookie = %+v, want allowed", d)
	}

	d = r.checker.Check(t.Context(), toolReq(cookieOnly(callback)))
	assertToolDenied(t, d, domain.ReasonToolCookieMissing)

	// A well-formed sign-in code on a cookie-only route is not redeemed,
	// in the namespaced parameter or in "code": without the cookie it is
	// refused, and it stays unspent.
	for _, param := range []string{"__allodium_code", "code"} {
		d = r.checker.Check(t.Context(), toolReq(cookieOnly(gateway.ToolKernelCallbackPath+"?"+param+"="+signInCode)))
		assertToolDenied(t, d, domain.ReasonToolCookieMissing)
		if _, ok := r.store.codes[signInCode]; !ok {
			t.Fatalf("the sign-in code in %s was spent on a cookie-only route", param)
		}
	}
}

// identityRoute is the identity host's catch-all route: it redeems a
// sign-in code onto the kernel's login on that host.
func identityRoute(path string) func(q *domain.Request) {
	return func(q *domain.Request) {
		q.Host, q.ToolLandingPath, q.Path = toolIdentityHost, gateway.ToolKernelLoginPath, path
	}
}

// landingURLRoute is the tool route of a session with a kernel identity.
func landingURLRoute(path string) func(q *domain.Request) {
	return func(q *domain.Request) { q.ToolLandingURL, q.Path = toolLandingURL, path }
}

// sessionCookie is the session ID a sign-in's Set-Cookie gives the browser.
func sessionCookie(t *testing.T, d domain.Decision) string {
	t.Helper()
	first, attrs, _ := strings.Cut(d.ResponseHeaders["set-cookie"], "; ")
	id, ok := strings.CutPrefix(first, domain.ToolCookieName+"=")
	if !ok || attrs != "Path=/; Secure; HttpOnly; SameSite=Lax" {
		t.Fatalf("set-cookie = %q", d.ResponseHeaders["set-cookie"])
	}
	return id
}

// A sign-in code redeemed on the tool host of a session with a kernel
// identity sets the tool host's cookie and chains the browser to the
// identity host's login with a new code for the same grant. That code is
// redeemable once, on the identity host, for that host's own cookie, and
// lands on the login there.
func TestToolChainedSignIn(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)

	d := r.checker.Check(t.Context(), toolReq(landingURLRoute("/nb/x?a=1&__allodium_code="+code)))
	if d.Allow || d.Status != 302 || d.Reason != domain.ReasonToolSignedIn || d.Subject != toolOwner {
		t.Fatalf("tool host sign-in = %+v", d)
	}
	next, ok := strings.CutPrefix(d.ResponseHeaders["location"], toolLandingURL+"?__allodium_code=")
	if !ok {
		t.Fatalf("location = %q, want the landing URL with a code", d.ResponseHeaders["location"])
	}
	if raw, err := base64.RawURLEncoding.DecodeString(next); err != nil || len(raw) != 32 || next == code {
		t.Fatalf("chained code %q is not a new 32-byte base64url token: %v", next, err)
	}
	if got := d.ResponseHeaders["cache-control"]; got != "no-store" {
		t.Fatalf("cache-control = %q", got)
	}
	toolSession := sessionCookie(t, d)
	if s, ok := r.store.sessions[toolSession]; !ok || s.v.SessionID != toolSID || s.v.Subject != toolOwner {
		t.Fatalf("tool host session = %+v, %v", s, ok)
	}
	// The chained code is not framed: the identity host would refuse it.
	e, ok := r.store.codes[next]
	if !ok || e.v != (domain.ToolGrant{SessionID: toolSID, Subject: toolOwner}) || e.expires != now.Add(domain.ToolCodeTTL) {
		t.Fatalf("chained code stored as %+v until %v (%v), want the same grant for the code TTL", e.v, e.expires, ok)
	}
	if _, ok := r.store.codes[code]; ok {
		t.Fatal("the redeemed code is still stored")
	}

	follow := toolReq(identityRoute(gateway.ToolKernelLoginPath + "?__allodium_code=" + next))
	d = r.checker.Check(t.Context(), follow)
	if d.Status != 302 || d.Subject != toolOwner {
		t.Fatalf("identity host sign-in = %+v", d)
	}
	if got, want := d.ResponseHeaders["location"], "https://"+toolIdentityHost+gateway.ToolKernelLoginPath; got != want {
		t.Fatalf("identity host location = %q, want %q", got, want)
	}
	identitySession := sessionCookie(t, d)
	if identitySession == toolSession {
		t.Fatal("the identity host got the tool host's session")
	}
	if len(r.store.codes) != 0 {
		t.Fatalf("store holds %d codes after the identity host's sign-in, want none", len(r.store.codes))
	}

	assertToolDenied(t, r.checker.Check(t.Context(), follow), domain.ReasonToolCodeUnknown)

	callback := toolReq(func(q *domain.Request) {
		q.Host, q.ToolCookieOnly, q.Path = toolIdentityHost, true, gateway.ToolKernelCallbackPath+"?code=idp&state=s"
		withCookie(identitySession)(q)
	})
	if d := r.checker.Check(t.Context(), callback); !d.Allow || d.Subject != toolOwner {
		t.Fatalf("kernel callback with the identity host's cookie = %+v, want allowed", d)
	}
	for _, secret := range []string{code, next, toolSession, identitySession} {
		if strings.Contains(r.logs.String(), secret) {
			t.Fatal("log contains a code or session ID")
		}
	}
}

// A framed code redeemed on the tool host of a session with a kernel
// identity starts the session with a partitioned cookie and goes back to
// the URL it arrived on, without the code: it is not chained to the
// identity host, which refuses to be framed, and mints no code for it.
func TestToolFramedSignIn(t *testing.T) {
	r := newToolRig(t)
	code := r.issueFramed(t)

	d := r.checker.Check(t.Context(), toolReq(landingURLRoute("/nb/x?a=1&__allodium_code="+code+"&b=2")))
	if d.Allow || d.Status != 302 || d.Reason != domain.ReasonToolSignedIn || d.Subject != toolOwner {
		t.Fatalf("framed sign-in = %+v", d)
	}
	if got, want := d.ResponseHeaders["location"], "https://"+toolHost+"/nb/x?a=1&b=2"; got != want {
		t.Fatalf("location = %q, want %q", got, want)
	}
	if got := d.ResponseHeaders["cache-control"]; got != "no-store" {
		t.Fatalf("cache-control = %q", got)
	}
	first, attrs, _ := strings.Cut(d.ResponseHeaders["set-cookie"], "; ")
	id, ok := strings.CutPrefix(first, domain.ToolCookieName+"=")
	if !ok || attrs != "Path=/; Secure; HttpOnly; SameSite=None; Partitioned" {
		t.Fatalf("set-cookie = %q, want the partitioned session cookie", d.ResponseHeaders["set-cookie"])
	}
	if len(r.store.codes) != 0 {
		t.Fatalf("store holds %d codes, want none: a framed sign-in mints no chained code", len(r.store.codes))
	}
	want := domain.ToolSession{SessionID: toolSID, Subject: toolOwner, CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(domain.ToolSessionMaxAge)}
	if s, ok := r.store.sessions[id]; !ok || s.v != want {
		t.Fatalf("stored session = %+v (%v), want %+v", s.v, ok, want)
	}
	if follow := r.checker.Check(t.Context(), toolReq(withCookie(id))); !follow.Allow || follow.Subject != toolOwner {
		t.Fatalf("the redirected request = %+v, want allowed for the owner", follow)
	}
	if strings.Contains(r.logs.String(), code) || strings.Contains(r.logs.String(), id) {
		t.Fatal("log contains a code or session ID")
	}
}

// A framed code is redeemed on a tool host alone. On the identity host it
// is refused with the uniform 403, already spent, and starts no session, so
// only a tool host ever sets a partitioned cookie.
func TestToolFramedCodeIsRefusedOnTheIdentityHost(t *testing.T) {
	r := newToolRig(t)
	code := r.issueFramed(t)
	d := r.checker.Check(t.Context(), toolReq(identityRoute(gateway.ToolKernelLoginPath+"?__allodium_code="+code)))
	assertToolDenied(t, d, domain.ReasonToolCodeFramed)
	if _, ok := d.ResponseHeaders["set-cookie"]; ok {
		t.Fatalf("a refused framed code sets a cookie: %+v", d)
	}
	if len(r.store.codes) != 0 || len(r.store.sessions) != 0 {
		t.Fatalf("store holds %d codes and %d sessions, want the code spent and no session", len(r.store.codes), len(r.store.sessions))
	}
}

// A refused framed navigation to a tool host gets the no-session page for
// the checker's configured workspace origin; the same refusal on the
// identity host, or a store outage, is answered as any other.
func TestToolFramedRefusalGetsTheNoSessionPage(t *testing.T) {
	r := newToolRig(t)
	iframe := func(q *domain.Request) { q.SecFetchDest = "iframe" }

	d := r.checker.Check(t.Context(), toolReq(iframe))
	assertToolDenied(t, d, domain.ReasonToolCookieMissing)
	if d.ContentType != "text/html; charset=utf-8" || !strings.Contains(d.Body, `data-workspace-origin="`+origin+`"`) ||
		!strings.Contains(d.ResponseHeaders["content-security-policy"], "frame-ancestors "+origin) {
		t.Fatalf("decision = %+v, want the no-session page for %s", d, origin)
	}

	d = r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		iframe(q)
		q.Host = toolIdentityHost
	}))
	assertToolDenied(t, d, domain.ReasonToolCookieMissing)
	if d.Body != "" || d.ContentType != "" {
		t.Fatalf("identity host refusal = %+v, want no page", d)
	}

	id := r.signIn(t)
	r.store.err = errors.New("valkey: i/o timeout")
	d = r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		iframe(q)
		withCookie(id)(q)
	}))
	if d.Status != 503 || d.Body != "" {
		t.Fatalf("store outage = %+v, want the plain 503", d)
	}
}

// putFailingStore fails PutCode alone, so a sign-in code can be spent and
// a session created before minting the chained code fails.
type putFailingStore struct {
	*fakeToolStore
	putErr error
}

func (f putFailingStore) PutCode(context.Context, string, domain.ToolGrant, time.Duration) error {
	return f.putErr
}

func TestToolChainedSignInStoreOutage(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	if err := r.checker.EnableToolSessions(putFailingStore{r.store, errors.New("valkey: put timeout")}, nil); err != nil {
		t.Fatal(err)
	}
	d := r.checker.Check(t.Context(), toolReq(landingURLRoute("/?__allodium_code="+code)))
	if d.Allow || d.Status != 503 || d.Reason != domain.ReasonToolStoreUnavailable {
		t.Fatalf("decision = %+v, want 503", d)
	}
	if _, ok := d.ResponseHeaders["location"]; ok {
		t.Fatalf("a failed chain still redirects: %+v", d)
	}
	if _, ok := d.ResponseHeaders["set-cookie"]; ok {
		t.Fatalf("a failed chain still sets a cookie: %+v", d)
	}
	if !strings.Contains(r.logs.String(), "valkey: put timeout") || strings.Contains(r.logs.String(), code) {
		t.Fatalf("log = %s, want the store error and no code", r.logs.String())
	}
}

// randomFor yields n good reads of random bytes, then fails.
type randomFor struct{ n int }

func (r *randomFor) Read(b []byte) (int, error) {
	if r.n == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	r.n--
	for i := range b {
		b[i] = byte(i)
	}
	return len(b), nil
}

func TestToolChainedSignInRandomFailure(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	// One read for the session ID; the chained code's fails.
	if err := r.checker.EnableToolSessions(r.store, &randomFor{n: 1}); err != nil {
		t.Fatal(err)
	}
	if d := r.checker.Check(t.Context(), toolReq(landingURLRoute("/?__allodium_code="+code))); d.Status != 503 || d.Reason != domain.ReasonToolStoreUnavailable {
		t.Fatalf("decision = %+v, want 503", d)
	}
	if len(r.store.codes) != 0 {
		t.Fatalf("store holds %d codes, want none", len(r.store.codes))
	}
}

// A landing URL that names anything but the session's own identity host
// fails the route closed before any code is spent.
func TestToolBadLandingURLFailsClosed(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		q.ToolLandingURL, q.Path = "https://k-s2.dp.example.com"+gateway.ToolKernelLoginPath, "/?__allodium_code="+code
	}))
	assertToolDenied(t, d, domain.ReasonToolLandingURLBad)
	if len(r.store.codes) != 1 || len(r.store.sessions) != 0 {
		t.Fatalf("store holds %d codes and %d sessions, want the code unspent and no session", len(r.store.codes), len(r.store.sessions))
	}
}

// A route whose landing path could send the browser anywhere but a plain
// path on the tool host is refused outright, before any code is spent.
func TestToolBadLandingPathFailsClosed(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		q.ToolLandingPath = "//evil.example.com/"
		q.Path = "/?__allodium_code=" + code
	}))
	assertToolDenied(t, d, domain.ReasonToolLandingPathBad)
	if _, ok := d.ResponseHeaders["location"]; ok {
		t.Fatalf("a refusal carries a location: %+v", d)
	}
	if len(r.store.codes) != 1 || len(r.store.sessions) != 0 {
		t.Fatalf("store holds %d codes and %d sessions, want the code unspent and no session", len(r.store.codes), len(r.store.sessions))
	}
}

func TestToolCodeIsSpentOnce(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	req := toolReq(func(q *domain.Request) { q.Path = "/?__allodium_code=" + code })
	if d := r.checker.Check(t.Context(), req); d.Status != 302 {
		t.Fatalf("first redemption = %+v", d)
	}
	assertToolDenied(t, r.checker.Check(t.Context(), req), domain.ReasonToolCodeUnknown)
}

// A sign-in code is redeemed only by a plain GET: on any other request from
// the tool's own origin it is refused, with or without a live session, and
// stays unspent.
func TestToolCodeOnlyOnAPlainGet(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	cases := []struct {
		name string
		req  func(code string) func(q *domain.Request)
	}{
		{name: "POST", req: func(code string) func(q *domain.Request) {
			return func(q *domain.Request) {
				q.Method, q.Origin, q.Path = "POST", "https://"+toolHost, "/?__allodium_code="+code
			}
		}},
		{name: "websocket", req: func(code string) func(q *domain.Request) {
			return func(q *domain.Request) {
				q.Upgrade, q.Origin, q.Path = "websocket", "https://"+toolHost, "/?__allodium_code="+code
			}
		}},
		{name: "POST with a live session", req: func(code string) func(q *domain.Request) {
			return func(q *domain.Request) {
				withCookie(id)(q)
				q.Method, q.Origin, q.Path = "POST", "https://"+toolHost, "/?__allodium_code="+code
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code := r.issue(t, toolOwner, toolSID)
			spends := r.store.spends
			assertToolDenied(t, r.checker.Check(t.Context(), toolReq(tc.req(code))), domain.ReasonToolCodeMethod)
			if r.store.spends != spends {
				t.Fatal("a refused sign-in code was looked up")
			}
			if _, ok := r.store.codes[code]; !ok {
				t.Fatal("a refused sign-in code was spent")
			}
		})
	}
}

func TestToolCodeExpires(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	if got := r.store.ttls; !slices.Equal(got, []time.Duration{30 * time.Second}) {
		t.Fatalf("code ttl = %v, want 30s", got)
	}
	r.clock.t = r.clock.t.Add(30 * time.Second)
	assertToolDenied(t, r.checker.Check(t.Context(), toolReq(func(q *domain.Request) { q.Path = "/?__allodium_code=" + code })), domain.ReasonToolCodeUnknown)
}

func TestToolCodeForAnotherRoute(t *testing.T) {
	for _, tc := range []struct {
		name, subject, sid string
		cause              domain.Reason
	}{
		{name: "another session", subject: toolOwner, sid: "s2", cause: domain.ReasonToolCodeSession},
		{name: "another user", subject: "user-7", sid: toolSID, cause: domain.ReasonToolCodeOwner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newToolRig(t)
			code := r.issue(t, tc.subject, tc.sid)
			assertToolDenied(t, r.checker.Check(t.Context(), toolReq(func(q *domain.Request) { q.Path = "/?__allodium_code=" + code })), tc.cause)
			if len(r.store.codes) != 0 {
				t.Fatal("a code tried on the wrong route must be spent")
			}
			if len(r.store.sessions) != 0 {
				t.Fatal("no session may start from a code for another route")
			}
		})
	}
}

func TestToolAllow(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	r.clock.t = r.clock.t.Add(10 * time.Minute)

	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		q.Cookie = "theme=dark; " + domain.ToolCookieName + "=" + id + "; lang=sv"
		q.Authorization, q.DPoP = "DPoP a.b.c", "x.y.z"
	}))

	if !d.Allow || d.Subject != toolOwner {
		t.Fatalf("decision = %+v", d)
	}
	// Signed in at now, so 11h50m are left of the session's 12 hours.
	want := map[string]string{"cookie": "theme=dark; lang=sv", "grpc-timeout": "42600000m"}
	if !maps.Equal(d.SetHeaders, want) {
		t.Fatalf("SetHeaders = %v, want %v", d.SetHeaders, want)
	}
	for _, h := range []string{"authorization", "dpop", "x-trino-extra-credential", "x-trino-user", "x-trino-original-user"} {
		if !slices.Contains(d.RemoveHeaders, h) {
			t.Errorf("RemoveHeaders = %v lacks %s", d.RemoveHeaders, h)
		}
	}
	if slices.Contains(d.RemoveHeaders, "cookie") {
		t.Fatal("the cookie header is overwritten, so it must not also be removed")
	}
	s := r.store.sessions[id]
	if s.v.LastUsedAt != r.clock.t || s.expires != r.clock.t.Add(time.Hour) {
		t.Fatalf("session not touched: %+v until %v", s.v, s.expires)
	}
	if r.keys.calls != 0 || len(r.replay.keys) != 0 {
		t.Fatal("a tool request must never reach the DPoP checks")
	}
}

func TestToolAllowRemovesALoneCookie(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	d := r.checker.Check(t.Context(), toolReq(withCookie(id)))
	if !d.Allow || !slices.Contains(d.RemoveHeaders, "cookie") {
		t.Fatalf("decision = %+v, want the cookie header removed", d)
	}
	if _, ok := d.SetHeaders["cookie"]; ok {
		t.Fatalf("SetHeaders = %v, want no cookie", d.SetHeaders)
	}
}

// The store keeps a session for its idle hour, but a stream the request
// opens is told to end at the session's absolute age, which may be much
// sooner.
func TestToolAllowNamesTheSessionsAbsoluteEnd(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	r.clock.t = r.clock.t.Add(domain.ToolSessionTouchInterval)
	e := r.store.sessions[id]
	e.v.CreatedAt = r.clock.t.Add(90*time.Second - domain.ToolSessionMaxAge)
	e.v.ExpiresAt = r.clock.t.Add(90 * time.Second)
	r.store.sessions[id] = e

	d := r.checker.Check(t.Context(), toolReq(withCookie(id)))
	if !d.Allow {
		t.Fatalf("decision = %+v", d)
	}
	if got := d.SetHeaders[domain.ToolStreamDeadlineHeader]; got != "90000m" {
		t.Fatalf("%s = %q, want 90000m", domain.ToolStreamDeadlineHeader, got)
	}
	if slices.Contains(d.RemoveHeaders, domain.ToolStreamDeadlineHeader) {
		t.Fatalf("RemoveHeaders = %v, want the deadline set, not removed", d.RemoveHeaders)
	}
	if got := r.store.ttls[len(r.store.ttls)-1]; got != 90*time.Second {
		t.Fatalf("store ttl = %v, want the 90s left", got)
	}
}

func TestToolSessionExpiry(t *testing.T) {
	t.Run("idle", func(t *testing.T) {
		r := newToolRig(t)
		id := r.signIn(t)
		r.clock.t = r.clock.t.Add(time.Hour)
		assertToolDenied(t, r.checker.Check(t.Context(), toolReq(withCookie(id))), domain.ReasonToolSessionUnknown)
	})
	t.Run("kept alive by use, until the absolute age", func(t *testing.T) {
		r := newToolRig(t)
		id := r.signIn(t)
		for range 23 {
			r.clock.t = r.clock.t.Add(30 * time.Minute)
			if d := r.checker.Check(t.Context(), toolReq(withCookie(id))); !d.Allow {
				t.Fatalf("at %v: %+v", r.clock.t.Sub(now), d)
			}
		}
		// 11h30m in; the last touch may only reach 12h.
		if got := r.store.ttls[len(r.store.ttls)-1]; got != 30*time.Minute {
			t.Fatalf("ttl near the absolute age = %v, want 30m", got)
		}
		r.clock.t = r.clock.t.Add(30 * time.Minute)
		d := r.checker.Check(t.Context(), toolReq(withCookie(id)))
		if d.Allow || d.Cause != domain.ReasonToolSessionUnknown {
			t.Fatalf("at 12h: %+v", d)
		}
	})
	t.Run("absolute age enforced without the store's expiry", func(t *testing.T) {
		r := newToolRig(t)
		id := r.signIn(t)
		e := r.store.sessions[id]
		e.v.CreatedAt, e.v.ExpiresAt = now.Add(-12*time.Hour), now
		r.store.sessions[id] = e
		assertToolDenied(t, r.checker.Check(t.Context(), toolReq(withCookie(id))), domain.ReasonToolSessionExpired)
	})
}

func TestToolSessionRefusals(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	unknown := strings.Repeat("u", 43)
	cases := []struct {
		name  string
		req   func(q *domain.Request)
		cause domain.Reason
	}{
		{name: "missing cookie", req: func(*domain.Request) {}, cause: domain.ReasonToolCookieMissing},
		{name: "unknown cookie", req: withCookie(unknown), cause: domain.ReasonToolSessionUnknown},
		{name: "duplicate cookie", req: func(q *domain.Request) {
			q.Cookie = domain.ToolCookieName + "=" + id + "; " + domain.ToolCookieName + "=" + id
		}, cause: domain.ReasonToolCookieDuplicate},
		{name: "another owner's route", req: func(q *domain.Request) {
			withCookie(id)(q)
			q.ToolOwnerSub = "user-7"
		}, cause: domain.ReasonToolOwnerMismatch},
		{name: "another session's route", req: func(q *domain.Request) {
			withCookie(id)(q)
			q.ToolSessionID, q.Host = "s2", "t-s2.dp.example.com"
		}, cause: domain.ReasonToolSessionMismatch},
		{name: "POST without origin", req: func(q *domain.Request) {
			withCookie(id)(q)
			q.Method = "POST"
		}, cause: domain.ReasonToolOriginMismatch},
		{name: "websocket from the workspace", req: func(q *domain.Request) {
			withCookie(id)(q)
			q.Upgrade, q.Origin = "websocket", origin
		}, cause: domain.ReasonToolOriginMismatch},
		{name: "malformed code", req: func(q *domain.Request) { q.Path = "/?__allodium_code=x" }, cause: domain.ReasonToolCodeMalformed},
		{name: "malformed code with a live session", req: func(q *domain.Request) {
			withCookie(id)(q)
			q.Path = "/?__allodium_code=x"
		}, cause: domain.ReasonToolCodeMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertToolDenied(t, r.checker.Check(t.Context(), toolReq(tc.req)), tc.cause)
		})
	}
}

// A sign-in code in the namespaced parameter is a sign-in even from a
// browser with a live session: it is spent, a new session starts, and the
// redirect drops that parameter alone.
func TestToolNamespacedCodeWithALiveSession(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	code := r.issue(t, toolOwner, toolSID)

	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		withCookie(id)(q)
		q.Path = "/nb?a=1&__allodium_code=" + code + "&b=2"
	}))
	if d.Status != 302 || d.Reason != domain.ReasonToolSignedIn {
		t.Fatalf("decision = %+v, want the sign-in's 302", d)
	}
	if got, want := d.ResponseHeaders["location"], "https://"+toolHost+"/nb?a=1&b=2"; got != want {
		t.Fatalf("location = %q, want %q", got, want)
	}
	if fresh := sessionCookie(t, d); fresh == id {
		t.Fatal("the sign-in kept the old session")
	}
	if _, ok := r.store.codes[code]; ok {
		t.Fatal("the sign-in code was not spent")
	}
}

// Reopening the tool from the workspace with a live session on the tool
// route of a session with a kernel identity chains to the identity host
// with a new namespaced code, so a signed-out kernel is signed back in.
func TestToolNamespacedCodeWithALiveSessionChainsToTheIdentityHost(t *testing.T) {
	r := newToolRig(t)
	id := r.signInOn(t, landingURLRoute("/"))
	code := r.issue(t, toolOwner, toolSID)

	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		landingURLRoute("/?__allodium_code=" + code)(q)
		withCookie(id)(q)
	}))
	next, ok := strings.CutPrefix(d.ResponseHeaders["location"], toolLandingURL+"?__allodium_code=")
	if d.Status != 302 || !ok {
		t.Fatalf("decision = %+v, want a 302 to the landing URL with a namespaced code", d)
	}
	if fresh := sessionCookie(t, d); fresh == id {
		t.Fatal("the sign-in kept the old session")
	}
	if e, ok := r.store.codes[next]; !ok || e.v != (domain.ToolGrant{SessionID: toolSID, Subject: toolOwner}) {
		t.Fatalf("chained code stored as %+v (%v), want the same grant", e.v, ok)
	}
	if _, ok := r.store.codes[code]; ok {
		t.Fatal("the sign-in code was not spent")
	}
}

// With both names in the query the namespaced one is the sign-in, and the
// tool's own "code" survives the redirect, unspent even when it happens to
// be a live sign-in code.
func TestToolNamespacedCodeKeepsTheToolsCode(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	other := r.issue(t, toolOwner, toolSID)

	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		q.Path = "/cb?code=" + other + "&__allodium_code=" + code + "&state=s"
	}))
	if d.Status != 302 {
		t.Fatalf("decision = %+v, want 302", d)
	}
	if got, want := d.ResponseHeaders["location"], "https://"+toolHost+"/cb?code="+other+"&state=s"; got != want {
		t.Fatalf("location = %q, want %q", got, want)
	}
	if _, ok := r.store.codes[other]; !ok {
		t.Fatal("the tool's code was spent as a sign-in code")
	}
}

// With a live session a "code" is the tool's own, whatever its value: an
// OAuth callback's, a malformed or duplicated one, one on a POST or a
// websocket, even one that happens to be a live sign-in code. The request
// is allowed with its query untouched, and the store is asked for nothing
// but the session.
func TestToolLiveSessionKeepsTheToolsCode(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	live := r.issue(t, toolOwner, toolSID)
	cases := []struct {
		name string
		req  func(q *domain.Request)
	}{
		{name: "an OAuth code", req: func(q *domain.Request) { q.Path = "/oauth/callback?code=an-oauth-code&state=xyz" }},
		{name: "a live sign-in code", req: func(q *domain.Request) { q.Path = "/oauth/callback?code=" + live + "&state=xyz" }},
		{name: "a malformed code", req: func(q *domain.Request) { q.Path = "/?code=x" }},
		{name: "two codes", req: func(q *domain.Request) { q.Path = "/?code=a&code=b" }},
		{name: "a POST from the tool's page", req: func(q *domain.Request) {
			q.Method, q.Origin, q.Path = "POST", "https://"+toolHost, "/api?code="+live
		}},
		{name: "a websocket from the tool's page", req: func(q *domain.Request) {
			q.Upgrade, q.Origin, q.Path = "websocket", "https://"+toolHost, "/ws?code="+live
		}},
		{name: "a live sign-in code on the tool route of a session with a kernel identity", req: landingURLRoute("/cb?code=" + live)},
		{name: "a live sign-in code on the identity host's login", req: identityRoute(gateway.ToolKernelLoginPath + "?code=" + live)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := toolReq(func(q *domain.Request) {
				tc.req(q)
				if q.Host == toolIdentityHost {
					withCookie(r.signInOn(t, identityRoute("/")))(q)
					return
				}
				withCookie(id)(q)
			})
			calls, spends := r.store.calls, r.store.spends
			d := r.checker.Check(t.Context(), req)
			if !d.Allow || d.Status != 0 || d.Subject != toolOwner || len(d.ResponseHeaders) != 0 {
				t.Fatalf("decision = %+v, want allowed as it came", d)
			}
			if _, ok := d.SetHeaders[":path"]; ok {
				t.Fatalf("the allow rewrites the path: %+v", d.SetHeaders)
			}
			// The session was used just now, so it needs no touch: the load
			// is the only store call.
			if r.store.calls-calls != 1 || r.store.spends != spends {
				t.Fatalf("%d store calls, %d spends; want the load alone", r.store.calls-calls, r.store.spends-spends)
			}
			if _, ok := r.store.codes[live]; !ok {
				t.Fatal("the tool's code was spent as a sign-in code")
			}
		})
	}
}

// Without a live session a "code" is the tool's own too: the request gets
// the cookie's refusal, never a sign-in or a sign-in code's refusal, and
// the store is never asked to spend it, not even when it is a live sign-in
// code on a plain GET.
func TestToolCodeWithoutALiveSessionGetsTheCookiesRefusal(t *testing.T) {
	unknown := domain.ToolCookieName + "=" + strings.Repeat("u", 43)
	cases := []struct {
		name  string
		req   func(q *domain.Request, live string)
		cause domain.Reason
	}{
		{name: "a live sign-in code without a cookie", req: func(q *domain.Request, live string) {
			q.Path = "/cb?code=" + live + "&state=s"
		}, cause: domain.ReasonToolCookieMissing},
		{name: "a live sign-in code with an unknown cookie", req: func(q *domain.Request, live string) {
			q.Cookie, q.Path = unknown, "/cb?code="+live+"&state=s"
		}, cause: domain.ReasonToolSessionUnknown},
		{name: "a live sign-in code with a malformed cookie", req: func(q *domain.Request, live string) {
			q.Cookie, q.Path = domain.ToolCookieName+"=x", "/?code="+live
		}, cause: domain.ReasonToolCookieMalformed},
		{name: "a malformed code without a cookie", req: func(q *domain.Request, _ string) {
			q.Path = "/?code=x"
		}, cause: domain.ReasonToolCookieMissing},
		{name: "a live sign-in code on the tool route of a session with a kernel identity", req: func(q *domain.Request, live string) {
			landingURLRoute("/?code=" + live)(q)
		}, cause: domain.ReasonToolCookieMissing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newToolRig(t)
			live := r.issue(t, toolOwner, toolSID)
			d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) { tc.req(q, live) }))
			assertToolDenied(t, d, tc.cause)
			if r.store.spends != 0 {
				t.Fatalf("the store was asked to spend %d codes", r.store.spends)
			}
			if _, ok := r.store.codes[live]; !ok {
				t.Fatal("the tool's code was spent as a sign-in code")
			}
		})
	}
}

// signInOn redeems a fresh code for the owner on the route route sets up
// and returns the session cookie it gives.
func (r *toolRig) signInOn(t *testing.T, route func(q *domain.Request)) string {
	t.Helper()
	code := r.issue(t, toolOwner, toolSID)
	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		route(q)
		q.Path = "/?__allodium_code=" + code
	}))
	if d.Status != 302 {
		t.Fatalf("sign-in = %+v, want 302", d)
	}
	return sessionCookie(t, d)
}

// loadFailingStore fails LoadSession alone, so a sign-in code could still
// be spent after the cookie's session failed to load.
type loadFailingStore struct {
	*fakeToolStore
	loadErr error
}

func (f loadFailingStore) LoadSession(context.Context, string) (domain.ToolSession, bool, error) {
	return domain.ToolSession{}, false, f.loadErr
}

// A store outage while loading the cookie's session is a 503 and nothing
// else: a "code" in the query, even a live sign-in code, is not spent.
func TestToolCodeWaitsOutAStoreOutage(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	code := r.issue(t, toolOwner, toolSID)
	if err := r.checker.EnableToolSessions(loadFailingStore{r.store, errors.New("valkey: i/o timeout")}, nil); err != nil {
		t.Fatal(err)
	}
	spends := r.store.spends
	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		withCookie(id)(q)
		q.Path = "/?code=" + code
	}))
	if d.Allow || d.Status != 503 || d.Reason != domain.ReasonToolStoreUnavailable {
		t.Fatalf("decision = %+v, want 503", d)
	}
	if _, ok := r.store.codes[code]; !ok || r.store.spends != spends {
		t.Fatal("the code was spent during a store outage")
	}
	if !strings.Contains(r.logs.String(), "valkey: i/o timeout") {
		t.Fatalf("store error not logged: %s", r.logs.String())
	}
}

func TestToolSessionVanishesBeforeTouch(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	r.clock.t = r.clock.t.Add(domain.ToolSessionTouchInterval)
	if err := r.checker.EnableToolSessions(vanishingStore{r.store}, nil); err != nil {
		t.Fatal(err)
	}
	assertToolDenied(t, r.checker.Check(t.Context(), toolReq(withCookie(id))), domain.ReasonToolSessionUnknown)
}

// A resume writes the session's use at most once per touch interval: one
// sooner is allowed on the load alone and leaves the stored session and
// its expiry as they were.
func TestToolResumeTouchesOncePerInterval(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	signedIn := r.store.sessions[id]

	r.clock.t = now.Add(domain.ToolSessionTouchInterval - time.Second)
	calls, writes := r.store.calls, len(r.store.ttls)
	d := r.checker.Check(t.Context(), toolReq(withCookie(id)))
	if !d.Allow || d.SetHeaders[domain.ToolStreamDeadlineHeader] != "43141000m" {
		t.Fatalf("within the interval: %+v, want allowed until the absolute end", d)
	}
	if r.store.calls != calls+1 || len(r.store.ttls) != writes || r.store.sessions[id] != signedIn {
		t.Fatalf("within the interval: %d store calls, session %+v; want the load alone", r.store.calls-calls, r.store.sessions[id])
	}

	r.clock.t = now.Add(domain.ToolSessionTouchInterval)
	if d := r.checker.Check(t.Context(), toolReq(withCookie(id))); !d.Allow {
		t.Fatalf("at the interval: %+v", d)
	}
	s := r.store.sessions[id]
	if !s.v.LastUsedAt.Equal(r.clock.t) || !s.expires.Equal(r.clock.t.Add(domain.ToolSessionIdle)) {
		t.Fatalf("at the interval: session %+v until %v, want touched", s.v, s.expires)
	}
}

func TestToolWebsocketFromItsOwnPage(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		withCookie(id)(q)
		q.Upgrade, q.Origin = "websocket", "https://"+toolHost
	}))
	if !d.Allow {
		t.Fatalf("decision = %+v", d)
	}
}

func TestToolDispatch(t *testing.T) {
	cases := []struct {
		name  string
		host  string
		req   func(r *domain.Request)
		cause domain.Reason
	}{
		{name: "t- host without extensions", host: toolHost, cause: domain.ReasonToolNotRouted},
		{name: "tool extensions with an empty owner", host: toolHost, req: func(r *domain.Request) {
			r.ToolSessionID = toolSID
		}, cause: domain.ReasonToolOwnerMissing},
		{name: "warehouse host with tool extensions", req: func(r *domain.Request) {
			r.ToolSessionID, r.ToolOwnerSub = toolSID, "user-42"
		}, cause: domain.ReasonToolHostMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newToolRig(t)
			// A request with valid DPoP credentials for its host: on the
			// DPoP path it would be allowed with the user's token forwarded.
			req := scenario{host: tc.host, req: tc.req}.build(t)
			assertToolDenied(t, r.checker.Check(t.Context(), req), tc.cause)
			if r.keys.calls != 0 || len(r.replay.keys) != 0 || r.store.calls != 0 {
				t.Fatal("a refused tool request must touch no key set, replay store or session store")
			}
		})
	}
}

func TestWarehouseIgnoresToolCookie(t *testing.T) {
	r := newToolRig(t)
	req := scenario{req: func(q *domain.Request) { q.Cookie = domain.ToolCookieName + "=" + strings.Repeat("k", 43) }}.build(t)
	d := r.checker.Check(t.Context(), req)
	assertAllowed(t, d, req)
	if r.store.calls != 0 {
		t.Fatal("a warehouse request must not consult the tool session store")
	}
}

func TestToolSessionsNotEnabled(t *testing.T) {
	c := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{})
	assertToolDenied(t, c.Check(t.Context(), toolReq(withCookie(strings.Repeat("k", 43)))), domain.ReasonToolDisabled)
	if _, err := c.IssueSignInCode(t.Context(), toolOwner, toolSID, false); !errors.Is(err, ErrToolSessionsDisabled) {
		t.Fatalf("IssueSignInCode err = %v", err)
	}
}

func TestToolStoreOutage(t *testing.T) {
	r := newToolRig(t)
	id := r.signIn(t)
	code := r.issue(t, toolOwner, toolSID)
	r.store.err = errors.New("valkey: i/o timeout")
	for name, req := range map[string]domain.Request{
		"session": toolReq(withCookie(id)),
		"code":    toolReq(func(q *domain.Request) { q.Path = "/?__allodium_code=" + code }),
	} {
		t.Run(name, func(t *testing.T) {
			r.logs.Reset()
			// Past the window in which a repeated outage is logged once.
			r.clock.t = r.clock.t.Add(logEvery)
			d := r.checker.Check(t.Context(), req)
			if d.Allow || d.Status != 503 || d.Reason != domain.ReasonToolStoreUnavailable {
				t.Fatalf("decision = %+v, want 503", d)
			}
			if !strings.Contains(r.logs.String(), "valkey: i/o timeout") {
				t.Fatalf("store error not logged: %s", r.logs.String())
			}
			for _, secret := range []string{id, code} {
				if strings.Contains(r.logs.String(), secret) {
					t.Fatal("log contains a session ID or code")
				}
			}
		})
	}
	if _, err := r.checker.IssueSignInCode(t.Context(), toolOwner, toolSID, false); err == nil || errors.Is(err, ErrInvalidToolGrant) {
		t.Fatalf("IssueSignInCode err = %v, want a store error", err)
	}
}

// failingStore fails CreateSession alone, after a code was spent.
type failingStore struct {
	*fakeToolStore
	createErr error
}

func (f failingStore) CreateSession(context.Context, string, domain.ToolSession, time.Duration) error {
	return f.createErr
}

func TestToolCreateSessionOutage(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	if err := r.checker.EnableToolSessions(failingStore{r.store, errors.New("valkey: down")}, nil); err != nil {
		t.Fatal(err)
	}
	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) { q.Path = "/?__allodium_code=" + code }))
	if d.Status != 503 {
		t.Fatalf("decision = %+v, want 503", d)
	}
}

func TestToolRandomFailure(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	if err := r.checker.EnableToolSessions(r.store, iotestErrReader{}); err != nil {
		t.Fatal(err)
	}
	if d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) { q.Path = "/?__allodium_code=" + code })); d.Status != 503 {
		t.Fatalf("redeem with a failed random source = %+v, want 503", d)
	}
	if _, err := r.checker.IssueSignInCode(t.Context(), toolOwner, toolSID, false); domain.ReasonOf(err) != domain.ReasonToolStoreUnavailable {
		t.Fatalf("IssueSignInCode err = %v", err)
	}
}

type iotestErrReader struct{}

func (iotestErrReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestIssueSignInCode(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	if raw, err := base64.RawURLEncoding.DecodeString(code); err != nil || len(raw) != 32 {
		t.Fatalf("code %q is not 32 bytes of base64url: %v", code, err)
	}
	e := r.store.codes[code]
	if e.v != (domain.ToolGrant{SessionID: toolSID, Subject: toolOwner}) || e.expires != now.Add(30*time.Second) {
		t.Fatalf("stored grant = %+v until %v", e.v, e.expires)
	}
	if other := r.issue(t, toolOwner, toolSID); other == code {
		t.Fatal("two codes must differ")
	}
}

func TestIssueSignInCodeFramed(t *testing.T) {
	r := newToolRig(t)
	code := r.issueFramed(t)
	if e := r.store.codes[code]; e.v != (domain.ToolGrant{SessionID: toolSID, Subject: toolOwner, Framed: true}) {
		t.Fatalf("stored grant = %+v, want it framed", e.v)
	}
}

func TestIssueSignInCodeRejectsBadInput(t *testing.T) {
	r := newToolRig(t)
	for _, tc := range []struct{ subject, sid string }{
		{"", toolSID},
		{toolOwner, ""},
		{toolOwner, "S1"},
		{toolOwner, "s1.evil"},
		{toolOwner, strings.Repeat("a", 62)},
	} {
		if _, err := r.checker.IssueSignInCode(t.Context(), tc.subject, tc.sid, true); !errors.Is(err, ErrInvalidToolGrant) {
			t.Errorf("IssueSignInCode(%q, %q) err = %v", tc.subject, tc.sid, err)
		}
	}
	if r.store.calls != 0 {
		t.Fatal("a refused grant must not reach the store")
	}
}

// kernelStatusRead is the workspace reading the kernel status route on
// session s1's identity host: a GET from the workspace's origin with the
// owner's DPoP-bound token and a proof for that URL. Its fields change it
// the way scenario's do, after those defaults.
type kernelStatusRead struct {
	token    func(c map[string]any)
	proof    func(c map[string]any)
	proofKey *ecdsa.PrivateKey
	req      func(r *domain.Request)
}

func (k kernelStatusRead) build(t *testing.T) domain.Request {
	t.Helper()
	return scenario{
		host:     toolIdentityHost,
		token:    k.token,
		proofKey: k.proofKey,
		proof: func(c map[string]any) {
			c["htm"], c["htu"] = "GET", "https://"+toolIdentityHost+gateway.ToolKernelStatusPath
			if k.proof != nil {
				k.proof(c)
			}
		},
		req: func(r *domain.Request) {
			r.Method, r.Path = "GET", gateway.ToolKernelStatusPath
			r.ToolSessionID, r.ToolOwnerSub, r.ToolKernelStatus = toolSID, toolOwner, true
			if k.req != nil {
				k.req(r)
			}
		},
	}.build(t)
}

// The owner's own read is allowed and forwards nothing it brought: the
// identity container answers from its own state, so it gets no token,
// proof, cookie or Trino credential, and the gateway adds none.
func TestToolKernelStatusAllowsTheOwner(t *testing.T) {
	r := newToolRig(t)
	req := kernelStatusRead{req: func(q *domain.Request) {
		q.Cookie = "theme=dark; " + domain.ToolCookieName + "=" + strings.Repeat("k", 43)
	}}.build(t)

	d := r.checker.Check(t.Context(), req)

	if !d.Allow || d.Status != 0 || d.Subject != toolOwner {
		t.Fatalf("decision = %+v, want allowed for the owner", d)
	}
	if len(d.SetHeaders) != 0 {
		t.Fatalf("SetHeaders = %v, want nothing forwarded", d.SetHeaders)
	}
	for _, h := range []string{"authorization", "dpop", "cookie", "x-trino-extra-credential", "x-trino-user", "x-trino-original-user"} {
		if !slices.Contains(d.RemoveHeaders, h) {
			t.Errorf("RemoveHeaders = %v lacks %s", d.RemoveHeaders, h)
		}
	}
	if len(r.replay.keys) != 1 {
		t.Fatalf("replay store consulted %d times, want the proof claimed once", len(r.replay.keys))
	}
	if r.store.calls != 0 {
		t.Fatal("the kernel status route must never consult the tool session store")
	}
}

// Every refusal on the kernel status route is the tool host's 403 without
// a challenge, whatever its cause, and none of them touches the session
// store.
func TestToolKernelStatusRefusals(t *testing.T) {
	identityOrigin := "https://" + toolIdentityHost
	cases := []struct {
		name  string
		read  kernelStatusRead
		cause domain.Reason
	}{
		{name: "another user's valid token", read: kernelStatusRead{token: setClaim("sub", "user-7")}, cause: domain.ReasonToolOwnerMismatch},
		{name: "a token without sub", read: kernelStatusRead{token: func(c map[string]any) { delete(c, "sub") }}, cause: domain.ReasonToolOwnerMismatch},
		{name: "no token", read: kernelStatusRead{req: func(q *domain.Request) { q.Authorization = "" }}, cause: domain.ReasonMissingToken},
		{name: "no proof", read: kernelStatusRead{req: func(q *domain.Request) { q.DPoP = "" }}, cause: domain.ReasonProofMissing},
		{name: "a bearer token", read: kernelStatusRead{req: func(q *domain.Request) {
			q.Authorization = "Bearer " + q.Authorization[len("DPoP "):]
		}}, cause: domain.ReasonBadAuthScheme},
		{name: "an expired token", read: kernelStatusRead{token: setClaim("exp", now.Add(-time.Minute).Unix())}, cause: domain.ReasonTokenExpired},
		{name: "another audience", read: kernelStatusRead{token: setClaim("aud", "other-service")}, cause: domain.ReasonTokenAudience},
		{name: "a proof by another key", read: kernelStatusRead{proofKey: loadKeys().other}, cause: domain.ReasonProofKeyMismatch},
		{name: "a proof for the tool host", read: kernelStatusRead{proof: setClaim("htu", "https://"+toolHost+gateway.ToolKernelStatusPath)}, cause: domain.ReasonProofHTU},
		{name: "a proof for POST", read: kernelStatusRead{proof: setClaim("htm", "POST")}, cause: domain.ReasonProofHTM},
		{name: "a foreign origin", read: kernelStatusRead{req: func(q *domain.Request) { q.Origin = "https://evil.example.com" }}, cause: domain.ReasonOriginMismatch},
		{name: "the identity host's own origin", read: kernelStatusRead{req: func(q *domain.Request) { q.Origin = identityOrigin }}, cause: domain.ReasonOriginMismatch},
		{name: "POST from the workspace", read: kernelStatusRead{proof: setClaim("htm", "POST"), req: func(q *domain.Request) { q.Method = "POST" }}, cause: domain.ReasonToolOriginMismatch},
		{name: "POST from the identity host", read: kernelStatusRead{proof: setClaim("htm", "POST"), req: func(q *domain.Request) {
			q.Method, q.Origin = "POST", identityOrigin
		}}, cause: domain.ReasonToolKernelStatusMethod},
		{name: "OPTIONS past the CORS filter", read: kernelStatusRead{proof: setClaim("htm", "OPTIONS"), req: func(q *domain.Request) { q.Method = "OPTIONS" }}, cause: domain.ReasonToolKernelStatusMethod},
		{name: "the tool host instead of the identity host", read: kernelStatusRead{
			proof: setClaim("htu", "https://"+toolHost+gateway.ToolKernelStatusPath),
			req:   func(q *domain.Request) { q.Host = toolHost },
		}, cause: domain.ReasonToolHostMismatch},
		{name: "with a landing path", read: kernelStatusRead{req: func(q *domain.Request) { q.ToolLandingPath = gateway.ToolKernelLoginPath }}, cause: domain.ReasonToolKernelStatusBad},
		{name: "with a landing URL", read: kernelStatusRead{req: func(q *domain.Request) { q.ToolLandingURL = toolLandingURL }}, cause: domain.ReasonToolKernelStatusBad},
		{name: "cookie-only", read: kernelStatusRead{req: func(q *domain.Request) { q.ToolCookieOnly = true }}, cause: domain.ReasonToolKernelStatusBad},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newToolRig(t)
			d := r.checker.Check(t.Context(), tc.read.build(t))
			assertToolDenied(t, d, tc.cause)
			if d.WWWAuthenticate != "" || d.SetHeaders != nil || d.RemoveHeaders != nil {
				t.Fatalf("a tool host refusal challenges or forwards nothing: %+v", d)
			}
			if r.store.calls != 0 {
				t.Fatal("the kernel status route must never consult the tool session store")
			}
		})
	}
}

// The session cookie, valid and live, is not a credential on the kernel
// status route: without the owner's token the read is refused, and the
// session store is never asked about the cookie.
func TestToolKernelStatusIgnoresTheSessionCookie(t *testing.T) {
	r := newToolRig(t)
	id := r.signInOn(t, identityRoute("/"))
	calls := r.store.calls

	d := r.checker.Check(t.Context(), kernelStatusRead{req: func(q *domain.Request) {
		q.Authorization, q.DPoP = "", ""
		withCookie(id)(q)
	}}.build(t))

	assertToolDenied(t, d, domain.ReasonMissingToken)
	if r.store.calls != calls {
		t.Fatal("the kernel status route looked up the session cookie")
	}
}

// A sign-in code in the query of a kernel status read is never looked up
// or spent, with credentials or without: the code stays redeemable where
// it belongs.
func TestToolKernelStatusLeavesASignInCodeUnspent(t *testing.T) {
	r := newToolRig(t)
	code := r.issue(t, toolOwner, toolSID)
	withCode := func(q *domain.Request) { q.Path = gateway.ToolKernelStatusPath + "?__allodium_code=" + code }

	if d := r.checker.Check(t.Context(), kernelStatusRead{req: withCode}.build(t)); !d.Allow {
		t.Fatalf("the owner's read with a code in its query = %+v, want allowed", d)
	}
	d := r.checker.Check(t.Context(), kernelStatusRead{req: func(q *domain.Request) {
		withCode(q)
		q.Authorization, q.DPoP = "", ""
	}}.build(t))
	assertToolDenied(t, d, domain.ReasonMissingToken)

	if _, ok := r.store.codes[code]; !ok || r.store.spends != 0 {
		t.Fatalf("the sign-in code was spent on the kernel status route (%d spends)", r.store.spends)
	}
}

func TestToolKernelStatusReplayedProof(t *testing.T) {
	r := newToolRig(t)
	req := kernelStatusRead{}.build(t)
	if d := r.checker.Check(t.Context(), req); !d.Allow {
		t.Fatalf("first read = %+v, want allowed", d)
	}
	assertToolDenied(t, r.checker.Check(t.Context(), req), domain.ReasonProofReplayed)
}

// An outage of the key source or the replay store is a 503 under its own
// reason, which the workspace retries, not the 403 a refusal is. The log
// names the failure but never the token or proof.
func TestToolKernelStatusDependencyOutage(t *testing.T) {
	cases := []struct {
		name   string
		fail   func(r *toolRig)
		reason domain.Reason
		logged string
	}{
		{name: "key source", fail: func(r *toolRig) { r.keys.err = errors.New("jwks: connection refused") }, reason: domain.ReasonKeySourceUnavailable, logged: "jwks: connection refused"},
		{name: "replay store", fail: func(r *toolRig) { r.replay.err = errors.New("valkey: timeout") }, reason: domain.ReasonReplayStoreUnavailable, logged: "valkey: timeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newToolRig(t)
			tc.fail(r)
			req := kernelStatusRead{}.build(t)

			d := r.checker.Check(t.Context(), req)

			if d.Allow || d.Status != 503 || d.Reason != tc.reason || d.Cause != tc.reason || d.WWWAuthenticate != "" {
				t.Fatalf("decision = %+v, want the 503 for %s", d, tc.reason)
			}
			logs := r.logs.String()
			if !strings.Contains(logs, tc.logged) {
				t.Fatalf("failure not logged: %s", logs)
			}
			for _, secret := range []string{req.Authorization[len("DPoP "):], req.DPoP} {
				if strings.Contains(logs, secret) {
					t.Fatal("log contains the token or proof")
				}
			}
		})
	}
}

func TestEnableToolSessions(t *testing.T) {
	c := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{})
	if err := c.EnableToolSessions(nil, nil); err == nil {
		t.Fatal("a nil store must be refused")
	}
	if c.tools != nil {
		t.Fatal("a refused store must not be kept")
	}
	if err := c.EnableToolSessions(newFakeToolStore(&clock{t: now}), nil); err != nil || c.toolRandom == nil {
		t.Fatalf("err = %v, random = %v; want crypto/rand by default", err, c.toolRandom)
	}
}
