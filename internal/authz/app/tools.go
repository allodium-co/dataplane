package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

// ToolSessionStore holds tool host sign-in codes and sessions. Every method
// takes the raw code or session ID; an implementation must store only a
// one-way hash of it, so a dump of the store yields nothing a browser could
// present. It is shared by every gateway replica.
type ToolSessionStore interface {
	// PutCode stores a sign-in code for ttl. A code that already exists is
	// an error, never overwritten.
	PutCode(ctx context.Context, code string, g domain.ToolGrant, ttl time.Duration) error
	// SpendCode removes code and returns its grant, in one atomic step
	// (GETDEL), so of two replicas racing on the same code at most one gets
	// it. ok is false when the code is unknown, spent or expired.
	SpendCode(ctx context.Context, code string) (g domain.ToolGrant, ok bool, err error)
	// CreateSession stores a new session for ttl. A session ID that already
	// exists is an error, never overwritten.
	CreateSession(ctx context.Context, id string, s domain.ToolSession, ttl time.Duration) error
	// LoadSession returns the session id names. ok is false when it is
	// unknown or expired.
	LoadSession(ctx context.Context, id string) (s domain.ToolSession, ok bool, err error)
	// TouchSession replaces an existing session's state and resets its ttl.
	// ok is false, and nothing is written, when the session no longer exists.
	TouchSession(ctx context.Context, id string, s domain.ToolSession, ttl time.Duration) (ok bool, err error)
}

// Errors IssueSignInCode returns for a request it will not serve, so a
// handler can tell a bad request from an outage with errors.Is.
var (
	ErrToolSessionsDisabled = errors.New("authz: tool sessions are not enabled")
	ErrInvalidToolGrant     = errors.New("authz: a sign-in code needs a valid tool session ID and a subject")
)

// EnableToolSessions makes the checker decide tool host requests with store.
// Without it every tool host request is refused. random is the source of
// codes and session IDs; nil means crypto/rand. Call it before the checker
// serves requests; it is not safe to call concurrently with Check.
func (c *Checker) EnableToolSessions(store ToolSessionStore, random io.Reader) error {
	if store == nil {
		return errors.New("authz checker: tool session store is nil")
	}
	if random == nil {
		random = rand.Reader
	}
	c.tools, c.toolRandom = store, random
	return nil
}

// IssueSignInCode stores a single-use sign-in code that lets subject open
// tool session sessionID for domain.ToolCodeTTL, and returns it. The caller
// must already have verified that subject is the requester. An error is
// ErrToolSessionsDisabled, ErrInvalidToolGrant, or an outage of the store or
// the random source; it never contains the code.
//
// It does not check that subject owns the session: the gateway keeps no
// registry of tool sessions. Ownership is enforced when the code is
// redeemed, against the owner the tool's route names, which is
// authoritative; a code issued for someone else's session is refused there.
func (c *Checker) IssueSignInCode(ctx context.Context, subject, sessionID string) (string, error) {
	if c.tools == nil {
		return "", ErrToolSessionsDisabled
	}
	if subject == "" || !domain.ValidToolSessionID(sessionID) {
		return "", ErrInvalidToolGrant
	}
	code, err := c.newToolToken(ctx)
	if err != nil {
		return "", err
	}
	g := domain.ToolGrant{SessionID: sessionID, Subject: subject}
	if err := c.tools.PutCode(ctx, code, g, domain.ToolCodeTTL); err != nil {
		return "", fmt.Errorf("authz: store sign-in code: %w", err)
	}
	return code, nil
}

// checkTool decides a tool host request. It never looks at the request's
// Authorization or DPoP headers, and its allow forwards no credential.
func (c *Checker) checkTool(ctx context.Context, req domain.Request) domain.Decision {
	route, err := domain.PrecheckTool(req)
	if err != nil {
		return domain.ToolDeny(err)
	}
	if c.tools == nil {
		return domain.ToolDeny(domain.NewError(domain.ReasonToolDisabled, "tool sessions are not enabled"))
	}
	if route.CookieOnly {
		d, _ := c.resumeSession(ctx, req, route)
		return d
	}
	return c.signInOrResume(ctx, req, route)
}

// signInOrResume decides a request on a route that redeems sign-in codes.
// A code in the namespaced parameter is a sign-in whatever cookie comes
// with it. Otherwise the cookie decides. The workspace's sign-in URL may
// still carry the code as "code", so that parameter is read as a sign-in
// code too, but only as far as the cookie leaves room: from a browser with
// no live session here it is redeemed by the usual rules, and with a live
// session only when it is a live sign-in code (reopenSession). A browser
// with neither gets the cookie's refusal. A store outage while the cookie
// is checked is a 503 and spends nothing.
func (c *Checker) signInOrResume(ctx context.Context, req domain.Request, route domain.ToolRoute) domain.Decision {
	if d, found := c.signIn(ctx, req, route, domain.ParseToolSignIn); found {
		return d
	}
	d, outcome := c.resumeSession(ctx, req, route)
	switch outcome {
	case liveSession:
		return c.reopenSession(ctx, req, route, d)
	case storeUnavailable:
		return d
	}
	if legacy, found := c.signIn(ctx, req, route, domain.ParseLegacyToolSignIn); found {
		return legacy
	}
	return d
}

// reopenSession decides a request whose cookie names a live session, and
// which allow, the session's own Decision, admits. Opening the tool from
// the workspace again must sign in again, so that a signed-out kernel is
// signed back in by the chain, and the workspace's sign-in URL may still
// carry the code as "code". So a "code" on a plain GET is redeemed when the
// store knows it as a live sign-in code. Any other "code" belongs to the
// tool, an OAuth callback's say, and the request is allowed with its query
// untouched: one that is not a plain GET, duplicated or not token-shaped is
// never looked up, and one the store does not know is gone from the store
// either way.
func (c *Checker) reopenSession(ctx context.Context, req domain.Request, route domain.ToolRoute, allow domain.Decision) domain.Decision {
	signIn, found, err := domain.ParseLegacyToolSignIn(req, route)
	if err != nil || !found {
		return allow
	}
	g, ok, err := c.tools.SpendCode(ctx, signIn.Code)
	switch {
	case err != nil:
		return c.toolStoreFailed(ctx, err)
	case !ok:
		return allow
	}
	return c.startSession(ctx, route, signIn, g)
}

// toolSignInParser finds a sign-in code in one query parameter.
type toolSignInParser func(domain.Request, domain.ToolRoute) (domain.ToolSignIn, bool, error)

// signIn decides req by the sign-in code parse finds in it. found is false
// when there is none, and req is still to be decided.
func (c *Checker) signIn(ctx context.Context, req domain.Request, route domain.ToolRoute, parse toolSignInParser) (d domain.Decision, found bool) {
	signIn, found, err := parse(req, route)
	switch {
	case err != nil:
		return domain.ToolDeny(err), true
	case found:
		return c.redeemCode(ctx, route, signIn), true
	}
	return domain.Decision{}, false
}

// redeemCode spends a sign-in code and starts the session it grants. The
// code is spent before it is checked, so a code tried on the wrong host is
// gone as well.
func (c *Checker) redeemCode(ctx context.Context, route domain.ToolRoute, signIn domain.ToolSignIn) domain.Decision {
	g, ok, err := c.tools.SpendCode(ctx, signIn.Code)
	if err != nil {
		return c.toolStoreFailed(ctx, err)
	}
	if !ok {
		return domain.ToolDeny(domain.NewError(domain.ReasonToolCodeUnknown, "sign-in code is unknown, spent or expired"))
	}
	return c.startSession(ctx, route, signIn, g)
}

// startSession finishes a sign-in whose code was just spent for g: it
// refuses a grant for another session or owner, starts a session and
// redirects to the sign-in's location, the route's landing URL, chained, or
// its landing path when it names one.
func (c *Checker) startSession(ctx context.Context, route domain.ToolRoute, signIn domain.ToolSignIn, g domain.ToolGrant) domain.Decision {
	if err := domain.CheckToolGrant(g, route); err != nil {
		return domain.ToolDeny(err)
	}
	id, err := c.newToolToken(ctx)
	if err != nil {
		return domain.ToolDeny(err)
	}
	if err := c.tools.CreateSession(ctx, id, domain.NewToolSession(g, c.now()), domain.ToolSessionIdle); err != nil {
		return c.toolStoreFailed(ctx, err)
	}
	if signIn.Chain {
		return c.chainSignIn(ctx, g, signIn, id)
	}
	return domain.ToolRedirect(g.Subject, signIn, id)
}

// chainSignIn finishes a sign-in redeemed on a route with a landing URL. The
// browser now holds a cookie for this host but none for the identity host
// it is sent to, so the redirect carries a new single-use code for the same
// grant, which the identity host redeems for its own cookie. The new code
// is never logged: a store error carries no code.
func (c *Checker) chainSignIn(ctx context.Context, g domain.ToolGrant, signIn domain.ToolSignIn, sessionID string) domain.Decision {
	code, err := c.newToolToken(ctx)
	if err != nil {
		return domain.ToolDeny(err)
	}
	if err := c.tools.PutCode(ctx, code, g, domain.ToolCodeTTL); err != nil {
		return c.toolStoreFailed(ctx, err)
	}
	return domain.ToolRedirect(g.Subject, domain.ChainToolSignIn(signIn, code), sessionID)
}

// resumeOutcome is what a request's session cookie established.
type resumeOutcome int

const (
	// liveSession: the cookie names a live session of the route, and the
	// request is allowed.
	liveSession resumeOutcome = iota
	// noLiveSession: the cookie is missing, malformed, duplicated, unknown,
	// expired or another route's, and the Decision is its refusal.
	noLiveSession
	// storeUnavailable: the store failed, and the Decision is the 503,
	// which says nothing about any session.
	storeUnavailable
)

// resumeSession allows a request whose cookie names a live session of this
// route's owner and session, and extends the session's idle expiry when its
// recorded use is due for a touch.
func (c *Checker) resumeSession(ctx context.Context, req domain.Request, route domain.ToolRoute) (domain.Decision, resumeOutcome) {
	id, otherCookies, err := domain.ParseToolCookie(req.Cookie)
	if err != nil {
		return domain.ToolDeny(err), noLiveSession
	}
	s, ok, err := c.tools.LoadSession(ctx, id)
	if err != nil {
		return c.toolStoreFailed(ctx, err), storeUnavailable
	}
	if !ok {
		return toolSessionUnknown(), noLiveSession
	}
	now := c.now()
	life, err := domain.CheckToolSession(s, route, now)
	if err != nil {
		return domain.ToolDeny(err), noLiveSession
	}
	return c.touchSession(ctx, id, s, now, life, otherCookies)
}

// touchSession allows the request with its streams ending at the session's
// absolute end. When the session needs a touch it first records the use and
// resets the store's expiry to the session's idle lifetime, and refuses a
// session that vanished between the load and the touch. Otherwise it writes
// nothing: the load has just found the session, so one that was removed is
// refused there.
func (c *Checker) touchSession(ctx context.Context, id string, s domain.ToolSession, now time.Time, life domain.ToolSessionLife, otherCookies string) (domain.Decision, resumeOutcome) {
	if !s.NeedsTouch(now) {
		return domain.ToolAllow(s.Subject, otherCookies, life.Left), liveSession
	}
	s.LastUsedAt = now
	ok, err := c.tools.TouchSession(ctx, id, s, life.Idle)
	if err != nil {
		return c.toolStoreFailed(ctx, err), storeUnavailable
	}
	if !ok {
		return toolSessionUnknown(), noLiveSession
	}
	return domain.ToolAllow(s.Subject, otherCookies, life.Left), liveSession
}

func toolSessionUnknown() domain.Decision {
	return domain.ToolDeny(domain.NewError(domain.ReasonToolSessionUnknown, "session is unknown or expired"))
}

// toolStoreFailed logs a store failure and returns the 503 for it. Store
// errors carry no code or session ID: the store hashes them before use.
func (c *Checker) toolStoreFailed(ctx context.Context, err error) domain.Decision {
	return domain.ToolDeny(c.portFailed(ctx, domain.ReasonToolStoreUnavailable, "tool session store is unavailable", err))
}

// newToolToken returns domain.ToolTokenBytes random bytes, base64url without
// padding. A random source that fails is reported like a store outage: the
// request cannot be decided, which says nothing about any session.
func (c *Checker) newToolToken(ctx context.Context) (string, error) {
	b := make([]byte, domain.ToolTokenBytes)
	if _, err := io.ReadFull(c.toolRandom, b); err != nil {
		return "", c.portFailed(ctx, domain.ReasonToolStoreUnavailable, "random source failed", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
