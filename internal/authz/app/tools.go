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
// tool session sessionID for domain.ToolCodeTTL, and returns it. framed
// issues it for the tool host shown in the workspace's frame
// (domain.ToolGrant.Framed). The caller must already have verified that
// subject is the requester. An error is
// ErrToolSessionsDisabled, ErrInvalidToolGrant, or an outage of the store or
// the random source; it never contains the code.
//
// It does not check that subject owns the session: the gateway keeps no
// registry of tool sessions. Ownership is enforced when the code is
// redeemed, against the owner the tool's route names, which is
// authoritative; a code issued for someone else's session is refused there.
func (c *Checker) IssueSignInCode(ctx context.Context, subject, sessionID string, framed bool) (string, error) {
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
	g := domain.ToolGrant{SessionID: sessionID, Subject: subject, Framed: framed}
	if err := c.tools.PutCode(ctx, code, g, domain.ToolCodeTTL); err != nil {
		return "", fmt.Errorf("authz: store sign-in code: %w", err)
	}
	return code, nil
}

// checkTool decides a tool host request. Its allow forwards no credential.
// Only the kernel status route looks at the request's Authorization and
// DPoP headers; every other route is decided by sign-in code or cookie. A
// refused framed navigation gets the page that tells the workspace, the
// configured allowed origin, that there is no session.
func (c *Checker) checkTool(ctx context.Context, req domain.Request) domain.Decision {
	return domain.ToolFramedRefusal(req, c.decideTool(ctx, req), c.cfg.AllowedOrigin)
}

// decideTool is checkTool's decision before the no-session page.
func (c *Checker) decideTool(ctx context.Context, req domain.Request) domain.Decision {
	route, err := domain.PrecheckTool(req)
	if err != nil {
		return domain.ToolDeny(err)
	}
	if c.tools == nil {
		return domain.ToolDeny(domain.NewError(domain.ReasonToolDisabled, "tool sessions are not enabled"))
	}
	d := c.decideToolRoute(ctx, req, route)
	c.recordToolActivity(route, d)
	return d
}

// recordToolActivity notes a request to the session's hosts that d admits:
// one allowed through to the pod, on the tool host or the identity host,
// the kernel status route included, or the redirect that completes a
// sign-in. A refusal is not activity: anyone can send one. A websocket's
// frames never reach ext_authz, only its upgrade request, so a kernel
// connection held open counts once, when it opens; the pod's own busy
// signal covers work that outlasts it.
func (c *Checker) recordToolActivity(route domain.ToolRoute, d domain.Decision) {
	if d.Allow || d.Reason == domain.ReasonToolSignedIn {
		c.activity.Record(route.SessionID, c.now())
	}
}

// ToolActivity returns, per tool session ID, the last time this replica
// admitted a request to the session's hosts, in Unix seconds, for the
// sessions active within ToolActivityRetention. It carries no subject.
func (c *Checker) ToolActivity() map[string]int64 {
	return c.activity.Snapshot(c.now())
}

// decideToolRoute decides a request on a route PrecheckTool accepted.
func (c *Checker) decideToolRoute(ctx context.Context, req domain.Request, route domain.ToolRoute) domain.Decision {
	if route.KernelStatus {
		return c.kernelStatus(ctx, req, route)
	}
	if route.CookieOnly {
		return c.resumeSession(ctx, req, route)
	}
	return c.signInOrResume(ctx, req, route)
}

// kernelStatus decides a request on the identity host's kernel status
// route, which the workspace reads with the owner's DPoP credentials. It
// runs the same verification as a warehouse request, the replay claim
// included, then requires the token to be the route's owner's. It never
// reads the cookie or looks for a sign-in code, so a code in the query is
// left unspent, and it syncs no catalog identity: nothing it allows reaches
// Polaris. Every refusal is the tool host's 403, never a challenge, and a
// key source or replay store outage its 503.
func (c *Checker) kernelStatus(ctx context.Context, req domain.Request, route domain.ToolRoute) domain.Decision {
	if err := domain.CheckToolKernelStatusMethod(req); err != nil {
		return domain.ToolDeny(err)
	}
	token, err := c.verify(ctx, req)
	if err == nil {
		err = domain.CheckToolKernelStatusOwner(token, route)
	}
	if err != nil {
		return domain.ToolDeny(err)
	}
	return domain.ToolKernelStatusAllow(route.OwnerSub)
}

// signInOrResume decides a request on a route that redeems sign-in codes.
// A code in the namespaced parameter is a sign-in whatever cookie comes
// with it, so reopening the tool from the workspace signs in again even on
// a live session. Otherwise the cookie decides, and the query is the
// tool's: a "code" of its own, an OAuth callback's say, is never looked up
// or spent, and reaches the pod untouched when the cookie admits the
// request. A store outage while the cookie is checked is a 503.
func (c *Checker) signInOrResume(ctx context.Context, req domain.Request, route domain.ToolRoute) domain.Decision {
	if d, found := c.signIn(ctx, req, route); found {
		return d
	}
	return c.resumeSession(ctx, req, route)
}

// signIn decides req by the sign-in code it carries. found is false when
// there is none, and req is still to be decided.
func (c *Checker) signIn(ctx context.Context, req domain.Request, route domain.ToolRoute) (d domain.Decision, found bool) {
	signIn, found, err := domain.ParseToolSignIn(req, route)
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
// refuses a grant for another session or owner, and a framed grant off the
// tool host, starts a session and redirects to the sign-in's location as g
// redeems it: the route's landing URL, chained, or its landing path when it
// names one, and for a framed grant the URL the code arrived on.
func (c *Checker) startSession(ctx context.Context, route domain.ToolRoute, signIn domain.ToolSignIn, g domain.ToolGrant) domain.Decision {
	signIn, err := domain.RedeemToolSignIn(signIn, g, route)
	if err != nil {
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
// grant, which the identity host redeems for its own cookie. Only a grant
// that is not framed is chained, so the new code is never framed either.
// The new code is never logged: a store error carries no code.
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

// resumeSession allows a request whose cookie names a live session of this
// route's owner and session, and extends the session's idle expiry when its
// recorded use is due for a touch. It refuses a cookie that is missing,
// malformed, duplicated, unknown, expired or another route's, and a store
// failure is the 503, which says nothing about any session.
func (c *Checker) resumeSession(ctx context.Context, req domain.Request, route domain.ToolRoute) domain.Decision {
	id, otherCookies, err := domain.ParseToolCookie(req.Cookie)
	if err != nil {
		return domain.ToolDeny(err)
	}
	s, ok, err := c.tools.LoadSession(ctx, id)
	if err != nil {
		return c.toolStoreFailed(ctx, err)
	}
	if !ok {
		return toolSessionUnknown()
	}
	now := c.now()
	life, err := domain.CheckToolSession(s, route, now)
	if err != nil {
		return domain.ToolDeny(err)
	}
	return c.touchSession(ctx, id, s, now, life, otherCookies)
}

// touchSession allows the request with its streams ending at the session's
// absolute end. When the session needs a touch it first records the use and
// resets the store's expiry to the session's idle lifetime, and refuses a
// session that vanished between the load and the touch. Otherwise it writes
// nothing: the load has just found the session, so one that was removed is
// refused there.
func (c *Checker) touchSession(ctx context.Context, id string, s domain.ToolSession, now time.Time, life domain.ToolSessionLife, otherCookies string) domain.Decision {
	if !s.NeedsTouch(now) {
		return domain.ToolAllow(s.Subject, otherCookies, life.Left)
	}
	s.LastUsedAt = now
	ok, err := c.tools.TouchSession(ctx, id, s, life.Idle)
	if err != nil {
		return c.toolStoreFailed(ctx, err)
	}
	if !ok {
		return toolSessionUnknown()
	}
	return domain.ToolAllow(s.Subject, otherCookies, life.Left)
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
