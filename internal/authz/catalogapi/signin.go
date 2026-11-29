package catalogapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
)

// SignInPath issues the single-use code that opens one of the caller's tool
// hosts. It must equal the route the agent renders onto the catalog virtual
// host.
const SignInPath = "/api/allodium/v1/tool-sign-in-codes"

// maxSignInBodyBytes caps a request, which holds one session ID and a flag.
const maxSignInBodyBytes = 4 << 10

// SignInCodeIssuer stores a sign-in code for a subject and a tool session,
// framed or not, and returns it. Its errors are ErrToolSessionsDisabled,
// ErrInvalidToolGrant or an outage, and never contain the code.
// *app.Checker satisfies it.
type SignInCodeIssuer interface {
	IssueSignInCode(ctx context.Context, subject, sessionID string, framed bool) (string, error)
}

// TokenSubject returns the subject of a bearer token, or an error wrapping
// ErrInvalidToken when the token does not verify or names no subject.
// *Verifier satisfies it.
type TokenSubject interface {
	Subject(ctx context.Context, bearer string) (string, error)
}

// signInRequestJSON names the tool session and whether the workspace shows
// it in a frame. Framed is chosen here, when the code is issued, and is
// never read from the URL the code later arrives on.
type signInRequestJSON struct {
	SessionID string `json:"session_id"`
	Framed    bool   `json:"framed"`
}

// signInCodeJSON carries the code and nothing else: the workspace already
// knows the data plane's domain and builds the tool host's URL itself.
type signInCodeJSON struct {
	Code      string `json:"code"`
	ExpiresIn int    `json:"expires_in"`
}

// NewSignInHandler serves POST SignInPath: a code from issuer for the
// subject of the caller's verified token. Any other method on SignInPath
// gets 405 and any other path 404.
//
// It does not check that the caller owns the session: the verifier keeps no
// registry of tool sessions. Ownership is enforced when the code is
// redeemed, against the owner the tool's route names, which is
// authoritative; a code issued for someone else's session opens nothing.
func NewSignInHandler(issuer SignInCodeIssuer, tokens TokenSubject, log *slog.Logger) http.Handler {
	h := &signInHandler{issuer: issuer, tokens: tokens, log: log}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+SignInPath, h.issue)
	return mux
}

type signInHandler struct {
	issuer SignInCodeIssuer
	tokens TokenSubject
	log    *slog.Logger
}

// issue answers 200 with a code, 400 for a body or session ID it cannot
// use, 401 without a verified token, and 503 when no code can be stored.
// The subject comes from the token alone, never from the body. Nothing
// here logs the code, the token or the body.
func (h *signInHandler) issue(w http.ResponseWriter, r *http.Request) {
	subject, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	body, ok := readSignInRequest(w, r)
	if !ok {
		writeJSON(w, http.StatusBadRequest, errorJSON{Error: "invalid_request"})
		return
	}
	code, err := h.issuer.IssueSignInCode(r.Context(), subject, body.SessionID, body.Framed)
	switch {
	case errors.Is(err, app.ErrInvalidToolGrant):
		writeJSON(w, http.StatusBadRequest, errorJSON{Error: "invalid_request"})
	case err != nil:
		h.unavailable(w, r, err)
	default:
		writeJSON(w, http.StatusOK, signInCodeJSON{Code: code, ExpiresIn: int(domain.ToolCodeTTL.Seconds())})
	}
}

// authenticate writes the refusal and reports false unless the caller's
// token verifies, and returns its subject.
func (h *signInHandler) authenticate(w http.ResponseWriter, r *http.Request) (string, bool) {
	token, ok := bearerToken(r.Header.Values("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, errorJSON{Error: "unauthorized"})
		return "", false
	}
	subject, err := h.tokens.Subject(r.Context(), token)
	switch {
	case errors.Is(err, ErrInvalidToken):
		writeJSON(w, http.StatusUnauthorized, errorJSON{Error: "unauthorized"})
	case err != nil:
		h.unavailable(w, r, err)
	default:
		return subject, true
	}
	return "", false
}

// unavailable logs err, which never carries the code or the token, and
// answers 503. Tool sessions not being enabled is a 503 too: the request was
// fine, the gateway cannot serve it.
func (h *signInHandler) unavailable(w http.ResponseWriter, r *http.Request, err error) {
	h.log.ErrorContext(r.Context(), "authz: tool sign-in code request failed", "err", err)
	writeJSON(w, http.StatusServiceUnavailable, errorJSON{Error: "sign_in_unavailable"})
}

// readSignInRequest decodes a {"session_id": ..., "framed": ...} body of at
// most maxSignInBodyBytes with nothing else in it, framed being optional
// and false when absent, and reports whether it names a session ID that
// could be a tool host. The issuer checks the ID again.
func readSignInRequest(w http.ResponseWriter, r *http.Request) (signInRequestJSON, bool) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSignInBodyBytes))
	dec.DisallowUnknownFields()
	var body signInRequestJSON
	if dec.Decode(&body) != nil || !errors.Is(dec.Decode(&struct{}{}), io.EOF) {
		return signInRequestJSON{}, false
	}
	return body, domain.ValidToolSessionID(body.SessionID)
}
