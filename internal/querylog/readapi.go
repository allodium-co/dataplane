package querylog

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// QueriesPath is the read API's one resource. The browser reaches it only
// through the gateway, which checks the DPoP proof, the origin and the
// token before forwarding the token as a Bearer header.
const QueriesPath = "/api/query-log/v1/queries"

// readTimeout bounds one request's database work, connecting included,
// beyond the server-side statement timeout, so a Postgres that stops
// answering turns into a 503 rather than a hung request.
const readTimeout = 15 * time.Second

// maxFilterBytes bounds a text filter's value. Longer is never a real user
// name, subject, warehouse id or search, and would only cost a scan.
const maxFilterBytes = 256

// Caller is who sent a request, as their verified token says.
type Caller struct {
	// Subject is the token's sub, which the query log records as the
	// subject of each query the user ran.
	Subject string
	// SeesAll is true only for a caller whose allodium_roles names
	// compute:monitor, compute:manager or workspace:admin, who reads every
	// user's queries.
	SeesAll bool
}

// Authenticator turns the bearer token the gateway forwards into the
// caller. A token that does not verify is an error wrapping
// ErrUnauthenticated; any other error means verification could not be done.
type Authenticator interface {
	Authenticate(ctx context.Context, bearer string) (Caller, error)
}

// ErrUnauthenticated marks a bearer token that does not verify.
var ErrUnauthenticated = errors.New("querylog: the bearer token does not verify")

// QueryLister reads one page of queries; Reader is the real one.
type QueryLister interface {
	Queries(ctx context.Context, scope Scope, f Filter) (Page, error)
}

// NewReadHandler is the read API: GET QueriesPath answers one page of the
// caller's queries, or every user's for a caller who SeesAll, as JSON; GET
// /healthz answers 200 while the process serves, without touching the
// database or the key set. Every response is Cache-Control: no-store, since
// it carries query text. It logs only statuses, counts, parameter names and
// error classes: never the token, a filter's value or query text.
func NewReadHandler(auth Authenticator, store QueryLister, log *slog.Logger, now func() time.Time) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(QueriesPath, &readAPI{auth: auth, store: store, log: log, now: now})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

type readAPI struct {
	auth  Authenticator
	store QueryLister
	log   *slog.Logger
	now   func() time.Time
}

// ServeHTTP authenticates before it reads any parameter, so a caller
// without a valid token learns nothing about what the API accepts.
func (h *readAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
		return
	}
	caller, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	f, bad := parseFilter(r.URL.RawQuery, h.now())
	if bad != nil {
		h.log.Info("query-log: request refused", "status", http.StatusBadRequest, "parameter", bad.name)
		writeError(w, http.StatusBadRequest, "invalid_parameter", bad.name)
		return
	}
	h.answer(w, r, Scope{All: caller.SeesAll, Subject: caller.Subject}, f)
}

// authenticate answers 401 for a request without exactly one Bearer
// Authorization header, a token that does not verify or one naming no
// subject, and 503 when verification could not be done.
func (h *readAPI) authenticate(w http.ResponseWriter, r *http.Request) (Caller, bool) {
	bearer, ok := bearerToken(r.Header)
	if !ok {
		h.unauthorized(w, "no single bearer token")
		return Caller{}, false
	}
	caller, err := h.auth.Authenticate(r.Context(), bearer)
	switch {
	case errors.Is(err, ErrUnauthenticated):
		h.unauthorized(w, "token does not verify")
	case err != nil:
		// The key source logs why it failed; its error names no credential,
		// but nothing here needs it.
		h.log.Error("query-log: cannot verify tokens", "status", http.StatusServiceUnavailable)
		writeError(w, http.StatusServiceUnavailable, "unavailable", "")
	case caller.Subject == "":
		h.unauthorized(w, "no subject")
	default:
		return caller, true
	}
	return Caller{}, false
}

func (h *readAPI) unauthorized(w http.ResponseWriter, cause string) {
	h.log.Info("query-log: request refused", "status", http.StatusUnauthorized, "cause", cause)
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeError(w, http.StatusUnauthorized, "unauthorized", "")
}

// bearerToken is the token of the request's one Authorization header, which
// must use the Bearer scheme. Two headers are refused rather than one
// picked: a proxy and the client could each read a different one.
func bearerToken(h http.Header) (string, bool) {
	values := h.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t") {
		return "", false
	}
	return token, true
}

// answer reads the page and writes it, or 503 when the database failed or
// timed out.
func (h *readAPI) answer(w http.ResponseWriter, r *http.Request, scope Scope, f Filter) {
	ctx, cancel := context.WithTimeout(r.Context(), readTimeout)
	defer cancel()
	page, err := h.store.Queries(ctx, scope, f)
	if err != nil {
		h.log.Error("query-log: read failed", "status", http.StatusServiceUnavailable, "error_class", errorClass(err))
		writeError(w, http.StatusServiceUnavailable, "unavailable", "")
		return
	}
	h.log.Debug("query-log: read", "scope", page.Scope, "records", len(page.Queries))
	writeJSON(w, http.StatusOK, page)
}

// apiError is an error response. Parameter is a name from the fixed set
// of query parameters, never a value the client sent.
type apiError struct {
	Error     string `json:"error"`
	Parameter string `json:"parameter,omitempty"`
}

func writeError(w http.ResponseWriter, status int, code, parameter string) {
	writeJSON(w, status, apiError{Error: code, Parameter: parameter})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, _ := json.Marshal(v) // pages and errors hold only marshalable types
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// paramError is a refused query string. name is the parameter at fault,
// empty when the query string does not parse or names a parameter that is
// not in the fixed set, whose name is the client's and is not echoed.
type paramError struct{ name string }

// params is a query string as parsed, before the window is resolved.
type params struct {
	Filter
	from, to *time.Time
}

// paramSetters parse each accepted parameter into params, reporting whether
// the value is valid.
var paramSetters = map[string]func(p *params, v string) bool{
	"user":      func(p *params, v string) bool { p.User = v; return validFilterText(v) },
	"subject":   func(p *params, v string) bool { p.Subject = v; return validFilterText(v) },
	"warehouse": func(p *params, v string) bool { p.Warehouse = v; return validFilterText(v) },
	"q":         func(p *params, v string) bool { p.Text = v; return validFilterText(v) },
	"status":    setStatus,
	"from":      func(p *params, v string) bool { return setTime(&p.from, v) },
	"to":        func(p *params, v string) bool { return setTime(&p.to, v) },
	"limit":     setLimit,
	"cursor":    setCursor,
}

// statuses map the API's status values to query_state.
var statuses = map[string]string{"finished": "FINISHED", "failed": "FAILED"}

func setStatus(p *params, v string) bool {
	state, ok := statuses[v]
	p.State = state
	return ok
}

func setTime(t **time.Time, v string) bool {
	parsed, err := time.Parse(time.RFC3339, v)
	*t = &parsed
	return err == nil
}

func setLimit(p *params, v string) bool {
	n, err := strconv.Atoi(v)
	p.Limit = n
	return err == nil && n >= 1 && n <= MaxLimit
}

func setCursor(p *params, v string) bool {
	c, err := decodeCursor(v)
	p.After = &c
	return err == nil
}

// validFilterText is a value Postgres can take as text and a filter can
// use: 1 to maxFilterBytes bytes of UTF-8 without NUL.
func validFilterText(v string) bool {
	return v != "" && len(v) <= maxFilterBytes && utf8.ValidString(v) && !strings.ContainsRune(v, 0)
}

// parseFilter reads the query string. Every parameter is optional and may
// appear at most once; an unknown one is refused rather than ignored, so a
// misspelt filter never silently widens a read. Parameters are checked in
// name order, so the one reported is the same on every run.
func parseFilter(raw string, now time.Time) (Filter, *paramError) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return Filter{}, &paramError{}
	}
	p := params{Filter: Filter{Limit: DefaultLimit}}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		set, known := paramSetters[name]
		if !known {
			return Filter{}, &paramError{}
		}
		if len(values[name]) != 1 || !set(&p, values[name][0]) {
			return Filter{}, &paramError{name: name}
		}
	}
	return p.window(now)
}

// window resolves from and to: to defaults to now and from to DefaultWindow
// before to. from must be before to, at most MaxWindow apart. The parameter
// blamed is from when the client sent it, else to.
func (p params) window(now time.Time) (Filter, *paramError) {
	f := p.Filter
	f.To = now
	if p.to != nil {
		f.To = *p.to
	}
	f.From = f.To.Add(-DefaultWindow)
	blame := "to"
	if p.from != nil {
		f.From, blame = *p.from, "from"
	}
	if !f.From.Before(f.To) || f.To.Sub(f.From) > MaxWindow {
		return Filter{}, &paramError{name: blame}
	}
	return f, nil
}
