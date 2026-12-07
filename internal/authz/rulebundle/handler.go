package rulebundle

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Path is the one path served. The sidecars' bundle resource names it.
const Path = "/v1/rule-bundle"

// ContentType is a bundle's media type. OPA keeps long polling only with a
// server that answers with it.
const ContentType = "application/vnd.openpolicyagent.bundles"

// MaxWait caps how long a long poll is held, whatever the sidecar asks
// for. The bundle server's timeouts must outlast it.
const MaxWait = 60 * time.Second

// DefaultMaxWaiters caps the long polls held at once. Past it a poll is
// answered at once, as without long polling: each held poll is a
// connection and a goroutine, and the sidecars poll again within seconds.
const DefaultMaxWaiters = 512

// RequestAuthenticator decides whether a request's Authorization header is
// a warehouse's: nil, ErrUnauthenticated, or ErrAuthUnavailable.
// *Authenticator satisfies it.
type RequestAuthenticator interface {
	Authenticate(ctx context.Context, authorization string) error
}

// HandlerConfig configures NewHandler.
type HandlerConfig struct {
	// Cache is the catalog's bundle. Nil means the verifier has no rule
	// store, and every request is refused with 503: an empty bundle would
	// tell the warehouses no table has rules, and serve every table
	// unfiltered.
	Cache *Cache
	// Auth checks every request before the bundle is looked at.
	Auth RequestAuthenticator
	// MaxWaiters caps held long polls; zero means DefaultMaxWaiters.
	MaxWaiters int
	Log        *slog.Logger
}

type handler struct {
	cache      *Cache
	auth       RequestAuthenticator
	maxWaiters int64
	waiters    atomic.Int64
	log        *slog.Logger
}

// NewHandler serves GET Path: the cached bundle, to a caller cfg.Auth
// accepts. Any other method on Path gets 405 and any other path 404; the
// query is ignored.
//
// It follows OPA's long polling: when If-None-Match names the bundle being
// served and Prefer asks to wait, the request is held until a new bundle
// is published or the wait, at most MaxWait, passes, and then answered
// with the new bundle or 304. A refusal never carries a rule, and neither
// a rule, a group nor a token is ever logged.
func NewHandler(cfg HandlerConfig) http.Handler {
	maxWaiters := cfg.MaxWaiters
	if maxWaiters <= 0 {
		maxWaiters = DefaultMaxWaiters
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	return &handler{cache: cfg.Cache, auth: cfg.Auth, maxWaiters: int64(maxWaiters), log: log}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path != Path:
		http.NotFound(w, r)
	case r.Method != http.MethodGet:
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	default:
		h.serveBundle(w, r)
	}
}

func (h *handler) serveBundle(w http.ResponseWriter, r *http.Request) {
	if !h.authenticate(w, r) {
		return
	}
	if h.cache == nil {
		http.Error(w, "rule bundle unavailable: no rule store", http.StatusServiceUnavailable)
		return
	}
	s, changed := h.cache.current()
	if s == nil {
		http.Error(w, "rule bundle unavailable", http.StatusServiceUnavailable)
		return
	}
	inm := r.Header.Get("If-None-Match")
	if wait := preferredWait(r.Header.Get("Prefer")); wait > 0 && matches(inm, s.etag) {
		held, ok := h.hold(r.Context(), s, changed, wait)
		if !ok {
			writeWithoutLongPoll(w, s)
			return
		}
		s = held
	}
	write(w, s, inm)
}

// authenticate answers a request cfg.Auth does not accept, and reports
// whether it did.
func (h *handler) authenticate(w http.ResponseWriter, r *http.Request) bool {
	err := h.auth.Authenticate(r.Context(), r.Header.Get("Authorization"))
	switch {
	case err == nil:
		return true
	case errors.Is(err, ErrUnauthenticated):
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	default:
		http.Error(w, "rule bundle unavailable", http.StatusServiceUnavailable)
	}
	return false
}

// hold waits until a new bundle replaces s, wait passes, the request ends
// or the refresher stops, as it does when the server shuts down, and
// returns the bundle then served. Past the waiter cap it holds nothing and
// reports false.
func (h *handler) hold(ctx context.Context, s *snapshot, changed <-chan struct{}, wait time.Duration) (*snapshot, bool) {
	if h.waiters.Add(1) > h.maxWaiters {
		h.waiters.Add(-1)
		return s, false
	}
	defer h.waiters.Add(-1)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-changed:
		next, _ := h.cache.current()
		return next, true
	case <-timer.C:
	case <-ctx.Done():
	case <-h.cache.stopped:
	}
	return s, true
}

// writeWithoutLongPoll answers a long poll the server has no room to hold
// with the bundle itself, typed as a plain gzip archive. A 304 would not
// do: OPA keeps long polling after one and asks again at once, so every
// sidecar past the cap would spin against the verifier. A 200 without the
// long-polling content type turns long polling off for that sidecar, which
// then waits its own polling delay (1 to 5 s) and turns it back on with the
// next 200 that carries the type.
func writeWithoutLongPoll(w http.ResponseWriter, s *snapshot) {
	w.Header().Set("ETag", s.etag)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Length", strconv.Itoa(len(s.body)))
	_, _ = w.Write(s.body)
}

// write answers with s, or 304 when the caller already holds it.
func write(w http.ResponseWriter, s *snapshot, ifNoneMatch string) {
	w.Header().Set("ETag", s.etag)
	w.Header().Set("Cache-Control", "no-store")
	if matches(ifNoneMatch, s.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(s.body)))
	_, _ = w.Write(s.body)
}

// preferredWait is the wait a Prefer header asks for, as OPA sends it
// ("modes=snapshot,delta;wait=30"), capped at MaxWait; zero when it asks
// for none or names it unreadably.
func preferredWait(prefer string) time.Duration {
	for p := range strings.FieldsFuncSeq(prefer, func(r rune) bool { return r == ',' || r == ';' }) {
		name, value, _ := strings.Cut(strings.TrimSpace(p), "=")
		if !strings.EqualFold(strings.TrimSpace(name), "wait") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(value))
		switch {
		case err != nil || n <= 0:
			return 0
		case n >= int(MaxWait/time.Second):
			return MaxWait
		}
		return time.Duration(n) * time.Second
	}
	return 0
}

// matches reports whether an If-None-Match header names etag, weakly
// compared as RFC 9110 has If-None-Match do.
func matches(ifNoneMatch, etag string) bool {
	for v := range strings.SplitSeq(ifNoneMatch, ",") {
		if v = strings.TrimSpace(v); v == etag || v == "W/"+etag {
			return true
		}
	}
	return false
}
