package rulebundle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/allodium-co/dataplane/internal/authz/rulestore"
)

// Path is the one path served. The sidecars' bundle resource names it.
const Path = "/v1/rule-bundle"

// Source returns every stored rule of a catalog. *rulestore.Store satisfies
// it.
type Source interface {
	ListCatalog(ctx context.Context, catalog string) ([]rulestore.Record, error)
}

// NoRules is the source of a verifier without a rule store: no catalog has
// rules, and the warehouses still get a bundle, without which their policy
// refuses everything.
type NoRules struct{}

// ListCatalog returns no records.
func (NoRules) ListCatalog(context.Context, string) ([]rulestore.Record, error) {
	return nil, nil
}

type handler struct {
	src       Source
	catalog   string
	tokenFile string
	log       *slog.Logger
}

// NewHandler serves GET Path: catalog's rules from src as a bundle, to a
// caller presenting the token in tokenFile as a bearer token. Any other
// method on Path gets 405 and any other path 404; the query is ignored.
//
// The token file is read on every request, so a rotated Secret takes
// effect without a restart; while it is unreadable or empty every request
// is refused with 503, since an empty token must never match. A store
// failure is 503 too: the sidecar keeps the bundle it has. Neither a
// rule, a group nor the token is ever logged.
func NewHandler(src Source, catalog, tokenFile string, log *slog.Logger) http.Handler {
	return &handler{src: src, catalog: catalog, tokenFile: tokenFile, log: log}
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
	token := h.token()
	if token == nil {
		h.log.Error("authz: rule bundle refused: its token file is unreadable or empty")
		http.Error(w, "rule bundle unavailable", http.StatusServiceUnavailable)
		return
	}
	if !authorized(r.Header.Get("Authorization"), token) {
		h.log.Warn("authz: rule bundle refused: bad or missing bearer token", "remote_addr", r.RemoteAddr)
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	recs, err := h.src.ListCatalog(r.Context(), h.catalog)
	if err != nil {
		h.log.Warn("authz: rule bundle unavailable: the rule store failed", "err", err)
		http.Error(w, "rule bundle unavailable", http.StatusServiceUnavailable)
		return
	}
	h.writeBundle(w, r, Build(recs, token))
}

// writeBundle answers with doc, or 304 when the caller already holds its
// revision.
func (h *handler) writeBundle(w http.ResponseWriter, r *http.Request, doc Document) {
	etag := `"` + doc.Revision + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-store")
	if matches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	body, err := Archive(doc)
	if err != nil {
		h.log.Error("authz: rule bundle cannot be archived", "err", err)
		http.Error(w, "rule bundle unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	_, _ = w.Write(body)
}

// token is the token file's content without surrounding whitespace, or nil
// when the file is unreadable or holds nothing else.
func (h *handler) token() []byte {
	b, err := os.ReadFile(h.tokenFile) //nolint:gosec // the path is the deployment's own mount, not request input
	if err != nil {
		return nil
	}
	if b = bytes.TrimSpace(b); len(b) == 0 {
		return nil
	}
	return b
}

// authorized reports whether header is a bearer credential equal to token.
// Both sides are hashed first, so the comparison takes the same time
// whatever the presented token's length.
func authorized(header string, token []byte) bool {
	scheme, cred, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || cred == "" {
		return false
	}
	got, want := sha256.Sum256([]byte(cred)), sha256.Sum256(token)
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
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
