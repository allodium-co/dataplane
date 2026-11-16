// Package catalogapi serves the gateway's own endpoints on the catalog
// host. Polaris 1.5 lets only service_admin list catalogs and list or
// create principal roles, so a browser asks the gateway instead: for the
// catalogs its user's token may browse, and, for a catalog admin, for the
// principal roles that stand for IdP groups.
//
// Envoy routes the path here only after ext_authz has verified the request
// and replaced its Authorization header with the plain Bearer token, so the
// handler trusts that header. It must be reachable from that Envoy alone.
package catalogapi

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/allodium-co/dataplane/internal/authz/app"
)

// Path is the one path served. It must equal the route the agent renders
// onto the catalog virtual host.
const Path = "/api/allodium/v1/catalogs"

// Lister returns the catalogs a bearer token may browse. *app.CatalogLister
// satisfies it.
type Lister interface {
	Browsable(ctx context.Context, bearer string) ([]app.Catalog, error)
}

type catalogJSON struct {
	Name       string            `json:"name"`
	Type       string            `json:"type"`
	Properties map[string]string `json:"properties"`
}

type listJSON struct {
	Catalogs []catalogJSON `json:"catalogs"`
}

type errorJSON struct {
	Error string `json:"error"`
}

// NewHandler serves GET Path from lister. Any other method on Path gets
// 405 and any other path 404.
func NewHandler(lister Lister, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET "+Path, &handler{lister: lister, log: log})
	return mux
}

type handler struct {
	lister Lister
	log    *slog.Logger
}

// ServeHTTP answers 200 with the browsable catalogs, 401 without a usable
// bearer token, and 503 when the list cannot be filtered: never a partial or
// unfiltered list.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, ok := bearerToken(r.Header.Values("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, errorJSON{Error: "unauthorized"})
		return
	}
	catalogs, err := h.lister.Browsable(r.Context(), token)
	if err != nil {
		h.log.ErrorContext(r.Context(), "authz: catalog list failed", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, errorJSON{Error: "catalogs_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, toJSON(catalogs))
}

// bearerToken accepts exactly one "Bearer <token>" header, the form Envoy
// forwards after ext_authz allows a request.
func bearerToken(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	token, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || token == "" || strings.ContainsAny(token, " \t") {
		return "", false
	}
	return token, true
}

// toJSON keeps the name, type and properties of each catalog, with an empty
// object for absent properties so every entry has the same shape.
func toJSON(catalogs []app.Catalog) listJSON {
	out := listJSON{Catalogs: make([]catalogJSON, len(catalogs))}
	for i, c := range catalogs {
		props := c.Properties
		if props == nil {
			props = map[string]string{}
		}
		out.Catalogs[i] = catalogJSON{Name: c.Name, Type: c.Type, Properties: props}
	}
	return out
}

// writeJSON writes v with no-store: the list is per user and changes with
// their grants.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
