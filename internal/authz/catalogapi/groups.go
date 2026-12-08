package catalogapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"

	"github.com/allodium-co/dataplane/internal/authz/app"
)

// GroupsPath lists and creates the principal roles that stand for IdP
// groups. It must equal the route the agent renders onto the catalog
// virtual host.
const GroupsPath = "/api/allodium/v1/groups"

// maxGroupBodyBytes caps a create request, which holds one name.
const maxGroupBodyBytes = 4 << 10

// ValidGroupName reports whether name may name an IdP group's principal
// role. It is app.ValidGroupName, so the groups endpoint creates exactly the
// roles the identity sync would create for a token's groups.
func ValidGroupName(name string) bool {
	return app.ValidGroupName(name)
}

// ErrRoleNotManaged is GroupDirectory.CreateManagedRole's answer for a
// principal role that exists and does not stand for an IdP group.
var ErrRoleNotManaged = errors.New("catalogapi: the principal role exists and is not an IdP group")

// GroupDirectory lists and creates the principal roles that stand for IdP
// groups. Its errors are logged, so they must not carry a role name or a
// credential.
type GroupDirectory interface {
	ManagedRoles(ctx context.Context) ([]string, error)
	// CreateManagedRole creates an IdP group's principal role with no
	// grants and reports whether it did. One that already exists is false,
	// or ErrRoleNotManaged when it does not stand for an IdP group.
	CreateManagedRole(ctx context.Context, name string) (bool, error)
}

// AdminClaims is what a verified token says about whether its caller may
// administer IdP groups' principal roles.
type AdminClaims struct {
	// Groups is the token's groups claim, read for the legacy admin group.
	Groups []string
	// CatalogAdmin is whether the token's allodium_roles claim holds the
	// platform's catalog admin role. It comes from that claim alone, never
	// from Groups.
	CatalogAdmin bool
}

// TokenAdminClaims returns the AdminClaims of a bearer token, both from one
// verification, or an error wrapping ErrInvalidToken when the token does not
// verify. *Verifier satisfies it.
type TokenAdminClaims interface {
	AdminClaims(ctx context.Context, bearer string) (AdminClaims, error)
}

type groupJSON struct {
	Name string `json:"name"`
}

type groupListJSON struct {
	Groups []groupJSON `json:"groups"`
}

// NewGroupsHandler serves GET and POST GroupsPath from dir to callers whose
// verified token holds the platform's catalog admin role, and to those whose
// token's groups include adminGroup, the legacy admin group, when adminGroup
// is not empty. Everyone else is forbidden. Any other method on GroupsPath
// gets 405 and any other path 404.
func NewGroupsHandler(dir GroupDirectory, tokens TokenAdminClaims, adminGroup string, log *slog.Logger) http.Handler {
	h := &groupsHandler{dir: dir, tokens: tokens, adminGroup: adminGroup, log: log}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+GroupsPath, h.list)
	mux.HandleFunc("POST "+GroupsPath, h.create)
	return mux
}

type groupsHandler struct {
	dir        GroupDirectory
	tokens     TokenAdminClaims
	adminGroup string
	log        *slog.Logger
}

// list answers 200 with every IdP group's role, sorted by name.
func (h *groupsHandler) list(w http.ResponseWriter, r *http.Request) {
	if !h.authorize(w, r) {
		return
	}
	names, err := h.dir.ManagedRoles(r.Context())
	if err != nil {
		h.unavailable(w, r, err)
		return
	}
	out := groupListJSON{Groups: []groupJSON{}}
	for _, n := range slices.Sorted(slices.Values(names)) {
		out.Groups = append(out.Groups, groupJSON{Name: n})
	}
	writeJSON(w, http.StatusOK, out)
}

// create answers 201 when it created the role, 200 when an IdP group's
// role of that name exists, and 409 when a role of that name exists that
// is not one, which is left as it is.
func (h *groupsHandler) create(w http.ResponseWriter, r *http.Request) {
	if !h.authorize(w, r) {
		return
	}
	name, code := readGroupName(w, r)
	if code != "" {
		writeJSON(w, http.StatusBadRequest, errorJSON{Error: code})
		return
	}
	created, err := h.dir.CreateManagedRole(r.Context(), name)
	switch {
	case errors.Is(err, ErrRoleNotManaged):
		writeJSON(w, http.StatusConflict, errorJSON{Error: "role_not_managed"})
	case err != nil:
		h.unavailable(w, r, err)
	case created:
		writeJSON(w, http.StatusCreated, groupJSON{Name: name})
	default:
		writeJSON(w, http.StatusOK, groupJSON{Name: name})
	}
}

// authorize writes the refusal and reports false unless the caller's token
// verifies and admits them.
func (h *groupsHandler) authorize(w http.ResponseWriter, r *http.Request) bool {
	token, ok := bearerToken(r.Header.Values("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, errorJSON{Error: "unauthorized"})
		return false
	}
	claims, err := h.tokens.AdminClaims(r.Context(), token)
	switch {
	case errors.Is(err, ErrInvalidToken):
		writeJSON(w, http.StatusUnauthorized, errorJSON{Error: "unauthorized"})
	case err != nil:
		h.unavailable(w, r, err)
	case !h.admits(claims):
		writeJSON(w, http.StatusForbidden, errorJSON{Error: "forbidden"})
	default:
		return true
	}
	return false
}

// admits reports whether claims make their caller an administrator of IdP
// groups' roles: the platform's catalog admin role, or membership of the
// legacy admin group when one is configured. An empty adminGroup admits no
// one by group, so a token with an empty group in its claim gains nothing.
func (h *groupsHandler) admits(claims AdminClaims) bool {
	return claims.CatalogAdmin || (h.adminGroup != "" && slices.Contains(claims.Groups, h.adminGroup))
}

func (h *groupsHandler) unavailable(w http.ResponseWriter, r *http.Request, err error) {
	h.log.ErrorContext(r.Context(), "authz: groups request failed", "err", err)
	writeJSON(w, http.StatusServiceUnavailable, errorJSON{Error: "groups_unavailable"})
}

// readGroupName decodes a {"name": ...} body of at most maxGroupBodyBytes
// with nothing else in it, and returns the name or the error code to answer
// with.
func readGroupName(w http.ResponseWriter, r *http.Request) (string, string) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxGroupBodyBytes))
	dec.DisallowUnknownFields()
	var body groupJSON
	if dec.Decode(&body) != nil || !errors.Is(dec.Decode(&struct{}{}), io.EOF) {
		return "", "invalid_body"
	}
	if !ValidGroupName(body.Name) {
		return "", "invalid_name"
	}
	return body.Name, ""
}
