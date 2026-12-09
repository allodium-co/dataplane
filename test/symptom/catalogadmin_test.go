package symptom

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc/codes"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/catalogapi"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/extauthz"
	"github.com/allodium-co/dataplane/internal/authz/polaris"
)

// catalogAdminRole is the platform role that makes its holder the catalog's
// administrator, and the name of the Polaris principal role that holds the
// catalog's catalog_admin catalog role, as the Polaris bootstrap job creates
// it.
const catalogAdminRole = "catalog:admin"

// catalogKernelClient is the client a notebook kernel's token is minted for
// in workspace acme.
const catalogKernelClient = "dataplane-kernel-acme"

// catalogBrowsePath is a catalog request every signed-in user makes: listing
// a catalog's namespaces.
const catalogBrowsePath = "/api/catalog/v1/acme/namespaces"

// fakeCatalogPolaris is the Polaris management API as the gateway's identity
// sync and groups endpoint call it: its token endpoint, principals,
// principal roles with their properties, and principal-role assignments. A
// management call without a token it issued is refused, as Polaris refuses
// one.
type fakeCatalogPolaris struct {
	srv *httptest.Server

	mu         sync.Mutex
	issued     map[string]bool
	principals map[string]bool
	roles      map[string]map[string]string // principal role -> properties
	assigned   map[string][]string          // principal -> principal roles
}

// newFakeCatalogPolaris serves a Polaris whose bootstrap job has run: the
// catalog admin principal role exists, marked as the platform role, beside
// Polaris's own service_admin.
func newFakeCatalogPolaris(t *testing.T) *fakeCatalogPolaris {
	t.Helper()
	f := &fakeCatalogPolaris{
		issued:     map[string]bool{},
		principals: map[string]bool{},
		roles: map[string]map[string]string{
			"service_admin":  {},
			catalogAdminRole: {"allodium.platform-role": catalogAdminRole},
		},
		assigned: map[string][]string{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/catalog/v1/oauth/tokens", f.token)
	mux.HandleFunc("POST /api/management/v1/principals", f.authorized(f.createPrincipal))
	mux.HandleFunc("GET /api/management/v1/principal-roles", f.authorized(f.listRoles))
	mux.HandleFunc("POST /api/management/v1/principal-roles", f.authorized(f.createRole))
	mux.HandleFunc("GET /api/management/v1/principal-roles/{role}", f.authorized(f.getRole))
	mux.HandleFunc("GET /api/management/v1/principals/{principal}/principal-roles", f.authorized(f.listAssigned))
	mux.HandleFunc("PUT /api/management/v1/principals/{principal}/principal-roles", f.authorized(f.assign))
	mux.HandleFunc("DELETE /api/management/v1/principals/{principal}/principal-roles/{role}", f.authorized(f.revoke))
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCatalogPolaris) token(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil || r.PostForm.Get("client_id") != "gateway-identity-sync" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	tok := "polaris-token-" + strconv.Itoa(len(f.issued)+1)
	f.issued[tok] = true
	f.mu.Unlock()
	writeBody(w, http.StatusOK, map[string]any{"access_token": tok, "token_type": "bearer", "expires_in": 3600})
}

// authorized refuses a management call without an issued token and runs
// next under the fake's lock otherwise.
func (f *fakeCatalogPolaris) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if !f.issued[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (f *fakeCatalogPolaris) createPrincipal(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Principal struct{ Name string } `json:"principal"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.Principal.Name == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if f.principals[body.Principal.Name] {
		w.WriteHeader(http.StatusConflict)
		return
	}
	f.principals[body.Principal.Name] = true
	writeBody(w, http.StatusCreated, map[string]any{"principal": map[string]any{"name": body.Principal.Name}})
}

type fakeRole struct {
	Name       string            `json:"name"`
	Properties map[string]string `json:"properties"`
}

func (f *fakeCatalogPolaris) listRoles(w http.ResponseWriter, _ *http.Request) {
	out := []fakeRole{}
	for name, props := range f.roles {
		out = append(out, fakeRole{Name: name, Properties: props})
	}
	writeBody(w, http.StatusOK, map[string]any{"roles": out})
}

func (f *fakeCatalogPolaris) createRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PrincipalRole fakeRole `json:"principalRole"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.PrincipalRole.Name == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if _, ok := f.roles[body.PrincipalRole.Name]; ok {
		w.WriteHeader(http.StatusConflict)
		return
	}
	f.roles[body.PrincipalRole.Name] = body.PrincipalRole.Properties
	writeBody(w, http.StatusCreated, body.PrincipalRole)
}

func (f *fakeCatalogPolaris) getRole(w http.ResponseWriter, r *http.Request) {
	props, ok := f.roles[r.PathValue("role")]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	writeBody(w, http.StatusOK, fakeRole{Name: r.PathValue("role"), Properties: props})
}

func (f *fakeCatalogPolaris) listAssigned(w http.ResponseWriter, r *http.Request) {
	principal := r.PathValue("principal")
	if !f.principals[principal] {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	out := []fakeRole{}
	for _, name := range f.assigned[principal] {
		out = append(out, fakeRole{Name: name, Properties: f.roles[name]})
	}
	writeBody(w, http.StatusOK, map[string]any{"roles": out})
}

// assign answers 404 for a principal or principal role that does not exist,
// as Polaris does, and 201 otherwise, also for an existing assignment.
func (f *fakeCatalogPolaris) assign(w http.ResponseWriter, r *http.Request) {
	principal := r.PathValue("principal")
	var body struct {
		PrincipalRole struct{ Name string } `json:"principalRole"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	role := body.PrincipalRole.Name
	if _, ok := f.roles[role]; !ok || !f.principals[principal] {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !slices.Contains(f.assigned[principal], role) {
		f.assigned[principal] = append(f.assigned[principal], role)
	}
	w.WriteHeader(http.StatusCreated)
}

// revoke answers 400 GRANT_NOT_FOUND for a role that is not assigned, as
// Polaris does, and 204 when it revoked it.
func (f *fakeCatalogPolaris) revoke(w http.ResponseWriter, r *http.Request) {
	principal, role := r.PathValue("principal"), r.PathValue("role")
	if _, ok := f.roles[role]; !ok || !f.principals[principal] {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !slices.Contains(f.assigned[principal], role) {
		writeBody(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"type": "GRANT_NOT_FOUND"}})
		return
	}
	f.assigned[principal] = slices.DeleteFunc(f.assigned[principal], func(n string) bool { return n == role })
	w.WriteHeader(http.StatusNoContent)
}

func writeBody(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// holdsCatalogAdmin reports whether principal holds the catalog admin
// principal role in Polaris.
func (f *fakeCatalogPolaris) holdsCatalogAdmin(principal string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.assigned[principal], catalogAdminRole)
}

// properties is principal role role's properties in Polaris, printed.
func (f *fakeCatalogPolaris) properties(role string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fmt.Sprint(f.roles[role])
}

// syncStore is the Polaris client as the identity sync's store, as the
// gateway's composition root adapts it.
type syncStore struct{ *polaris.Client }

func (s syncStore) CreateManagedRole(ctx context.Context, name string) (bool, error) {
	created, err := s.Client.CreateManagedRole(ctx, name)
	if errors.Is(err, polaris.ErrRoleNotManaged) {
		return false, app.ErrRoleNotManaged
	}
	return created, err
}

// groupStore is the Polaris client as the groups endpoint's directory, as
// the gateway's composition root adapts it.
type groupStore struct{ *polaris.Client }

func (d groupStore) CreateManagedRole(ctx context.Context, name string) (bool, error) {
	created, err := d.Client.CreateManagedRole(ctx, name)
	if errors.Is(err, polaris.ErrRoleNotManaged) {
		return false, catalogapi.ErrRoleNotManaged
	}
	return created, err
}

// catalogAdminGateway is the auth gateway wired as production wires it with
// identity sync on: the checker behind the Envoy ext_authz server, syncing
// each catalog request's principal into Polaris, and the groups endpoint
// beside it on the same Polaris client, with no legacy admin group
// configured.
type catalogAdminGateway struct {
	server  *extauthz.Server
	groups  http.Handler
	issuer  *ecdsa.PrivateKey
	polaris *fakeCatalogPolaris
}

func newCatalogAdminGateway(t *testing.T) *catalogAdminGateway {
	t.Helper()
	g := &catalogAdminGateway{issuer: newP256(t), polaris: newFakeCatalogPolaris(t)}
	keys := staticKeys{set: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &g.issuer.PublicKey, KeyID: catalogIssuerKID, Algorithm: "ES256", Use: "sig"},
	}}}
	policy := domain.Config{Issuer: catalogIssuer, Audience: catalogAudience, AllowedOrigin: catalogOrigin}
	checker, err := app.NewChecker(policy, keys, noReplay{}, nil)
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	credential := filepath.Join(t.TempDir(), "identity-sync-credential")
	if err := os.WriteFile(credential, []byte("gateway-identity-sync:secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := polaris.New(g.polaris.srv.URL, credential, nil)
	if err != nil {
		t.Fatalf("polaris.New: %v", err)
	}
	sync, err := app.NewIdentitySync(syncStore{client}, 0, nil)
	if err != nil {
		t.Fatalf("NewIdentitySync: %v", err)
	}
	if err := checker.EnableIdentitySync(catalogHostName, sync); err != nil {
		t.Fatalf("EnableIdentitySync: %v", err)
	}
	verifier, err := catalogapi.NewVerifier(keys, policy, nil)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	g.server = extauthz.New(checker, log)
	g.groups = catalogapi.NewGroupsHandler(groupStore{client}, verifier, "", log)
	return g
}

// session is one sign-in: a fresh browser key and the access token the IdP
// issued for it.
type session struct {
	browser *ecdsa.PrivateKey
	token   string
}

// signIn is a user signing in to the workspace: the IdP issues a token
// bound to a fresh browser key, carrying the user's platform roles in
// allodium_roles and their IdP groups in groups.
func (g *catalogAdminGateway) signIn(t *testing.T, sub string, roles, groups []string) session {
	t.Helper()
	return g.mint(t, sub, "", roles, groups)
}

// kernelSignIn is the user's notebook kernel signing in: the token is minted
// for the workspace's kernel client, and carries the user's groups and
// whichever of their roles that client's scope lets through.
func (g *catalogAdminGateway) kernelSignIn(t *testing.T, sub string, roles, groups []string) session {
	t.Helper()
	return g.mint(t, sub, catalogKernelClient, roles, groups)
}

func (g *catalogAdminGateway) mint(t *testing.T, sub, azp string, roles, groups []string) session {
	t.Helper()
	s := session{browser: newP256(t)}
	thumb, err := (&jose.JSONWebKey{Key: &s.browser.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{
		"iss": catalogIssuer, "sub": sub, "aud": catalogAudience, "typ": "DPoP",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"cnf": map[string]any{"jkt": base64.RawURLEncoding.EncodeToString(thumb)},
	}
	if azp != "" {
		claims["azp"] = azp
	}
	// A notebook kernel whose client's scope lets no role through gets a
	// token with no roles claim at all.
	if roles != nil {
		claims["allodium_roles"] = roles
	}
	if groups != nil {
		claims["groups"] = groups
	}
	s.token = signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: g.issuer, KeyID: catalogIssuerKID}}, nil, claims)
	return s
}

// browseCatalog is the user's browser listing a catalog's namespaces
// through the catalog host, as the catalog route hands the request to
// ext_authz. It fails the test unless the gateway forwards it to Polaris.
func (g *catalogAdminGateway) browseCatalog(t *testing.T, s session) {
	t.Helper()
	ath := sha256.Sum256([]byte(s.token))
	opts := (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt")
	proof := signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: s.browser}, opts, map[string]any{
		"jti": strconv.FormatInt(time.Now().UnixNano(), 36), "htm": "GET",
		"htu": "https://" + catalogHostName + catalogBrowsePath, "iat": time.Now().Unix(),
		"ath": base64.RawURLEncoding.EncodeToString(ath[:]),
	})
	resp, err := g.server.Check(t.Context(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "GET", Host: catalogHostName, Path: catalogBrowsePath,
			Headers: map[string]string{"authorization": "DPoP " + s.token, "dpop": proof, "origin": catalogOrigin},
		}},
		ContextExtensions: map[string]string{catalogGuardRoute: "true"},
	}})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if resp.GetStatus().GetCode() != int32(codes.OK) || resp.GetOkResponse() == nil {
		denied := resp.GetDeniedResponse()
		t.Fatalf("the browser sees %d %q for a catalog request, want it forwarded to Polaris", denied.GetStatus().GetCode(), denied.GetBody())
	}
}

// callGroups is the workspace calling the gateway's groups endpoint with the
// user's token, as Envoy forwards it, and returns the status it answers.
func (g *catalogAdminGateway) callGroups(t *testing.T, s session, method, body string) int {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, catalogapi.GroupsPath, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+s.token)
	rec := httptest.NewRecorder()
	g.groups.ServeHTTP(rec, req)
	return rec.Code
}

func wantStatus(t *testing.T, what string, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("%s answers %d, want %d", what, got, want)
	}
}

// Symptom: a workspace admin gives Alice the platform's catalog:admin role,
// which reaches the data plane in her access token's allodium_roles claim.
// Polaris activates the catalog:admin principal role for such a token and
// refuses the whole token unless her principal holds it, and she must be
// able to administer the catalog's groups. Once the role is taken away and
// she signs in again, her principal must lose it at her next catalog request
// and the groups endpoint must refuse her. Holding the role is the only way
// in: a user without it, and a group that merely carries its name, get
// nothing.
func TestCatalogAdminRoleMakesItsHolderTheCatalogAdmin(t *testing.T) {
	g := newCatalogAdminGateway(t)

	alice := g.signIn(t, "alice", []string{"workspace:viewer", "compute:user", catalogAdminRole}, nil)
	g.browseCatalog(t, alice)
	if !g.polaris.holdsCatalogAdmin("alice") {
		t.Fatal("Alice holds catalog:admin and her principal lacks the catalog:admin principal role after a catalog request, so Polaris refuses her token")
	}
	wantStatus(t, "the groups list, for Alice holding catalog:admin,", g.callGroups(t, alice, http.MethodGet, ""), http.StatusOK)
	wantStatus(t, "creating a group's role, for Alice holding catalog:admin,", g.callGroups(t, alice, http.MethodPost, `{"name":"analysts"}`), http.StatusCreated)

	alice = g.signIn(t, "alice", []string{"workspace:viewer", "compute:user"}, nil)
	g.browseCatalog(t, alice)
	if g.polaris.holdsCatalogAdmin("alice") {
		t.Fatal("Alice signed in again without catalog:admin and her principal still holds the catalog:admin principal role after a catalog request")
	}
	wantStatus(t, "the groups list, for Alice after losing catalog:admin,", g.callGroups(t, alice, http.MethodGet, ""), http.StatusForbidden)
}

// Symptom: Alice holds catalog:admin and runs a notebook beside the Access
// pages. Her kernel's tokens carry her groups and only the roles its
// client's scope lets through: none, or a compute role together with
// workspace:viewer, which Keycloak adds because the compute role's
// composite includes it. A kernel request must not take the catalog admin
// role from her principal, or Polaris refuses her browser's next request,
// whose token asks for it. The control: a kernel token naming a group
// called catalog:admin takes away an assignment, since Polaris would read
// that group as asking for the role.
func TestCatalogAdminRoleSurvivesHerNotebook(t *testing.T) {
	g := newCatalogAdminGateway(t)

	browser := g.signIn(t, "alice", []string{"workspace:viewer", "compute:user", catalogAdminRole}, nil)
	g.browseCatalog(t, browser)
	for _, roles := range [][]string{nil, {"compute:user", "workspace:viewer"}} {
		kernel := g.kernelSignIn(t, "alice", roles, []string{"analysts"})
		g.browseCatalog(t, kernel)
		if !g.polaris.holdsCatalogAdmin("alice") {
			t.Fatalf("Alice's notebook kernel (roles %q) sent a catalog request and her principal lost the catalog:admin principal role, so Polaris refuses her browser's next request", roles)
		}
	}
	wantStatus(t, "the groups list, for Alice's browser after her kernel's request,", g.callGroups(t, browser, http.MethodGet, ""), http.StatusOK)

	forged := g.kernelSignIn(t, "alice", []string{"compute:user", "workspace:viewer"}, []string{catalogAdminRole})
	g.browseCatalog(t, forged)
	if g.polaris.holdsCatalogAdmin("alice") {
		t.Fatal("a kernel token naming a group called catalog:admin left the catalog:admin principal role assigned for Polaris to activate")
	}
}

// Control: Bob never held catalog:admin. The groups endpoint refuses him
// and his principal never gets the role.
func TestCatalogAdminRoleIsNotGrantedToOthers(t *testing.T) {
	g := newCatalogAdminGateway(t)

	bob := g.signIn(t, "bob", []string{"workspace:viewer", "compute:user"}, []string{"analysts"})
	g.browseCatalog(t, bob)

	wantStatus(t, "the groups list, for Bob,", g.callGroups(t, bob, http.MethodGet, ""), http.StatusForbidden)
	wantStatus(t, "creating a group's role, for Bob,", g.callGroups(t, bob, http.MethodPost, `{"name":"marketing"}`), http.StatusForbidden)
	if g.polaris.holdsCatalogAdmin("bob") {
		t.Fatal("Bob never held catalog:admin and his principal holds the catalog:admin principal role")
	}
}

// Control: a group literally named catalog:admin in the groups claim, with
// the role absent from allodium_roles, grants nothing: no assignment, and
// the groups endpoint refuses.
func TestCatalogAdminGroupNameGrantsNothing(t *testing.T) {
	g := newCatalogAdminGateway(t)

	carol := g.signIn(t, "carol", []string{"workspace:viewer", "compute:user"}, []string{catalogAdminRole})
	g.browseCatalog(t, carol)

	if g.polaris.holdsCatalogAdmin("carol") {
		t.Fatal("a group named catalog:admin got its member the catalog:admin principal role")
	}
	wantStatus(t, "the groups list, for a member of a group named catalog:admin,", g.callGroups(t, carol, http.MethodGet, ""), http.StatusForbidden)
	if got := g.polaris.properties(catalogAdminRole); got != "map[allodium.platform-role:catalog:admin]" {
		t.Fatalf("the catalog:admin principal role's properties are %s, want the bootstrap job's mark alone", got)
	}
}
