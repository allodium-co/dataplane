package machine_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/machine"
)

// The realm a contract test runs in is built through Keycloak's admin REST
// API the way the control plane provisions a tenant realm. The control
// plane's provisioning (internal/provisioning/keycloak_admin_dataplane.go in
// the controlplane repo) is the source of truth for the workspace's
// data-plane client and scope; the representations below mirror it, and
// must follow it when it changes. The svc-* client has no control plane
// code yet; its shape is the machine access design's.

// kcaHTTPTimeout bounds one admin call. A Keycloak that just started is
// slow on its first requests, so it is generous.
const kcaHTTPTimeout = 30 * time.Second

// kcaTokenReuse is how long an admin token is reused. The master realm's
// access tokens live 60 s by default.
const kcaTokenReuse = 30 * time.Second

// kcaComputeUser is the realm role the service account's user holds.
const kcaComputeUser = "compute:user"

// kcAdmin calls one Keycloak's admin REST API as the master realm's
// bootstrap admin.
type kcAdmin struct {
	t                  *testing.T
	base               string
	username, password string
	client             *http.Client

	mu       sync.Mutex
	token    string
	tokenAge time.Time
}

// newKCAdmin returns an admin for TEST_KEYCLOAK_URL, or skips the test when
// it is unset: the gate and CI have no Keycloak.
func newKCAdmin(t *testing.T) *kcAdmin {
	t.Helper()
	base := strings.TrimRight(os.Getenv("TEST_KEYCLOAK_URL"), "/")
	if base == "" {
		t.Skip("TEST_KEYCLOAK_URL is unset. To run this against a real Keycloak: " +
			"podman run -d --rm --name kc -p 127.0.0.1:8180:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin " +
			"-e KC_BOOTSTRAP_ADMIN_PASSWORD=admin quay.io/keycloak/keycloak:26.7.0 start-dev, then " +
			"TEST_KEYCLOAK_URL=http://127.0.0.1:8180 go test ./internal/authz/machine/ -run KeycloakContract -v " +
			"(TEST_KEYCLOAK_ADMIN and TEST_KEYCLOAK_ADMIN_PASSWORD default to admin/admin)")
	}
	return &kcAdmin{
		t:        t,
		base:     base,
		username: cmp.Or(os.Getenv("TEST_KEYCLOAK_ADMIN"), "admin"),
		password: cmp.Or(os.Getenv("TEST_KEYCLOAK_ADMIN_PASSWORD"), "admin"),
		client:   &http.Client{Timeout: kcaHTTPTimeout},
	}
}

func (a *kcAdmin) adminToken() string {
	a.t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" && time.Since(a.tokenAge) < kcaTokenReuse {
		return a.token
	}
	form := url.Values{
		"grant_type": {"password"}, "client_id": {"admin-cli"},
		"username": {a.username}, "password": {a.password},
	}
	// Not cancelled with the test: the realm's deletion in t.Cleanup needs
	// a token too.
	req, err := http.NewRequestWithContext(context.WithoutCancel(a.t.Context()), http.MethodPost,
		a.base+"/realms/master/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		a.t.Fatalf("build keycloak admin token request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.client.Do(req)
	if err != nil {
		a.t.Fatalf("keycloak admin token: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body := kcaRead(a.t, resp)
	if resp.StatusCode != http.StatusOK {
		a.t.Fatalf("keycloak admin token: HTTP %d: %s", resp.StatusCode, body)
	}
	var tr struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" {
		a.t.Fatalf("keycloak admin token: no access_token in the answer (%v)", err)
	}
	a.token, a.tokenAge = tr.AccessToken, time.Now()
	return a.token
}

// do sends one admin request and fails the test unless it answers want.
// It returns the body and the Location header.
func (a *kcAdmin) do(method, path string, body any, want int) ([]byte, string) {
	a.t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			a.t.Fatalf("encode %s %s: %v", method, path, err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(a.t.Context(), method, a.base+"/admin/realms"+path, r)
	if err != nil {
		a.t.Fatalf("build %s %s: %v", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+a.adminToken())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out := kcaRead(a.t, resp)
	if resp.StatusCode != want {
		a.t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, resp.StatusCode, want, out)
	}
	return out, resp.Header.Get("Location")
}

func (a *kcAdmin) get(path string, into any) {
	a.t.Helper()
	body, _ := a.do(http.MethodGet, path, nil, http.StatusOK)
	if err := json.Unmarshal(body, into); err != nil {
		a.t.Fatalf("decode GET %s: %v", path, err)
	}
}

// create POSTs rep to path and returns the new object's ID from Location.
func (a *kcAdmin) create(path string, rep any) string {
	a.t.Helper()
	_, loc := a.do(http.MethodPost, path, rep, http.StatusCreated)
	id := loc[strings.LastIndex(loc, "/")+1:]
	if id == "" {
		a.t.Fatalf("POST %s: no ID in Location %q", path, loc)
	}
	return id
}

// kcaRead reads an answer's body, bounded; the caller closes it.
func kcaRead(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("read keycloak answer: %v", err)
	}
	return b
}

func kcaRandom(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// kcRealm is one throwaway tenant realm with one workspace's data-plane
// client and scope.
type kcRealm struct {
	admin    *kcAdmin
	name     string
	audience string // dataplane-<workspace ID>
	scopeID  string // the workspace's client scope
}

// newKCRealm creates a uniquely named realm holding the compute:user role
// and the workspace's audience client and scope, and deletes it when the
// test ends.
func newKCRealm(t *testing.T, a *kcAdmin) *kcRealm {
	t.Helper()
	r := &kcRealm{admin: a, name: "machine-contract-" + kcaRandom(t), audience: "dataplane-ws" + kcaRandom(t)}
	a.do(http.MethodPost, "", map[string]any{"realm": r.name, "enabled": true}, http.StatusCreated)
	t.Cleanup(func() {
		// t.Context is done by now, so the deletion goes out on its own.
		req, err := http.NewRequestWithContext(context.Background(), http.MethodDelete, a.base+"/admin/realms/"+url.PathEscape(r.name), nil)
		if err != nil {
			t.Errorf("delete realm %s: %v", r.name, err)
			return
		}
		req.Header.Set("Authorization", "Bearer "+a.adminToken())
		resp, err := a.client.Do(req)
		if err != nil {
			t.Errorf("delete realm %s: %v", r.name, err)
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Errorf("delete realm %s: HTTP %d", r.name, resp.StatusCode)
		}
	})
	a.do(http.MethodPost, r.path("roles"), map[string]any{"name": kcaComputeUser}, http.StatusCreated)
	a.do(http.MethodPost, r.path("clients"), kcaWorkspaceAudienceClient(r.audience), http.StatusCreated)
	r.scopeID = a.create(r.path("client-scopes"), kcaWorkspaceScope(r.audience))
	return r
}

func (r *kcRealm) path(segments ...string) string {
	escaped := make([]string, 0, len(segments)+1)
	escaped = append(escaped, url.PathEscape(r.name))
	for _, s := range segments {
		escaped = append(escaped, url.PathEscape(s))
	}
	return "/" + strings.Join(escaped, "/")
}

// issuer is the realm's iss as Keycloak names itself to a client that
// reaches it at the admin's base URL.
func (r *kcRealm) issuer() string { return r.admin.base + "/realms/" + r.name }

func (r *kcRealm) tokenEndpoint() string { return r.issuer() + "/protocol/openid-connect/token" }

// kcaWorkspaceAudienceClient mirrors the control plane's
// workspaceAudienceClientRepresentation: a confidential client that exists
// only to be a token audience.
func kcaWorkspaceAudienceClient(audience string) map[string]any {
	return map[string]any{"clientId": audience, "protocol": "openid-connect", "enabled": true, "publicClient": false}
}

// kcaWorkspaceScope mirrors the control plane's workspace audience client
// scope: audienceClientScopeAttributes and audienceScopeMappers (audience,
// groups and allodium_roles mappers).
func kcaWorkspaceScope(audience string) map[string]any {
	return map[string]any{
		"name":     audience,
		"protocol": "openid-connect",
		"attributes": map[string]string{
			"include.in.token.scope":    "true",
			"display.on.consent.screen": "false",
		},
		"protocolMappers": []map[string]any{
			{
				"name": audience, "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
				"config": map[string]string{
					"included.client.audience": audience,
					"access.token.claim":       "true",
					"id.token.claim":           "false",
				},
			},
			{
				"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
				"config": map[string]string{
					"claim.name":                "groups",
					"full.path":                 "false",
					"access.token.claim":        "true",
					"id.token.claim":            "false",
					"userinfo.token.claim":      "false",
					"introspection.token.claim": "true",
				},
			},
			{
				"name": "allodium-roles", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-realm-role-mapper",
				"config": map[string]string{
					"claim.name":                "allodium_roles",
					"multivalued":               "true",
					"jsonType.label":            "String",
					"access.token.claim":        "true",
					"id.token.claim":            "false",
					"userinfo.token.claim":      "false",
					"introspection.token.claim": "true",
				},
			},
		},
	}
}

// kcaServiceAccountClient is a svc-* client as the machine access design
// has the control plane register it: confidential, authenticating only by a
// JWT signed with a key in the registered JWKS (the gateway's), only the
// client credentials grant, and a 65-minute access token, so a fresh token
// outlives domain.MachineTokenMinLifetime.
func kcaServiceAccountClient(t *testing.T, clientID string, key *machine.SigningKey) map[string]any {
	t.Helper()
	jwks, err := json.Marshal(key.JWKS())
	if err != nil {
		t.Fatalf("encode JWKS: %v", err)
	}
	return map[string]any{
		"clientId":                  clientID,
		"protocol":                  "openid-connect",
		"enabled":                   true,
		"publicClient":              false,
		"clientAuthenticatorType":   "client-jwt",
		"serviceAccountsEnabled":    true,
		"standardFlowEnabled":       false,
		"implicitFlowEnabled":       false,
		"directAccessGrantsEnabled": false,
		"fullScopeAllowed":          false,
		"attributes": map[string]string{
			"use.jwks.string":                 "true",
			"use.jwks.url":                    "false",
			"jwks.string":                     string(jwks),
			"token.endpoint.auth.signing.alg": "ES256",
			"access.token.lifespan":           "3900",
		},
	}
}

// kcaMachineMarkerMapper sets the machine marker to JSON true in the
// client's access tokens, and in no other token.
func kcaMachineMarkerMapper() map[string]any {
	return map[string]any{
		"name": "allodium-machine", "protocol": "openid-connect", "protocolMapper": "oidc-hardcoded-claim-mapper",
		"config": map[string]string{
			"claim.name":                domain.MachineMarkerClaim,
			"claim.value":               "true",
			"jsonType.label":            "boolean",
			"access.token.claim":        "true",
			"id.token.claim":            "false",
			"userinfo.token.claim":      "false",
			"introspection.token.claim": "true",
		},
	}
}

// kcaPreferredUsernameMapper puts the service-account user's username in
// the client's access tokens as preferred_username, which the warehouses run
// a query as. The client's own mapper, as the control plane gives the kernel
// client, because the workspace scope does not carry the claim and the
// profile scope would add the rest of the user's profile.
func kcaPreferredUsernameMapper() map[string]any {
	return map[string]any{
		"name": "preferred-username", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-attribute-mapper",
		"config": map[string]string{
			"user.attribute":            "username",
			"claim.name":                "preferred_username",
			"jsonType.label":            "String",
			"access.token.claim":        "true",
			"id.token.claim":            "false",
			"userinfo.token.claim":      "false",
			"introspection.token.claim": "true",
		},
	}
}

type kcaScopeRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type kcaRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// addServiceAccount registers a svc-* client signing with key and returns
// its internal ID. Its default scopes are exactly basic and the workspace's
// scope: the realm's other defaults would add the account audience (roles),
// PII (profile, email) and allowed-origins to a token for one data plane,
// and break the exact-audience check. It has no optional scopes. Its role
// scope is compute:user alone, which is also the realm role its service
// account's user holds, so allodium_roles carries that role and nothing of
// the realm's default roles.
func (r *kcRealm) addServiceAccount(t *testing.T, clientID string, key *machine.SigningKey) string {
	t.Helper()
	a := r.admin
	id := a.create(r.path("clients"), kcaServiceAccountClient(t, clientID, key))
	r.onlyScopes(t, id, "default-client-scopes", "basic")
	r.onlyScopes(t, id, "optional-client-scopes")
	a.do(http.MethodPut, r.path("clients", id, "default-client-scopes", r.scopeID), nil, http.StatusNoContent)
	a.do(http.MethodPost, r.path("clients", id, "protocol-mappers", "models"), kcaMachineMarkerMapper(), http.StatusCreated)
	a.do(http.MethodPost, r.path("clients", id, "protocol-mappers", "models"), kcaPreferredUsernameMapper(), http.StatusCreated)

	var role kcaRole
	a.get(r.path("roles", kcaComputeUser), &role)
	a.do(http.MethodPost, r.path("clients", id, "scope-mappings", "realm"), []kcaRole{role}, http.StatusNoContent)
	var user struct {
		ID string `json:"id"`
	}
	a.get(r.path("clients", id, "service-account-user"), &user)
	a.do(http.MethodPost, r.path("users", user.ID, "role-mappings", "realm"), []kcaRole{role}, http.StatusNoContent)

	r.wantDefaultScopes(t, id, "basic", r.audience)
	return id
}

// onlyScopes detaches every scope in the client's list except keep.
func (r *kcRealm) onlyScopes(t *testing.T, clientID, list string, keep ...string) {
	t.Helper()
	var linked []kcaScopeRef
	r.admin.get(r.path("clients", clientID, list), &linked)
	for _, s := range linked {
		if !slices.Contains(keep, s.Name) {
			r.admin.do(http.MethodDelete, r.path("clients", clientID, list, s.ID), nil, http.StatusNoContent)
		}
	}
}

// wantDefaultScopes fails unless the client's default scopes are exactly
// want and it has no optional scope.
func (r *kcRealm) wantDefaultScopes(t *testing.T, clientID string, want ...string) {
	t.Helper()
	var def, opt []kcaScopeRef
	r.admin.get(r.path("clients", clientID, "default-client-scopes"), &def)
	r.admin.get(r.path("clients", clientID, "optional-client-scopes"), &opt)
	names := make([]string, 0, len(def))
	for _, s := range def {
		names = append(names, s.Name)
	}
	if !kcaSameSet(names, want) || len(opt) != 0 {
		t.Fatalf("client scopes: default %v, %d optional; want default %v and no optional", names, len(opt), want)
	}
}

// setEnabled turns the client on or off, as the control plane does when a
// service account is disabled.
func (r *kcRealm) setEnabled(t *testing.T, clientID string, enabled bool) {
	t.Helper()
	var rep map[string]any
	r.admin.get(r.path("clients", clientID), &rep)
	rep["enabled"] = enabled
	r.admin.do(http.MethodPut, r.path("clients", clientID), rep, http.StatusNoContent)
}

func kcaSameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// kcaFetchJSON GETs url and decodes it into into.
func kcaFetchJSON(t *testing.T, client *http.Client, u string, into any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatalf("build GET %s: %v", u, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body := kcaRead(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: HTTP %d: %s", u, resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, into); err != nil {
		t.Fatalf("decode GET %s: %v", u, err)
	}
}
