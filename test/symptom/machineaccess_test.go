package symptom

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc/codes"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/extauthz"
)

// A dbt project of the same data plane as the catalog tests, querying one
// of its warehouses with the machine client it was given.
const (
	warehouseDomain   = "dp.example.com"
	salesWarehouse    = "wh-sales.dp.example.com"
	dbtClientID       = "dbt-prod"
	dbtClientSecret   = "dbt-Secret-7f3a9c" //nolint:gosec // a test fixture, not a real credential
	dbtServiceAccount = "service-account-dbt-prod"
	queryNextURI      = "/v1/statement/queued/20261208_101010_00001_abcde/y1a2b3c4/1"
)

// machineGateway is the auth gateway's verifier as the composition root
// wires it once machine access is on: the checker on the issuer's key set,
// with the machine path enabled over a client registry and the realm's token
// endpoint, behind the Envoy ext_authz server.
type machineGateway struct {
	server  *extauthz.Server
	issuer  *ecdsa.PrivateKey
	browser *ecdsa.PrivateKey
	// realmToken is the token the realm mints for the dbt client.
	realmToken string
	// logs is what the ext_authz server logs, its decision lines included.
	logs *bytes.Buffer
}

// newMachineGateway is the gateway of a data plane whose realm grants the
// dbt client's service account compute:user, so it may run queries.
func newMachineGateway(t *testing.T) *machineGateway {
	t.Helper()
	return newMachineGatewayGranting(t, []string{"compute:user"})
}

// newMachineGatewayGranting is the gateway of a data plane whose realm
// grants the dbt client's service account roles in allodium_roles; nil
// leaves the claim out.
func newMachineGatewayGranting(t *testing.T, roles []string) *machineGateway {
	t.Helper()
	g := &machineGateway{issuer: newP256(t), browser: newP256(t), logs: &bytes.Buffer{}}
	keys := staticKeys{set: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &g.issuer.PublicKey, KeyID: catalogIssuerKID, Algorithm: "ES256", Use: "sig"},
	}}}
	checker, err := app.NewChecker(domain.Config{
		Issuer: catalogIssuer, Audience: catalogAudience, AllowedOrigin: catalogOrigin,
	}, keys, noReplay{}, nil)
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	g.realmToken = g.serviceAccountToken(t, roles)
	if err := checker.EnableMachineAccess(app.MachineAccess{
		WarehouseDomain: warehouseDomain,
		Credentials:     clientRegistry{dbtClientID: dbtClientSecret},
		Tokens:          realmTokenEndpoint{dbtClientID: g.realmToken},
	}); err != nil {
		t.Fatalf("EnableMachineAccess: %v", err)
	}
	g.server = extauthz.New(checker, slog.New(slog.NewTextHandler(g.logs, nil)))
	return g
}

// serviceAccountToken is the access token the realm mints for the dbt
// client's service account with client credentials: unbound, for the data
// plane's audience, naming the client and marked as a machine token, with
// roles as its allodium_roles unless roles is nil.
func (g *machineGateway) serviceAccountToken(t *testing.T, roles []string) string {
	t.Helper()
	now := time.Now()
	claims := map[string]any{
		"iss": catalogIssuer, "sub": dbtServiceAccount, "aud": catalogAudience, "typ": "Bearer",
		"azp": dbtClientID, "preferred_username": dbtServiceAccount, domain.MachineMarkerClaim: true, "groups": []string{"analysts"},
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	if roles != nil {
		claims["allodium_roles"] = roles
	}
	return signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: g.issuer, KeyID: catalogIssuerKID}}, nil, claims)
}

// clientRegistry is the data plane's machine clients and their secrets.
type clientRegistry map[string]string

func (r clientRegistry) Verify(_ context.Context, c domain.ClientCredentials) (app.MachineIdentity, error) {
	if secret, ok := r[c.ClientID]; !ok || secret != c.Secret() {
		return app.MachineIdentity{}, fmt.Errorf("client registry: %w", app.ErrCredentialRefused)
	}
	return app.MachineIdentity{ClientID: c.ClientID}, nil
}

// realmTokenEndpoint is the realm's token endpoint: the token it mints for
// each client it knows.
type realmTokenEndpoint map[string]string

func (r realmTokenEndpoint) Mint(_ context.Context, id app.MachineIdentity) (string, error) {
	token, ok := r[id.ClientID]
	if !ok {
		return "", fmt.Errorf("token endpoint: HTTP 401: %w", app.ErrTokenRefused)
	}
	return token, nil
}

// dbtCredential is the Authorization value of the dbt client with secret.
func dbtCredential(secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(dbtClientID+":"+secret))
}

// send asks the gateway about a request to host with headers, as Envoy
// hands it over.
func (g *machineGateway) send(t *testing.T, host, method, path string, headers map[string]string) *authv3.CheckResponse {
	t.Helper()
	resp, err := g.server.Check(t.Context(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: method, Host: host, Path: path, Headers: headers,
		}},
	}})
	if err != nil {
		t.Fatalf("Check(%s %s): %v", method, path, err)
	}
	return resp
}

// sendBasic is the dbt client's request to the sales warehouse, as a Trino
// client library sends it: the client's credential with HTTP Basic, no
// Origin, no DPoP.
func (g *machineGateway) sendBasic(t *testing.T, method, path string) *authv3.CheckResponse {
	t.Helper()
	return g.send(t, salesWarehouse, method, path, map[string]string{"authorization": dbtCredential(dbtClientSecret)})
}

func forwardedHeaders(resp *authv3.CheckResponse) map[string]string {
	out := map[string]string{}
	for _, h := range resp.GetOkResponse().GetHeaders() {
		out[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	return out
}

func deniedHeaders(resp *authv3.CheckResponse) map[string]string {
	out := map[string]string{}
	for _, h := range resp.GetDeniedResponse().GetHeaders() {
		out[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	return out
}

func wantForwarded(t *testing.T, resp *authv3.CheckResponse, what string) {
	t.Helper()
	if resp.GetStatus().GetCode() != int32(codes.OK) || resp.GetOkResponse() == nil {
		denied := resp.GetDeniedResponse()
		t.Fatalf("%s: the client sees %d %q, want it forwarded to the warehouse", what, denied.GetStatus().GetCode(), denied.GetBody())
	}
}

// Symptom: dbt, a JDBC driver or a BI tool cannot hold a browser key, so it
// queries a warehouse with the machine client's ID and secret over HTTP
// Basic, the only scheme Trino's clients send a password with. The gateway
// takes only browser DPoP tokens and refuses it, so no such tool can query a
// warehouse at all. The gateway must forward the statement, its nextUri
// pages and its cancel to the warehouse, with a token the realm minted for
// the client as Trino's Bearer and extra credential and nothing of the
// client's secret, and still refuse everything else on the host.
func TestMachineClientQueriesWarehouseWithBasic(t *testing.T) {
	g := newMachineGateway(t)
	basic := dbtCredential(dbtClientSecret)

	resp := g.sendBasic(t, "POST", "/v1/statement")

	wantForwarded(t, resp, "submitting a statement")
	headers := forwardedHeaders(resp)
	if headers["authorization"] != "Bearer "+g.realmToken {
		t.Fatalf("Trino gets authorization %q, want the realm's token for the client as Bearer", headers["authorization"])
	}
	if headers["x-trino-extra-credential"] != "token="+g.realmToken {
		t.Fatalf("Trino gets extra credential %q, want the realm's token", headers["x-trino-extra-credential"])
	}
	for name, v := range headers {
		if strings.Contains(v, basic[len("Basic "):]) || strings.Contains(v, dbtClientSecret) {
			t.Fatalf("Trino gets the client's credential in %s", name)
		}
	}
	if removed := resp.GetOkResponse().GetHeadersToRemove(); !slices.Contains(removed, "x-trino-user") {
		t.Fatalf("the client may choose whom Trino runs its query as: removed %v", removed)
	}

	wantForwarded(t, g.sendBasic(t, "GET", queryNextURI), "following the statement's nextUri")
	wantForwarded(t, g.sendBasic(t, "DELETE", queryNextURI), "cancelling the statement")

	if resp := g.sendBasic(t, "GET", "/v1/query/20261208_101010_00001_abcde"); resp.GetStatus().GetCode() == int32(codes.OK) {
		t.Fatal("the gateway forwards a machine client's read of Trino's query list, want it refused")
	}
}

// Control: the same credential where it does not belong, a wrong secret, or
// a browser sending it, all get the same 401, which tells them nothing about
// why and invites no browser to prompt for a password.
func TestMachineClientRefusalsLookAlike(t *testing.T) {
	g := newMachineGateway(t)
	basic := dbtCredential(dbtClientSecret)
	cases := []struct {
		name, host, path string
		headers          map[string]string
	}{
		{name: "on the catalog host", host: catalogHostName, path: "/v1/statement", headers: map[string]string{"authorization": basic}},
		{name: "with a wrong secret", host: salesWarehouse, path: "/v1/statement",
			headers: map[string]string{"authorization": dbtCredential("guess")}},
		{name: "from the workspace page", host: salesWarehouse, path: "/v1/statement",
			headers: map[string]string{"authorization": basic, "origin": catalogOrigin}},
		{name: "beside a DPoP proof", host: salesWarehouse, path: "/v1/statement",
			headers: map[string]string{"authorization": basic, "dpop": "x.y.z"}},
		{name: "to Trino's query list", host: salesWarehouse, path: "/v1/query/20261208_101010_00001_abcde",
			headers: map[string]string{"authorization": basic}},
	}
	var first *authv3.DeniedHttpResponse
	var firstHeaders map[string]string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			method := "POST"
			if strings.HasPrefix(tc.path, "/v1/query/") {
				method = "GET"
			}
			resp := g.send(t, tc.host, method, tc.path, tc.headers)

			if resp.GetStatus().GetCode() == int32(codes.OK) {
				t.Fatal("the gateway forwards it, want it refused")
			}
			denied, headers := resp.GetDeniedResponse(), deniedHeaders(resp)
			if denied.GetStatus().GetCode() != 401 {
				t.Fatalf("the client sees %d %q, want 401", denied.GetStatus().GetCode(), denied.GetBody())
			}
			if _, ok := headers["www-authenticate"]; ok {
				t.Fatalf("the refusal challenges for a credential: %q", headers["www-authenticate"])
			}
			if first == nil {
				first, firstHeaders = denied, headers
				return
			}
			if denied.GetBody() != first.GetBody() || !maps.Equal(headers, firstHeaders) {
				t.Fatalf("the client sees %q %v, want the same as every other refusal: %q %v",
					denied.GetBody(), headers, first.GetBody(), firstHeaders)
			}
		})
	}
}

// Control: with machine access on, a browser's access token sent as a plain
// Bearer token, as anyone who copied it could, is still refused.
func TestBrowserTokenAsBearerStillRefusedOnWarehouse(t *testing.T) {
	g := newMachineGateway(t)
	thumb, err := (&jose.JSONWebKey{Key: &g.browser.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	browserToken := signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: g.issuer, KeyID: catalogIssuerKID}}, nil, map[string]any{
		"iss": catalogIssuer, "sub": catalogUserSub, "aud": catalogAudience, "typ": "DPoP",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"cnf": map[string]any{"jkt": base64.RawURLEncoding.EncodeToString(thumb)},
	})

	for name, token := range map[string]string{"a browser's token": browserToken, "a machine client's token": g.realmToken} {
		resp := g.send(t, salesWarehouse, "POST", "/v1/statement", map[string]string{"authorization": "Bearer " + token})
		if resp.GetStatus().GetCode() == int32(codes.OK) {
			t.Fatalf("the gateway forwards %s sent as Bearer, want it refused", name)
		}
		if denied := resp.GetDeniedResponse(); denied.GetStatus().GetCode() != 401 || denied.GetBody() != "bad_auth_scheme" {
			t.Fatalf("%s as Bearer: the client sees %d %q, want 401 \"bad_auth_scheme\"", name, denied.GetStatus().GetCode(), denied.GetBody())
		}
	}
}
