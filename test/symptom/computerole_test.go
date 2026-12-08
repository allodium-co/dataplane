package symptom

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/extauthz"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/pgtest"
	"github.com/allodium-co/dataplane/internal/querylog"
)

// queryLogHostName is the data plane's query-log host, as the gateway
// serves it beside the catalog and the warehouses.
const queryLogHostName = "query-log.dp.example.com"

// workspaceGateway is the auth gateway's verifier as production wires it for
// a signed-in workspace user: the checker on the issuer's ES256 key set and a
// replay store, behind the Envoy ext_authz server, whose log is kept so a
// test can read its decision lines.
type workspaceGateway struct {
	server  *extauthz.Server
	issuer  *ecdsa.PrivateKey
	browser *ecdsa.PrivateKey
	logs    *bytes.Buffer
}

func newWorkspaceGateway(t *testing.T) *workspaceGateway {
	t.Helper()
	g := &workspaceGateway{issuer: newP256(t), browser: newP256(t), logs: &bytes.Buffer{}}
	keys := staticKeys{set: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &g.issuer.PublicKey, KeyID: catalogIssuerKID, Algorithm: "ES256", Use: "sig"},
	}}}
	checker, err := app.NewChecker(domain.Config{
		Issuer: catalogIssuer, Audience: catalogAudience, AllowedOrigin: catalogOrigin,
	}, keys, noReplay{}, nil)
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	g.server = extauthz.New(checker, slog.New(slog.NewTextHandler(g.logs, nil)))
	return g
}

// userToken is the user's DPoP-bound access token as the IdP issues it to
// the workspace, with roles as its allodium_roles; nil leaves the claim out.
func (g *workspaceGateway) userToken(t *testing.T, roles []string) string {
	t.Helper()
	thumb, err := (&jose.JSONWebKey{Key: &g.browser.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{
		"iss": catalogIssuer, "sub": catalogUserSub, "aud": catalogAudience, "typ": "DPoP",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"cnf": map[string]any{"jkt": base64.RawURLEncoding.EncodeToString(thumb)},
	}
	if roles != nil {
		claims["allodium_roles"] = roles
	}
	return signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: g.issuer, KeyID: catalogIssuerKID}}, nil, claims)
}

// send asks the gateway about the browser's request with token to host, as
// the workspace page sends it: the token, a fresh DPoP proof for exactly
// that method and URL, and the workspace's Origin. A catalog request comes
// with the catalog route's guard mark.
func (g *workspaceGateway) send(t *testing.T, token, method, host, path string) *authv3.CheckResponse {
	t.Helper()
	ath := sha256.Sum256([]byte(token))
	proof := signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: g.browser}, (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"), map[string]any{
		"jti": strconv.FormatInt(time.Now().UnixNano(), 36), "htm": method,
		"htu": "https://" + host + path, "iat": time.Now().Unix(),
		"ath": base64.RawURLEncoding.EncodeToString(ath[:]),
	})
	var ext map[string]string
	if host == catalogHostName {
		ext = map[string]string{catalogGuardRoute: "true"}
	}
	resp, err := g.server.Check(t.Context(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: method, Host: host, Path: path,
			Headers: map[string]string{"authorization": "DPoP " + token, "dpop": proof, "origin": catalogOrigin},
		}},
		ContextExtensions: ext,
	}})
	if err != nil {
		t.Fatalf("Check(%s %s%s): %v", method, host, path, err)
	}
	return resp
}

// Symptom: a workspace user whose roles give them no use of the workspace's
// compute, so the workspace hides the SQL editor from them, can still query
// a running warehouse: signed in with their own valid DPoP-bound token, they
// POST a statement straight to its wh-<id> host, and the gateway forwards
// it, because it checks only who issued the token and for whom. The gateway
// must answer 403 compute_role_required, with no challenge for other
// credentials, and log that reason, for a token whose allodium_roles names
// no compute role, only another role, or only compute:monitor, which watches
// queries without running them.
func TestWarehouseRefusesAUserWithoutAComputeRole(t *testing.T) {
	for name, roles := range map[string][]string{
		"no role claim":    nil,
		"workspace:viewer": {"workspace:viewer"},
		"compute:monitor":  {"compute:monitor"},
	} {
		t.Run(name, func(t *testing.T) {
			g := newWorkspaceGateway(t)

			resp := g.send(t, g.userToken(t, roles), "POST", salesWarehouse, "/v1/statement")

			if resp.GetStatus().GetCode() == int32(codes.OK) {
				t.Fatal("the gateway forwards the statement to the warehouse, want it refused")
			}
			denied := resp.GetDeniedResponse()
			if status, body := denied.GetStatus().GetCode(), denied.GetBody(); status != 403 || body != "compute_role_required" {
				t.Fatalf("the browser sees %d %q, want 403 \"compute_role_required\"", status, body)
			}
			if challenge, ok := deniedHeaders(resp)["www-authenticate"]; ok {
				t.Fatalf("the refusal challenges for other credentials: %q", challenge)
			}
			if logs := g.logs.String(); !strings.Contains(logs, "reason=compute_role_required") {
				t.Fatalf("the decision log does not name compute_role_required:\n%s", logs)
			}
		})
	}
}

// Controls: a user whose allodium_roles lets them use compute still has
// their statement forwarded with their token as Trino's Bearer; and a user
// with no compute role still browses the catalog and reads their own query
// history through the same gateway.
func TestWarehouseAdmitsAComputeUserAndOtherHostsStayOpen(t *testing.T) {
	for _, tc := range []struct {
		name, host, method, path string
		roles                    []string
	}{
		{name: "compute:user on a warehouse", host: salesWarehouse, method: "POST", path: "/v1/statement", roles: []string{"compute:user"}},
		{name: "compute:manager on a warehouse", host: salesWarehouse, method: "POST", path: "/v1/statement", roles: []string{"compute:manager"}},
		{name: "workspace:admin on a warehouse", host: salesWarehouse, method: "POST", path: "/v1/statement", roles: []string{"workspace:admin"}},
		{name: "no compute role on the catalog", host: catalogHostName, method: "GET", path: ownTablePath},
		{name: "workspace:viewer on the catalog", host: catalogHostName, method: "GET", path: ownTablePath, roles: []string{"workspace:viewer"}},
		{name: "no compute role on the query log", host: queryLogHostName, method: "GET", path: querylog.QueriesPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newWorkspaceGateway(t)
			token := g.userToken(t, tc.roles)

			resp := g.send(t, token, tc.method, tc.host, tc.path)

			if resp.GetStatus().GetCode() != int32(codes.OK) || resp.GetOkResponse() == nil {
				denied := resp.GetDeniedResponse()
				t.Fatalf("the browser sees %d %q, want the request forwarded", denied.GetStatus().GetCode(), denied.GetBody())
			}
			if got := forwardedHeaders(resp)["authorization"]; got != "Bearer "+token {
				t.Fatalf("the upstream gets authorization %q, want the user's token as Bearer", got)
			}
		})
	}
}

// kernelToken is the access token a notebook tool's identity container
// holds for the tool's owner: issued to the workspace's kernel client, bound
// to the container's own DPoP key, with only the basic scope, so no
// preferred_username; roles is its allodium_roles, nil leaving the claim out.
func (g *workspaceGateway) kernelToken(t *testing.T, roles []string) string {
	t.Helper()
	thumb, err := (&jose.JSONWebKey{Key: &g.browser.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{
		"iss": catalogIssuer, "sub": catalogUserSub, "aud": catalogAudience, "typ": "DPoP",
		"azp": "dataplane-kernel-ws-1", "scope": "basic",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"cnf": map[string]any{"jkt": base64.RawURLEncoding.EncodeToString(thumb)},
	}
	if roles != nil {
		claims["allodium_roles"] = roles
	}
	return signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: g.issuer, KeyID: catalogIssuerKID}}, nil, claims)
}

// sendFromKernel asks the gateway about a notebook kernel's statement to
// host, as the Trino client in the tool pod sends it through the ingress:
// the kernel token and a fresh proof of the container's key, and no Origin,
// since no browser sends it.
func (g *workspaceGateway) sendFromKernel(t *testing.T, token, host string) *authv3.CheckResponse {
	t.Helper()
	ath := sha256.Sum256([]byte(token))
	proof := signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: g.browser}, (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"), map[string]any{
		"jti": strconv.FormatInt(time.Now().UnixNano(), 36), "htm": "POST",
		"htu": "https://" + host + "/v1/statement", "iat": time.Now().Unix(),
		"ath": base64.RawURLEncoding.EncodeToString(ath[:]),
	})
	resp, err := g.server.Check(t.Context(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "POST", Host: host, Path: "/v1/statement",
			Headers: map[string]string{"authorization": "DPoP " + token, "dpop": proof},
		}},
	}})
	if err != nil {
		t.Fatalf("Check(POST %s/v1/statement): %v", host, err)
	}
	return resp
}

// Symptom: a notebook kernel is a second way to a warehouse. A user with no
// compute role who obtains a kernel token, which needs no tool session of
// theirs, sends its SQL to the warehouse host and the gateway forwards it.
// A kernel token is held to the same compute role as a browser's: one
// naming none is refused 403 compute_role_required. Control: a kernel token
// carrying compute:user, the one platform role a kernel token is given for
// an owner allowed to use compute, has its statement forwarded, so notebook
// SQL keeps working.
func TestNotebookKernelNeedsAComputeRole(t *testing.T) {
	t.Run("kernel token without a compute role", func(t *testing.T) {
		g := newWorkspaceGateway(t)

		resp := g.sendFromKernel(t, g.kernelToken(t, nil), salesWarehouse)

		if resp.GetStatus().GetCode() == int32(codes.OK) {
			t.Fatal("the gateway forwards the kernel's statement to the warehouse, want it refused")
		}
		denied := resp.GetDeniedResponse()
		if status, body := denied.GetStatus().GetCode(), denied.GetBody(); status != 403 || body != "compute_role_required" {
			t.Fatalf("the kernel sees %d %q, want 403 \"compute_role_required\"", status, body)
		}
	})

	t.Run("kernel token with compute:user", func(t *testing.T) {
		g := newWorkspaceGateway(t)
		token := g.kernelToken(t, []string{"compute:user"})

		resp := g.sendFromKernel(t, token, salesWarehouse)

		if resp.GetStatus().GetCode() != int32(codes.OK) || resp.GetOkResponse() == nil {
			denied := resp.GetDeniedResponse()
			t.Fatalf("the kernel sees %d %q, want its statement forwarded", denied.GetStatus().GetCode(), denied.GetBody())
		}
		if got := forwardedHeaders(resp)["authorization"]; got != "Bearer "+token {
			t.Fatalf("Trino gets authorization %q, want the kernel's token as Bearer", got)
		}
	})
}

// Symptom: a dbt project's machine client, whose service account the realm
// gives no compute role, queries a warehouse over HTTP Basic and the gateway
// forwards it, so a client nobody allowed to use compute runs queries. The
// gateway must refuse it with the machine path's one 401
// machine_access_denied, the same answer as every other machine refusal,
// and log compute_role_required as its cause. Control: the same client
// whose service account has compute:user has its statement forwarded.
func TestMachineClientNeedsAComputeRole(t *testing.T) {
	t.Run("without a compute role", func(t *testing.T) {
		g := newMachineGatewayGranting(t, nil)

		resp := g.sendBasic(t, "POST", "/v1/statement")

		if resp.GetStatus().GetCode() == int32(codes.OK) {
			t.Fatal("the gateway forwards the machine client's statement to the warehouse, want it refused")
		}
		denied := resp.GetDeniedResponse()
		if status, body := denied.GetStatus().GetCode(), denied.GetBody(); status != 401 || body != "unauthorized\n" {
			t.Fatalf("the client sees %d %q, want the machine path's 401", status, body)
		}
		if challenge, ok := deniedHeaders(resp)["www-authenticate"]; ok {
			t.Fatalf("the refusal challenges for a credential: %q", challenge)
		}
		logs := g.logs.String()
		if !strings.Contains(logs, "reason=machine_access_denied") || !strings.Contains(logs, "cause=compute_role_required") {
			t.Fatalf("the decision log does not name machine_access_denied caused by compute_role_required:\n%s", logs)
		}
	})

	t.Run("with compute:user", func(t *testing.T) {
		g := newMachineGateway(t)

		resp := g.sendBasic(t, "POST", "/v1/statement")

		wantForwarded(t, resp, "submitting a statement")
		if got := forwardedHeaders(resp)["authorization"]; got != "Bearer "+g.realmToken {
			t.Fatalf("Trino gets authorization %q, want the realm's token for the client as Bearer", got)
		}
	})
}

// Two users' finished queries, as the query log records them: Trino's user
// as user_name and the gateway's trace token, the user's sub, as user_id.
const (
	historyAliceSub = "7d6f2b0e-5a41-4c1e-9b3a-a11ce0000001"
	historyBobSub   = "7d6f2b0e-5a41-4c1e-9b3a-b0b000000002"
	historyPassword = "symptom-query-log-pw" //nolint:gosec // a throwaway test server's password
)

// queryHistory is the query log's store, installed by the real Setup on the
// test Postgres and holding one finished query of alice's and one of bob's,
// with the real read API over it as the read Deployment serves it: the real
// TokenVerifier on the issuer's key set and the real Reader logged in as
// the reader role.
type queryHistory struct {
	server *httptest.Server
	issuer *ecdsa.PrivateKey
}

func newQueryHistory(t *testing.T) *queryHistory {
	t.Helper()
	admin := pgtest.Admin(t)
	admin.Database = ""
	if _, err := querylog.Setup(t.Context(), admin, querylog.SetupConfig{
		WriterPassword: historyPassword, ReaderPassword: historyPassword,
		MaintainerPassword: historyPassword, PolarisPassword: historyPassword,
		PolarisRole: querylog.DefaultPolarisRole, PolarisDatabase: querylog.DefaultPolarisDatabase,
		RetentionMonths: querylog.DefaultRetentionMonths,
	}, time.Now()); err != nil {
		t.Fatalf("query log setup: %v", err)
	}
	if _, err := pgtest.AdminConn(t, querylog.Database).Exec(t.Context(), "TRUNCATE query_log.records"); err != nil {
		t.Fatalf("empty the query log: %v", err)
	}
	writer := pgtest.MustConnect(t, querylog.WriterRole, historyPassword, querylog.Database)
	for _, q := range []struct{ id, user, sub string }{
		{"alice-query", "alice@acme.test", historyAliceSub},
		{"bob-query", "bob@acme.test", historyBobSub},
	} {
		if _, err := writer.Exec(t.Context(), `INSERT INTO query_log.records
  (query_id, user_name, user_id, warehouse_id, query_state, query_text) VALUES ($1, $2, $3, 'wh-sales', 'FINISHED', 'SELECT 1')`,
			q.id, q.user, q.sub); err != nil {
			t.Fatalf("record %s: %v", q.id, err)
		}
	}

	h := &queryHistory{issuer: newP256(t)}
	set, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &h.issuer.PublicKey, KeyID: catalogIssuerKID, Algorithm: "ES256", Use: "sig"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jwks.NewStatic(string(set))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := querylog.NewTokenVerifier(keys, catalogIssuer, catalogAudience, nil)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig = pgtest.Config(t, querylog.ReaderRole, historyPassword, querylog.Database)
	pool, err := pgxpool.NewWithConfig(t.Context(), pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	h.server = httptest.NewServer(querylog.NewReadHandler(verifier, querylog.NewReader(pool), slog.New(slog.DiscardHandler), time.Now))
	t.Cleanup(h.server.Close)
	return h
}

// queryIDs asks the history for its queries as the holder of a token for
// sub with roles as its allodium_roles, as the gateway forwards the
// workspace's request, and returns the ids of the queries it is shown.
func (h *queryHistory) queryIDs(t *testing.T, sub string, roles []string) []string {
	t.Helper()
	token := signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: h.issuer, KeyID: catalogIssuerKID}}, nil, map[string]any{
		"iss": catalogIssuer, "sub": sub, "aud": catalogAudience, "typ": "DPoP",
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		"cnf": map[string]any{"jkt": "browser-key-thumbprint"}, "allodium_roles": roles,
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, h.server.URL+querylog.QueriesPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", querylog.QueriesPath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the query history answers %d %s, want 200", resp.StatusCode, body)
	}
	var page struct {
		Queries []struct {
			QueryID string `json:"query_id"`
		} `json:"queries"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("query history page %s: %v", body, err)
	}
	ids := []string{}
	for _, q := range page.Queries {
		ids = append(ids, q.QueryID)
	}
	slices.Sort(ids)
	return ids
}

// Symptom: a user given compute:monitor, the role for watching every user's
// queries, opens the query history and sees only the queries they ran
// themselves, since the history shows everyone's only to a workspace admin.
// Through the real read API, token verifier and reader over the store, a
// token naming only compute:monitor must be shown both users' queries.
// Control: a workspace:viewer is still shown only their own.
func TestQueryHistoryShowsAMonitorEveryonesQueries(t *testing.T) {
	h := newQueryHistory(t)

	if got, want := h.queryIDs(t, historyAliceSub, []string{"compute:monitor"}), []string{"alice-query", "bob-query"}; !slices.Equal(got, want) {
		t.Fatalf("a compute:monitor is shown queries %q, want every user's %q", got, want)
	}
	if got, want := h.queryIDs(t, historyAliceSub, []string{"workspace:viewer"}), []string{"alice-query"}; !slices.Equal(got, want) {
		t.Fatalf("a workspace:viewer is shown queries %q, want only their own %q", got, want)
	}
}
