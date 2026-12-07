package symptom

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"strconv"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc/codes"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/extauthz"
)

// The workspace and catalog host of one data plane, as the gateway serves
// them, and a user signed in to it.
const (
	catalogIssuer     = "https://idp.example.com/realms/acme"
	catalogAudience   = "allodium-data-plane"
	catalogOrigin     = "https://acme.app.allodium.io"
	catalogHostName   = "catalog.dp.example.com"
	catalogUserSub    = "user-42"
	catalogIssuerKID  = "issuer-1"
	ownTablePath      = "/api/catalog/v1/acme/namespaces/user_42/tables/mine"
	catalogGuardRoute = "catalog_guard" // the context extension the catalog route sets
)

// catalogGateway is the auth gateway's verifier wired as production wires
// it for the catalog host: the checker on the issuer's ES256 key set and a
// replay store, behind the Envoy ext_authz server. Identity sync is off, so
// no Polaris is needed: the question is only whether the gateway forwards.
type catalogGateway struct {
	server  *extauthz.Server
	issuer  *ecdsa.PrivateKey
	browser *ecdsa.PrivateKey
	token   string
}

// newCatalogGateway wires the gateway, with each of setup applied to the
// checker as the composition root applies what it has configured.
func newCatalogGateway(t *testing.T, setup ...func(*app.Checker) error) *catalogGateway {
	t.Helper()
	g := &catalogGateway{issuer: newP256(t), browser: newP256(t)}
	keys := staticKeys{set: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &g.issuer.PublicKey, KeyID: catalogIssuerKID, Algorithm: "ES256", Use: "sig"},
	}}}
	checker, err := app.NewChecker(domain.Config{
		Issuer: catalogIssuer, Audience: catalogAudience, AllowedOrigin: catalogOrigin,
	}, keys, noReplay{}, nil)
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	for _, s := range setup {
		if err := s(checker); err != nil {
			t.Fatalf("checker setup: %v", err)
		}
	}
	g.server = extauthz.New(checker, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	g.token = g.accessToken(t)
	return g
}

// staticKeys is the issuer's published key set.
type staticKeys struct{ set jose.JSONWebKeySet }

func (k staticKeys) KeySet(context.Context) (jose.JSONWebKeySet, error) { return k.set, nil }

func newP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// accessToken is the user's access token, bound to the browser's key, as
// the IdP issues it to the workspace.
func (g *catalogGateway) accessToken(t *testing.T) string {
	t.Helper()
	thumb, err := (&jose.JSONWebKey{Key: &g.browser.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	return signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: g.issuer, KeyID: catalogIssuerKID}}, nil, map[string]any{
		"iss": catalogIssuer, "sub": catalogUserSub, "aud": catalogAudience, "typ": "DPoP",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"cnf": map[string]any{"jkt": base64.RawURLEncoding.EncodeToString(thumb)},
	})
}

// proof is the browser's DPoP proof for one request. A proof is single use
// and bound to its method and URL, so every request gets its own.
func (g *catalogGateway) proof(t *testing.T, method, path string) string {
	t.Helper()
	ath := sha256.Sum256([]byte(g.token))
	opts := (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt")
	return signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: g.browser}, opts, map[string]any{
		"jti": strconv.FormatInt(time.Now().UnixNano(), 36), "htm": method,
		"htu": "https://" + catalogHostName + path, "iat": time.Now().Unix(),
		"ath": base64.RawURLEncoding.EncodeToString(ath[:]),
	})
}

func signJWT(t *testing.T, key jose.SigningKey, opts *jose.SignerOptions, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(key, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	s, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// send asks the gateway about the browser's request to the catalog host, as
// the catalog route hands it over: with the body Envoy buffered and the
// route's guard mark.
func (g *catalogGateway) send(t *testing.T, method, path, body string) *authv3.CheckResponse {
	t.Helper()
	headers := map[string]string{
		"authorization": "DPoP " + g.token,
		"dpop":          g.proof(t, method, path),
		"origin":        catalogOrigin,
	}
	if body != "" {
		headers["content-type"] = "application/json"
		headers["content-length"] = strconv.Itoa(len(body))
	}
	resp, err := g.server.Check(t.Context(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: method, Host: catalogHostName, Path: path, Headers: headers, RawBody: []byte(body),
		}},
		ContextExtensions: map[string]string{catalogGuardRoute: "true"},
	}})
	if err != nil {
		t.Fatalf("Check(%s %s): %v", method, path, err)
	}
	return resp
}

// Symptom: a workspace user, signed in with their own DPoP-bound token and
// allowed to write to tables in their own namespace, sends through the
// gateway's catalog host a commit to one of their own tables whose
// add-snapshot update lists another table's manifests, inline or through a
// manifest list in that table's directory. Polaris refuses a foreign
// manifest-list location but checks neither inline manifests nor what a
// manifest lists, so once the gateway forwards such a commit the user can
// read the other table's rows through their own and, by dropping it, have
// the other table's files purged. The gateway must answer 403
// catalog_write_refused and never forward it.
func TestCatalogWriteRefusesAForeignSnapshotCommit(t *testing.T) {
	g := newCatalogGateway(t)
	for _, tc := range []struct{ name, snapshot string }{
		{"inline manifests", `"manifests":["s3://warehouse/finance/salaries/metadata/f447b68e-m0.avro"]`},
		{"manifest list", `"manifest-list":"s3://warehouse/finance/salaries/metadata/snap-7-1-abc.avro"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attack := `{"identifier":{"namespace":["user_42"],"name":"mine"},"requirements":[],"updates":[` +
				`{"action":"add-snapshot","snapshot":{"snapshot-id":7,"timestamp-ms":1,"summary":{"operation":"append"},` +
				tc.snapshot + `}},` +
				`{"action":"set-snapshot-ref","ref-name":"main","snapshot-id":7,"type":"branch"}]}`

			resp := g.send(t, "POST", ownTablePath, attack)

			if resp.GetStatus().GetCode() == int32(codes.OK) {
				t.Fatal("the gateway forwards a commit naming another table's files to Polaris, want it refused")
			}
			denied := resp.GetDeniedResponse()
			if status, body := denied.GetStatus().GetCode(), denied.GetBody(); status != 403 || body != "catalog_write_refused" {
				t.Fatalf("the browser sees %d %q, want 403 \"catalog_write_refused\"", status, body)
			}
		})
	}
}

// Controls: the workspace's own catalog use goes through the same gateway
// unchanged: the table properties editor's commit, and loading a table.
func TestCatalogWriteAllowsTheWorkspacesOwnRequests(t *testing.T) {
	g := newCatalogGateway(t)
	for _, tc := range []struct {
		name, method, path, body string
	}{
		{name: "the UI's table properties commit", method: "POST", path: "/api/catalog/v1/acme/namespaces/sales/tables/orders", body: `{"identifier":{"namespace":["sales"],"name":"orders"},` +
			`"requirements":[],"updates":[{"action":"set-properties","updates":{"comment":"x"}},{"action":"remove-properties","removals":["owner"]}]}`},
		{name: "a table load", method: "GET", path: ownTablePath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := g.send(t, tc.method, tc.path, tc.body)
			if resp.GetStatus().GetCode() != int32(codes.OK) || resp.GetOkResponse() == nil {
				denied := resp.GetDeniedResponse()
				t.Fatalf("the browser sees %d %q, want the request forwarded to Polaris", denied.GetStatus().GetCode(), denied.GetBody())
			}
		})
	}
}

// catalogRules is the data plane's rule store as the gateway reads it: the
// acme catalog has a row filter on sales.orders and no other rule.
type catalogRules struct{}

func (catalogRules) RuleTables(_ context.Context, catalog string) ([]domain.TableName, error) {
	if catalog != "acme" {
		return nil, nil
	}
	return []domain.TableName{{Namespace: []string{"sales"}, Name: "orders"}}, nil
}

// withRuleStore is the gateway of a data plane whose rule store is on.
func withRuleStore(c *app.Checker) error { return c.EnableRenameGuard(catalogRules{}) }

// renameBody is the workspace's rename of sales.from to sales.to.
func renameBody(from, to string) string {
	return `{"source":{"namespace":["sales"],"name":"` + from + `"},"destination":{"namespace":["sales"],"name":"` + to + `"}}`
}

const tableRenamePath = "/api/catalog/v1/acme/tables/rename"

// Symptom: a workspace user, signed in with their own DPoP-bound token and
// allowed by Polaris to rename tables, renames through the gateway's catalog
// host a table that has an access rule. Rules are stored under a table's
// name, so once the gateway forwards the rename the table is read without
// its row filter, and a table renamed onto that name is read under a rule
// written for another. The gateway must answer 403 protected_table_rename,
// whichever end of the rename has the rule, and never forward it.
func TestCatalogRenameRefusesATableWithAccessRules(t *testing.T) {
	g := newCatalogGateway(t, withRuleStore)
	for _, tc := range []struct{ name, from, to string }{
		{"renaming the table away from its rules", "orders", "orders_old"},
		{"renaming another table onto its name, in other case", "tmp", "ORDERS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := g.send(t, "POST", tableRenamePath, renameBody(tc.from, tc.to))

			if resp.GetStatus().GetCode() == int32(codes.OK) {
				t.Fatal("the gateway forwards a rename of a table with access rules to Polaris, want it refused")
			}
			denied := resp.GetDeniedResponse()
			if status, body := denied.GetStatus().GetCode(), denied.GetBody(); status != 403 || body != "protected_table_rename" {
				t.Fatalf("the browser sees %d %q, want 403 \"protected_table_rename\"", status, body)
			}
		})
	}
}

// Control: renaming a table without access rules still goes through.
func TestCatalogRenameAllowsATableWithoutAccessRules(t *testing.T) {
	g := newCatalogGateway(t, withRuleStore)

	resp := g.send(t, "POST", tableRenamePath, renameBody("tmp", "tmp2"))

	if resp.GetStatus().GetCode() != int32(codes.OK) || resp.GetOkResponse() == nil {
		denied := resp.GetDeniedResponse()
		t.Fatalf("the browser sees %d %q, want the rename forwarded to Polaris", denied.GetStatus().GetCode(), denied.GetBody())
	}
}
