package querylog

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"

	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/pgtest"
)

const (
	readIssuer   = "https://idp.example.com/realms/acme"
	readAudience = "allodium-data-plane"
	readKID      = "issuer-1"
)

// newP256 is a fresh signing key.
func newP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// issuerKey is the test issuer's signing key, one per test binary.
var issuerKey = sync.OnceValue(func() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
})

func issuerKeySet() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &issuerKey().PublicKey, KeyID: readKID, Algorithm: "ES256", Use: "sig"}}}
}

// staticKeys is the issuer's published key set, as a pinned jwks.Source.
func staticKeys(t *testing.T) *jwks.Source {
	t.Helper()
	b, err := json.Marshal(issuerKeySet())
	if err != nil {
		t.Fatal(err)
	}
	src, err := jwks.NewStatic(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// signed signs claims with key under kid, as the issuer signs an access
// token.
func signed(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), kid))
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// tokenFor is a valid DPoP access token for sub, after edit changes its
// claims.
func tokenFor(t *testing.T, sub string, edit func(map[string]any)) string {
	t.Helper()
	claims := map[string]any{
		"iss": readIssuer,
		"sub": sub,
		"aud": readAudience,
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"typ": "DPoP",
		"cnf": map[string]any{"jkt": "browser-key-thumbprint"},
	}
	if edit != nil {
		edit(claims)
	}
	return signed(t, issuerKey(), readKID, claims)
}

// adminToken is carol's token, carrying the workspace admin role.
func adminToken(t *testing.T) string {
	t.Helper()
	return tokenFor(t, "carol", func(c map[string]any) { c["allodium_roles"] = []string{"workspace:admin"} })
}

func verifierOver(t *testing.T, keys KeySource) *TokenVerifier {
	t.Helper()
	v, err := NewTokenVerifier(keys, readIssuer, readAudience, nil)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// readServer is the real read API over db, verifying tokens with the real
// verifier against the issuer's key set.
func readServer(t *testing.T, db ReadTxBeginner) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(NewReadHandler(verifierOver(t, staticKeys(t)), NewReader(db), discardLog(), time.Now))
	t.Cleanup(srv.Close)
	return srv
}

// send makes a request with the given headers, each value its own header
// line.
func send(t *testing.T, method, rawURL string, header http.Header) reply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = header
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply{resp.StatusCode, resp.Header, b}
}

func bearer(token string) http.Header {
	return http.Header{"Authorization": {"Bearer " + token}}
}

// getQueries asks the API for query as the holder of token.
func getQueries(t *testing.T, srv *httptest.Server, token, query string) reply {
	t.Helper()
	return send(t, http.MethodGet, srv.URL+QueriesPath+"?"+query, bearer(token))
}

// requirePage checks a 200 page with the API's headers and decodes it.
func requirePage(t *testing.T, r reply) Page {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("status %d, want 200: %s", r.status, r.body)
	}
	if ct := r.header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type %q, want application/json", ct)
	}
	requireNoStore(t, r)
	var p Page
	if err := json.Unmarshal(r.body, &p); err != nil {
		t.Fatalf("page %s: %v", r.body, err)
	}
	return p
}

func requireNoStore(t *testing.T, r reply) {
	t.Helper()
	if cc := r.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control %q, want no-store", cc)
	}
}

// requireError checks an error response's status and exact body.
func requireError(t *testing.T, r reply, status int, body string) {
	t.Helper()
	if r.status != status || strings.TrimSpace(string(r.body)) != body {
		t.Errorf("got %d %s, want %d %s", r.status, r.body, status, body)
	}
	requireNoStore(t, r)
}

// ids are the page's query ids in order, a NULL one as "".
func ids(p Page) []string {
	out := []string{}
	for _, q := range p.Queries {
		id := ""
		if q.QueryID != nil {
			id = *q.QueryID
		}
		out = append(out, id)
	}
	return out
}

func requireIDs(t *testing.T, p Page, want []string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if got := ids(p); !slices.Equal(got, want) {
		t.Errorf("query ids %q, want %q", got, want)
	}
}

func rfc3339(t time.Time) string { return url.QueryEscape(t.Format(time.RFC3339Nano)) }

// A user who is not an admin sees their own queries and nothing else,
// whatever filter or cursor they send: the scope comes from their token
// alone.
func TestReadAPIShowsANonAdminOnlyTheirOwnQueries(t *testing.T) {
	db, base := readStore(t)
	srv := readServer(t, db)
	alice := tokenFor(t, "alice", nil)
	bobCursor := encodeCursor(Cursor{RecordedAt: recordedAt(t, base, "b-01"), QueryID: "b-01"})
	bobTieCursor := encodeCursor(Cursor{RecordedAt: recordedAt(t, base, "b-04"), QueryID: "b-04"})
	for _, tc := range []struct {
		name, query string
		want        []string
	}{
		{"no filter", "", aliceOrder},
		{"her own name", "user=alice", aliceOrder},
		{"bob's name", "user=bob", nil},
		{"bob's warehouse", "warehouse=wh-2", []string{"a-02", "a-05"}},
		{"bob's failures", "status=failed", []string{"a-02"}},
		{"bob's query text", "q=bob_secret", nil},
		{"text both of them ran", "q=100%25", []string{"a-02"}},
		{"every filter naming bob", "user=bob&warehouse=wh-2&status=failed&q=payroll", nil},
		{"a cursor made from bob's row", "cursor=" + bobCursor, aliceOrder[1:]},
		{"a cursor inside a tie with bob's row", "cursor=" + bobTieCursor, []string{"a-08", "a-07", "a-06", ""}},
		{"a cursor and bob's name", "user=bob&cursor=" + bobCursor, nil},
		{"a window reaching back further", "from=" + rfc3339(base.Add(-11*24*time.Hour)), append(slices.Clone(aliceOrder), "a-old")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := requirePage(t, getQueries(t, srv, alice, tc.query))
			if p.Scope != "own" {
				t.Errorf("scope %q, want own", p.Scope)
			}
			for _, q := range p.Queries {
				if q.User == nil || *q.User != "alice" {
					t.Fatalf("alice sees a row of %v: %s", q.User, *q.QueryText)
				}
			}
			requireIDs(t, p, tc.want)
		})
	}
}

// A workspace admin reads every user's queries; filters then narrow them.
func TestReadAPIShowsAnAdminEveryonesQueries(t *testing.T) {
	db, _ := readStore(t)
	srv := readServer(t, db)
	admin := adminToken(t)
	for _, tc := range []struct {
		name, query string
		want        []string
	}{
		{"no filter", "", allOrder},
		{"bob only", "user=bob", []string{"b-01", "b-02", "b-04", "b-03"}},
		{"text both ran", "q=100%25", []string{"a-02", "b-03"}},
		{"failures on wh-2", "status=failed&warehouse=wh-2", []string{"a-02", "b-02"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := requirePage(t, getQueries(t, srv, admin, tc.query))
			if p.Scope != "all" {
				t.Errorf("scope %q, want all", p.Scope)
			}
			requireIDs(t, p, tc.want)
		})
	}
}

// Through the real read handler, verifier and reader over the store, a
// token whose allodium_roles names compute:monitor, compute:manager or
// workspace:admin, alone or among others, reads every user's queries. One
// naming compute:user, another role, or the legacy admin name reads only
// the caller's own.
func TestReadAPIScopeFromTheRoleClaim(t *testing.T) {
	db, _ := readStore(t)
	srv := readServer(t, db)
	for name, tc := range map[string]struct {
		roles []string
		all   bool
	}{
		"compute:monitor alone":     {roles: []string{"compute:monitor"}, all: true},
		"compute:manager alone":     {roles: []string{"compute:manager"}, all: true},
		"workspace:admin alone":     {roles: []string{"workspace:admin"}, all: true},
		"compute:monitor in others": {roles: []string{"workspace:viewer", "compute:monitor"}, all: true},
		"workspace:admin in others": {roles: []string{"viewer", "workspace:admin"}, all: true},
		"compute:user alone":        {roles: []string{"compute:user"}},
		"workspace:viewer alone":    {roles: []string{"workspace:viewer"}},
		"the legacy admin name":     {roles: []string{"workspace_admin"}},
	} {
		t.Run(name, func(t *testing.T) {
			token := tokenFor(t, "alice", func(c map[string]any) { c["allodium_roles"] = tc.roles })
			p := requirePage(t, getQueries(t, srv, token, ""))
			scope, want := "own", aliceOrder
			if tc.all {
				scope, want = "all", allOrder
			}
			if p.Scope != scope {
				t.Errorf("scope %q, want %s", p.Scope, scope)
			}
			requireIDs(t, p, want)
		})
	}
}

// Subjects as the issuer writes them, unlike any username.
const (
	aliceSub   = "7d6f2b0e-5a41-4c1e-9b3a-a11ce0000001"
	bobSub     = "7d6f2b0e-5a41-4c1e-9b3a-b0b000000002"
	mallorySub = "7d6f2b0e-5a41-4c1e-9b3a-3a1100000003"
)

// queryEvent is a query-completed event as the Collector maps it, with
// Trino's user as userName and, when the query came through the gateway
// with a trace token, the token's sub as userID; an empty userID leaves
// user.id out, as on events recorded before Trino ran queries as the
// username.
func queryEvent(id, userName, userID string) *logspb.LogRecord {
	rec := withAttribute(selectRecord(), "trino.query.id", str(id))
	rec = withAttribute(rec, "user.name", str(userName))
	var sub *commonpb.AnyValue
	if userID != "" {
		sub = str(userID)
	}
	return withAttribute(rec, "user.id", sub)
}

// historyServer is a fresh store holding events, delivered by the Collector
// through the real receiver and writer, and the read API over it.
func historyServer(t *testing.T, events ...*logspb.LogRecord) *httptest.Server {
	t.Helper()
	installStore(t)
	requireEmptyResponse(t, protoGzip, export(t, receiverServer(t, writerPool(t)), protoGzip, request(events...)))
	return readServer(t, pool(t, pgtest.Config(t, ReaderRole, readerPassword, Database)))
}

// sortedIDs are the page's query ids in sorted order: the events are
// stored in one transaction, so they share a recorded_at.
func sortedIDs(p Page) []string {
	out := ids(p)
	slices.Sort(out)
	return out
}

// Trino records a query's user as the username, and the gateway's trace
// token as its subject, while rows stored before Trino ran queries as the
// username hold the subject as the user. A user who is not an admin reads
// their own queries of both kinds and nobody else's, and the filters the
// workspace sends still find a user's queries by subject.
func TestReadAPIShowsAUserTheirQueriesFromBeforeAndAfterTrinoRanThemAsTheUsername(t *testing.T) {
	srv := historyServer(t,
		queryEvent("alice-before", aliceSub, ""),
		queryEvent("alice-after", "alice@acme.test", aliceSub),
		queryEvent("bob-before", bobSub, ""),
		queryEvent("bob-after", "bob@acme.test", bobSub),
	)
	alice := tokenFor(t, aliceSub, nil)
	admin := adminToken(t)
	both := []string{"alice-after", "alice-before"}
	for _, tc := range []struct {
		name, token, query, scope string
		want                      []string
	}{
		{"alice, no filter", alice, "", "own", both},
		{"alice by her username", alice, "user=alice%40acme.test", "own", []string{"alice-after"}},
		{"alice naming bob's sub as the user", alice, "user=" + bobSub, "own", nil},
		{"alice naming bob's sub as the subject", alice, "subject=" + bobSub, "own", nil},
		{"alice naming bob's username", alice, "user=bob%40acme.test", "own", nil},
		{"an admin, no filter", admin, "", "all", []string{"alice-after", "alice-before", "bob-after", "bob-before"}},
		{"an admin naming alice's sub as the user", admin, "user=" + aliceSub, "all", both},
		{"an admin naming alice's sub as the subject", admin, "subject=" + aliceSub, "all", both},
		{"an admin naming alice's username", admin, "user=alice%40acme.test", "all", []string{"alice-after"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := requirePage(t, getQueries(t, srv, tc.token, tc.query))
			if p.Scope != tc.scope {
				t.Errorf("scope %q, want %s", p.Scope, tc.scope)
			}
			want := tc.want
			if want == nil {
				want = []string{}
			}
			if got := sortedIDs(p); !slices.Equal(got, want) {
				t.Errorf("query ids %q, want %q", got, want)
			}
		})
	}

	t.Run("each record names its subject, null where none was recorded", func(t *testing.T) {
		r := getQueries(t, srv, alice, "")
		requirePage(t, r)
		var got struct {
			Queries []map[string]any `json:"queries"`
		}
		if err := json.Unmarshal(r.body, &got); err != nil {
			t.Fatal(err)
		}
		subjects := map[string]any{}
		for _, q := range got.Queries {
			subjects[q["query_id"].(string)] = q["subject"]
		}
		want := map[string]any{"alice-after": aliceSub, "alice-before": nil}
		if diff := mapDiff(subjects, want); diff != "" {
			t.Errorf("subjects differ:\n%s", diff)
		}
	})
}

// A row with a subject is its subject's alone: a user name that equals
// someone's sub does not make the row theirs.
func TestReadAPINeverGivesAUserARowByAUsernameEqualToTheirSub(t *testing.T) {
	srv := historyServer(t,
		queryEvent("alice-after", "alice@acme.test", aliceSub),
		queryEvent("mallory-named-as-alice", aliceSub, mallorySub),
	)
	for _, tc := range []struct {
		name, token, query string
	}{
		{"alice", tokenFor(t, aliceSub, nil), ""},
		{"an admin asking for alice's subject", adminToken(t), "subject=" + aliceSub},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sortedIDs(requirePage(t, getQueries(t, srv, tc.token, tc.query))); !slices.Equal(got, []string{"alice-after"}) {
				t.Errorf("query ids %q, want only alice's", got)
			}
		})
	}
}

// Nothing but the role claim makes a caller an admin, and a role claim the
// reader cannot read refuses the token rather than demoting it.
func TestReadAPINeverMakesAnAdminOtherwise(t *testing.T) {
	db, _ := readStore(t)
	srv := readServer(t, db)
	for _, tc := range []struct {
		name   string
		token  func(map[string]any)
		header http.Header
	}{
		{name: "no role claim"},
		{name: "another role", token: func(c map[string]any) { c["allodium_roles"] = []string{"other_role"} }},
		{name: "an empty role claim", token: func(c map[string]any) { c["allodium_roles"] = []string{} }},
		{name: "workspace:admin in realm_access", token: func(c map[string]any) {
			c["realm_access"] = map[string]any{"roles": []string{"workspace:admin"}}
		}},
		{name: "workspace:admin in groups", token: func(c map[string]any) { c["groups"] = []string{"workspace:admin"} }},
		{name: "a near miss of workspace:admin", token: func(c map[string]any) {
			c["allodium_roles"] = []string{"Workspace:Admin", "workspace:", "workspace:admins", "workspace"}
		}},
		{name: "compute:monitor in realm_access", token: func(c map[string]any) {
			c["realm_access"] = map[string]any{"roles": []string{"compute:monitor"}}
		}},
		{name: "compute:monitor in groups", token: func(c map[string]any) { c["groups"] = []string{"compute:monitor"} }},
		{name: "a near miss of compute:monitor", token: func(c map[string]any) {
			c["allodium_roles"] = []string{"Compute:Monitor", "compute:", "compute:monitors", "compute"}
		}},
		{name: "headers claiming admin", header: http.Header{
			"X-Allodium-Roles": {"workspace:admin"}, "X-Workspace-Admin": {"true"}, "X-Forwarded-User": {"bob"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bearer(tokenFor(t, "alice", tc.token))
			for k, v := range tc.header {
				h[k] = v
			}
			p := requirePage(t, send(t, http.MethodGet, srv.URL+QueriesPath, h))
			if p.Scope != "own" {
				t.Errorf("scope %q, want own", p.Scope)
			}
			requireIDs(t, p, aliceOrder)
		})
	}

	t.Run("a query parameter claiming admin", func(t *testing.T) {
		r := getQueries(t, srv, tokenFor(t, "alice", nil), "admin=true")
		requireError(t, r, http.StatusBadRequest, `{"error":"invalid_parameter"}`)
	})
	for name, claim := range map[string]any{
		"role claim a string": "workspace:admin",
		"role claim null":     nil,
		"role claim [1]":      []any{1},
	} {
		t.Run(name, func(t *testing.T) {
			token := tokenFor(t, "alice", func(c map[string]any) { c["allodium_roles"] = claim })
			requireError(t, getQueries(t, srv, token, ""), http.StatusUnauthorized, `{"error":"unauthorized"}`)
		})
	}
}

// fakeLister records the read it was asked for and answers page or err.
type fakeLister struct {
	called bool
	scope  Scope
	filter Filter
	page   Page
	err    error
}

func (f *fakeLister) Queries(_ context.Context, scope Scope, filter Filter) (Page, error) {
	f.called, f.scope, f.filter = true, scope, filter
	return f.page, f.err
}

// A request whose token the gateway's rules would refuse is a 401, and the
// store is never read.
func TestReadAPIRefusesTokensThatDoNotVerify(t *testing.T) {
	store := &fakeLister{}
	srv := httptest.NewServer(NewReadHandler(verifierOver(t, staticKeys(t)), store, discardLog(), time.Now))
	t.Cleanup(srv.Close)
	valid := tokenFor(t, "alice", nil)
	for name, header := range map[string]http.Header{
		"no Authorization header":     {},
		"the DPoP scheme":             {"Authorization": {"DPoP " + valid}},
		"two Authorization headers":   {"Authorization": {"Bearer " + valid, "Bearer " + valid}},
		"Bearer without a token":      {"Authorization": {"Bearer "}},
		"Bearer and two tokens":       {"Authorization": {"Bearer " + valid + " " + valid}},
		"wrong issuer":                bearer(tokenFor(t, "alice", func(c map[string]any) { c["iss"] = "https://evil.example.com" })),
		"wrong audience":              bearer(tokenFor(t, "alice", func(c map[string]any) { c["aud"] = "trino" })),
		"expired":                     bearer(tokenFor(t, "alice", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() })),
		"signed by another key":       bearer(signed(t, newP256(t), readKID, map[string]any{"iss": readIssuer, "sub": "alice", "aud": readAudience, "exp": time.Now().Add(time.Minute).Unix(), "typ": "DPoP", "cnf": map[string]any{"jkt": "k"}})),
		"an unknown kid":              bearer(signed(t, issuerKey(), "rotated-in", map[string]any{"iss": readIssuer, "sub": "alice", "aud": readAudience, "exp": time.Now().Add(time.Minute).Unix(), "typ": "DPoP", "cnf": map[string]any{"jkt": "k"}})),
		"an empty sub":                bearer(tokenFor(t, "", nil)),
		"no sub":                      bearer(tokenFor(t, "alice", func(c map[string]any) { delete(c, "sub") })),
		"not a DPoP access token":     bearer(tokenFor(t, "alice", func(c map[string]any) { c["typ"] = "Bearer" })),
		"not bound to a browser key":  bearer(tokenFor(t, "alice", func(c map[string]any) { delete(c, "cnf") })),
		"unsigned claims":             bearer("eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9."),
		"not a token at all":          bearer("alice"),
		"an admin token for no one":   bearer(tokenFor(t, "", func(c map[string]any) { c["allodium_roles"] = []string{"workspace:admin"} })),
		"a valid token as a cookie":   {"Cookie": {"token=" + valid}},
		"a valid token as a DPoP hdr": {"Dpop": {valid}},
	} {
		t.Run(name, func(t *testing.T) {
			r := send(t, http.MethodGet, srv.URL+QueriesPath, header)
			requireError(t, r, http.StatusUnauthorized, `{"error":"unauthorized"}`)
			if r.header.Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("WWW-Authenticate %q, want Bearer", r.header.Get("WWW-Authenticate"))
			}
		})
	}
	if store.called {
		t.Error("the store was read for a request that did not authenticate")
	}
	// Authentication comes first: a refused token learns nothing of the
	// parameters.
	requireError(t, send(t, http.MethodGet, srv.URL+QueriesPath+"?admin=true", http.Header{}),
		http.StatusUnauthorized, `{"error":"unauthorized"}`)
}

// Pages chain through next_cursor without a duplicate or a gap, splitting
// inside ties, and the last page has no cursor.
func TestReadAPIPaginates(t *testing.T) {
	db, _ := readStore(t)
	srv := readServer(t, db)
	for _, tc := range []struct {
		name, token, query string
		want               []string
		pages              int
	}{
		{"alice by two", tokenFor(t, "alice", nil), "limit=2", aliceOrder, 5},
		{"alice by one", tokenFor(t, "alice", nil), "limit=1", aliceOrder, 9},
		{"alice in one page", tokenFor(t, "alice", nil), "limit=9", aliceOrder, 1},
		{"admin by three", adminToken(t), "limit=3", allOrder, 5},
		{"admin on wh-1 by two", adminToken(t), "limit=2&warehouse=wh-1",
			[]string{"a-01", "b-01", "a-03", "a-04", "b-04", "a-08", "a-07", "a-06", "", "b-03"}, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			cursor := ""
			for page := 1; ; page++ {
				q := tc.query
				if cursor != "" {
					q += "&cursor=" + cursor
				}
				p := requirePage(t, getQueries(t, srv, tc.token, q))
				got = append(got, ids(p)...)
				if p.NextCursor == "" {
					if page != tc.pages {
						t.Errorf("%d pages, want %d", page, tc.pages)
					}
					break
				}
				if page > len(tc.want) {
					t.Fatal("pagination does not end")
				}
				cursor = p.NextCursor
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("pages hold %q, want %q", got, tc.want)
			}
		})
	}
}

// Each filter narrows as documented: % and _ match themselves, text
// matches case-insensitively, and the window includes from and excludes to.
func TestReadAPIFilters(t *testing.T) {
	db, base := readStore(t)
	srv := readServer(t, db)
	alice := tokenFor(t, "alice", nil)
	for _, tc := range []struct {
		name, query string
		want        []string
	}{
		{"a literal %", "q=100%25", []string{"a-02"}},
		{"a literal _", "q=a_b", []string{"a-04"}},
		{"case-insensitive text", "q=ALICE", []string{"a-01", "a-02", "a-03", "a-04", "a-05"}},
		{"warehouse", "warehouse=wh-1", []string{"a-01", "a-03", "a-04", "a-08", "a-07", "a-06", ""}},
		{"finished", "status=finished", []string{"a-01", "a-03", "a-04", "a-05", "a-08", "a-07", "a-06", ""}},
		{"from inclusive, to exclusive",
			"from=" + rfc3339(recordedAt(t, base, "a-03")) + "&to=" + rfc3339(recordedAt(t, base, "a-02")), []string{"a-03"}},
		{"to alone keeps a week before it", "to=" + rfc3339(recordedAt(t, base, "a-04")), []string{"a-05", "a-08", "a-07", "a-06", ""}},
		{"no match", "warehouse=wh-9", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireIDs(t, requirePage(t, getQueries(t, srv, alice, tc.query)), tc.want)
		})
	}
}

// A record carries every column but attributes, NULL as null and times as
// RFC 3339.
func TestReadAPIReturnsEveryColumn(t *testing.T) {
	db, base := readStore(t)
	w := pgtest.MustConnect(t, WriterRole, writerPassword, Database)
	at := base.Add(-30 * time.Second)
	if _, err := w.Exec(t.Context(), `INSERT INTO query_log.records (recorded_at, query_id, db_system, query_text,
  operation, namespace, user_name, user_id, warehouse_id, query_state, query_type, severity, error_type, status_code,
  error_message, started_at, ended_at, returned_rows, output_bytes, read_rows, read_bytes, written_rows,
  written_bytes, tables_read, tables_written, tables_read_truncated, attributes) VALUES
  ($1, 'd-01', 'trino', 'INSERT INTO t SELECT 1', 'INSERT', 'iceberg.sales', 'dave@acme.test', 'dave', 'wh-3', 'FAILED', 'INSERT',
   'ERROR', 'USER_ERROR', 'TABLE_NOT_FOUND', 'Table t does not exist', '2026-11-29T10:00:00.5Z',
   '2026-11-29T10:00:02Z', 1, 2, 3, 4, 5, 6, '{iceberg.sales.a}', '{iceberg.sales.t}', true,
   '{"log": {"secret": "x"}}')`, at); err != nil {
		t.Fatal(err)
	}
	srv := readServer(t, db)
	r := getQueries(t, srv, tokenFor(t, "dave", nil), "")
	requirePage(t, r)
	var got struct {
		Queries []map[string]any `json:"queries"`
	}
	if err := json.Unmarshal(r.body, &got); err != nil || len(got.Queries) != 1 {
		t.Fatalf("page %s: %v", r.body, err)
	}
	want := map[string]any{
		"query_id": "d-01", "user": "dave@acme.test", "subject": "dave", "warehouse_id": "wh-3", "query_text": "INSERT INTO t SELECT 1",
		"state": "FAILED", "query_type": "INSERT", "operation": "INSERT", "namespace": "iceberg.sales",
		"error_type": "USER_ERROR", "error_code": "TABLE_NOT_FOUND", "error_message": "Table t does not exist",
		"started_at": "2026-11-29T10:00:00.5Z", "ended_at": "2026-11-29T10:00:02Z",
		"recorded_at": at.Format(time.RFC3339Nano), "returned_rows": 1.0, "output_bytes": 2.0, "read_rows": 3.0,
		"read_bytes": 4.0, "written_rows": 5.0, "written_bytes": 6.0, "tables_read": []any{"iceberg.sales.a"},
		"tables_written": []any{"iceberg.sales.t"}, "tables_read_truncated": true,
	}
	if diff := mapDiff(got.Queries[0], want); diff != "" {
		t.Errorf("record differs:\n%s", diff)
	}

	// One of alice's seeded rows has only some columns: the rest are null.
	p := requirePage(t, getQueries(t, srv, tokenFor(t, "alice", nil), "limit=1"))
	var sparse struct {
		Queries []map[string]any `json:"queries"`
	}
	_ = json.Unmarshal(mustJSON(t, p), &sparse)
	for _, k := range []string{"subject", "query_type", "error_code", "started_at", "returned_rows", "tables_read"} {
		if v, ok := sparse.Queries[0][k]; !ok || v != nil {
			t.Errorf("%s = %v (present %v), want null", k, v, ok)
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// mapDiff lists the keys whose values differ, or that only one map has.
func mapDiff(got, want map[string]any) string {
	var out []string
	for k, w := range want {
		if g, ok := got[k]; !ok || string(mustMarshal(g)) != string(mustMarshal(w)) {
			out = append(out, k+": got "+string(mustMarshal(g))+", want "+string(mustMarshal(w)))
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			out = append(out, k+": unexpected")
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

func mustMarshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// Each parameter is checked before the store is read; a refusal names the
// parameter from the fixed set and never echoes its value.
func TestReadAPIRefusesBadParameters(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	long := strings.Repeat("x", maxFilterBytes+1)
	at := func(d time.Duration) string { return rfc3339(now.Add(d)) }
	day := 24 * time.Hour
	for _, tc := range []struct {
		name, query, parameter string
	}{
		{"unknown parameter", "admin=true", ""},
		{"unknown parameter, its name a secret", "SECRETNAME=1", ""},
		{"misspelt filter", "users=bob", ""},
		{"repeated user", "user=a&user=b", "user"},
		{"repeated limit", "limit=1&limit=1", "limit"},
		{"empty user", "user=", "user"},
		{"user too long", "user=" + long, "user"},
		{"user holding NUL", "user=a%00b", "user"},
		{"repeated subject", "subject=a&subject=a", "subject"},
		{"empty subject", "subject=", "subject"},
		{"subject too long", "subject=" + long, "subject"},
		{"warehouse too long", "warehouse=" + long, "warehouse"},
		{"empty warehouse", "warehouse=", "warehouse"},
		{"status running", "status=running", "status"},
		{"status in capitals", "status=FINISHED", "status"},
		{"empty q", "q=", "q"},
		{"q too long", "q=" + long, "q"},
		{"q not UTF-8", "q=%FF", "q"},
		{"from not RFC 3339", "from=yesterday", "from"},
		{"to not RFC 3339", "to=2026-13-01T00:00:00Z", "to"},
		{"from equal to to", "from=" + at(-day) + "&to=" + at(-day), "from"},
		{"from after to", "from=" + at(-day) + "&to=" + at(-2*day), "from"},
		{"from in the future", "from=" + at(time.Hour), "from"},
		{"span over 93 days", "from=" + at(-94*day), "from"},
		{"span over 93 days by a second", "from=" + at(-93*day-time.Second), "from"},
		{"limit zero", "limit=0", "limit"},
		{"limit over 500", "limit=501", "limit"},
		{"limit negative", "limit=-1", "limit"},
		{"limit not a number", "limit=ten", "limit"},
		{"cursor not base64url", "cursor=SECRET!!", "cursor"},
		{"cursor not ours", "cursor=" + url.QueryEscape(base64URL(`{"r":"2026-11-29T10:00:00Z","q":"x","user":"bob"}`)), "cursor"},
		{"query string does not parse", "q=%zz", ""},
		{"semicolon separator", "user=a;limit=1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeLister{}
			srv := httptest.NewServer(NewReadHandler(fakeAuth{caller: Caller{Subject: "alice"}}, store, discardLog(), func() time.Time { return now }))
			t.Cleanup(srv.Close)
			r := getQueries(t, srv, "t", tc.query)
			want := `{"error":"invalid_parameter"}`
			if tc.parameter != "" {
				want = `{"error":"invalid_parameter","parameter":"` + tc.parameter + `"}`
			}
			requireError(t, r, http.StatusBadRequest, want)
			if store.called {
				t.Error("the store was read for a refused request")
			}
		})
	}
}

func base64URL(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// What the parameters become: defaults, bounds that are still accepted,
// and status mapped to query_state.
func TestReadAPIParsesParameters(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	cursor := Cursor{RecordedAt: now.Add(-time.Hour), QueryID: "q-1"}
	q256 := strings.Repeat("é", maxFilterBytes/2)
	for _, tc := range []struct {
		name, query string
		want        Filter
	}{
		{"defaults", "", Filter{From: now.Add(-7 * day), To: now, Limit: DefaultLimit}},
		{"limit 1", "limit=1", Filter{From: now.Add(-7 * day), To: now, Limit: 1}},
		{"limit 500", "limit=500", Filter{From: now.Add(-7 * day), To: now, Limit: MaxLimit}},
		{"span of exactly 93 days", "from=" + rfc3339(now.Add(-93*day)), Filter{From: now.Add(-93 * day), To: now, Limit: DefaultLimit}},
		{"to alone", "to=" + rfc3339(now.Add(-day)), Filter{From: now.Add(-8 * day), To: now.Add(-day), Limit: DefaultLimit}},
		{"a whole-second offset time", "from=2026-11-29T06%3A00%3A00-05%3A00", Filter{From: now.Add(-time.Hour), To: now, Limit: DefaultLimit}},
		{"every filter", "user=bob&warehouse=wh-1&status=failed&q=" + url.QueryEscape(q256) + "&cursor=" + encodeCursor(cursor),
			Filter{User: "bob", Warehouse: "wh-1", State: "FAILED", Text: q256, From: now.Add(-7 * day), To: now, Limit: DefaultLimit, After: &cursor}},
		{"finished", "status=finished", Filter{State: "FINISHED", From: now.Add(-7 * day), To: now, Limit: DefaultLimit}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeLister{page: Page{Scope: "own", Queries: []QueryRecord{}}}
			srv := httptest.NewServer(NewReadHandler(fakeAuth{caller: Caller{Subject: "alice"}}, store, discardLog(), func() time.Time { return now }))
			t.Cleanup(srv.Close)
			requirePage(t, getQueries(t, srv, "t", tc.query))
			got := store.filter
			if !got.From.Equal(tc.want.From) || !got.To.Equal(tc.want.To) {
				t.Errorf("window %v to %v, want %v to %v", got.From, got.To, tc.want.From, tc.want.To)
			}
			got.From, got.To, tc.want.From, tc.want.To = time.Time{}, time.Time{}, time.Time{}, time.Time{}
			if (got.After == nil) != (tc.want.After == nil) || (got.After != nil && !got.After.RecordedAt.Equal(tc.want.After.RecordedAt)) {
				t.Errorf("cursor %+v, want %+v", got.After, tc.want.After)
			}
			got.After, tc.want.After = nil, nil
			if got != tc.want {
				t.Errorf("filter %+v, want %+v", got, tc.want)
			}
			if store.scope != (Scope{Subject: "alice"}) {
				t.Errorf("scope %+v, want alice's own", store.scope)
			}
		})
	}
}

// fakeAuth answers every bearer token with caller or err.
type fakeAuth struct {
	caller Caller
	err    error
}

func (f fakeAuth) Authenticate(context.Context, string) (Caller, error) { return f.caller, f.err }

func TestReadAPIScopeFromTheCaller(t *testing.T) {
	for name, tc := range map[string]struct {
		caller Caller
		want   Scope
		status int
	}{
		"a user":               {Caller{Subject: "alice"}, Scope{Subject: "alice"}, http.StatusOK},
		"an admin":             {Caller{Subject: "carol", SeesAll: true}, Scope{All: true, Subject: "carol"}, http.StatusOK},
		"an admin with no sub": {Caller{SeesAll: true}, Scope{}, http.StatusUnauthorized},
		"a caller with no sub": {Caller{}, Scope{}, http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeLister{page: Page{Queries: []QueryRecord{}}}
			srv := httptest.NewServer(NewReadHandler(fakeAuth{caller: tc.caller}, store, discardLog(), time.Now))
			t.Cleanup(srv.Close)
			r := getQueries(t, srv, "t", "")
			if r.status != tc.status || store.scope != tc.want {
				t.Errorf("status %d, scope %+v; want %d, %+v", r.status, store.scope, tc.status, tc.want)
			}
		})
	}
}

// The API is GET on one path; anything else is refused before any token is
// looked at.
func TestReadAPIMethodsAndPaths(t *testing.T) {
	store := &fakeLister{}
	srv := httptest.NewServer(NewReadHandler(fakeAuth{caller: Caller{Subject: "alice"}}, store, discardLog(), time.Now))
	t.Cleanup(srv.Close)
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		r := send(t, m, srv.URL+QueriesPath, bearer("t"))
		requireError(t, r, http.StatusMethodNotAllowed, `{"error":"method_not_allowed"}`)
		if r.header.Get("Allow") != http.MethodGet {
			t.Errorf("%s: Allow %q, want GET", m, r.header.Get("Allow"))
		}
	}
	for _, p := range []string{"/", "/api/query-log/v1/queries/", "/api/query-log/v1/other", "/api/query-log/v2/queries", "/v1/logs"} {
		requireError(t, send(t, http.MethodGet, srv.URL+p, bearer("t")), http.StatusNotFound, `{"error":"not_found"}`)
	}
	if store.called {
		t.Error("the store was read for a refused method or path")
	}
}

// With the database down the API answers 503 and the health check still
// 200, so the pod stays up and recovers on its own.
func TestReadAPIAnswers503WhenPostgresIsDown(t *testing.T) {
	readStore(t)
	closed := pgtest.Config(t, ReaderRole, readerPassword, Database)
	closed.Port = closedPort(t)
	wrong := pgtest.Config(t, ReaderRole, "not-the-reader-password", Database)
	for name, cfg := range map[string]*pgx.ConnConfig{"postgres not listening": closed, "wrong reader password": wrong} {
		t.Run(name, func(t *testing.T) {
			srv := readServer(t, pool(t, cfg))
			requireError(t, getQueries(t, srv, tokenFor(t, "alice", nil), ""), http.StatusServiceUnavailable, `{"error":"unavailable"}`)
			health := send(t, http.MethodGet, srv.URL+"/healthz", http.Header{})
			if health.status != http.StatusOK {
				t.Errorf("GET /healthz = %d with Postgres down, want 200", health.status)
			}
			requireNoStore(t, health)
		})
	}
}

// failingKeys is a key source that cannot fetch the set, or that only a
// refresh finds the current key in.
type failingKeys struct {
	set        jose.JSONWebKeySet
	err        error
	refreshed  jose.JSONWebKeySet
	refreshErr error
	refreshes  int
}

func (k *failingKeys) KeySet(context.Context) (jose.JSONWebKeySet, error) { return k.set, k.err }

func (k *failingKeys) RefreshKeySet(context.Context) (jose.JSONWebKeySet, error) {
	k.refreshes++
	return k.refreshed, k.refreshErr
}

// An issuer key set that cannot be had is a 503, not a 401: the token may
// well be valid. A kid the cached set lacks is looked up once in a
// refreshed set, as the gateway does when the issuer rotates in a key.
func TestReadAPIKeySet(t *testing.T) {
	stale := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &newP256(t).PublicKey, KeyID: "old", Algorithm: "ES256", Use: "sig"}}}
	for name, tc := range map[string]struct {
		keys      *failingKeys
		status    int
		refreshes int
	}{
		"unavailable":                   {&failingKeys{err: errors.New("jwks: fetch: HTTP 503")}, http.StatusServiceUnavailable, 0},
		"rotated in, found on refresh":  {&failingKeys{set: stale, refreshed: issuerKeySet()}, http.StatusOK, 1},
		"rotated in, refresh fails":     {&failingKeys{set: stale, refreshErr: errors.New("jwks: fetch: timeout")}, http.StatusServiceUnavailable, 1},
		"unknown even after refreshing": {&failingKeys{set: stale, refreshed: stale}, http.StatusUnauthorized, 1},
		"known kid, no refresh":         {&failingKeys{set: issuerKeySet()}, http.StatusOK, 0},
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeLister{page: Page{Scope: "own", Queries: []QueryRecord{}}}
			srv := httptest.NewServer(NewReadHandler(verifierOver(t, tc.keys), store, discardLog(), time.Now))
			t.Cleanup(srv.Close)
			r := getQueries(t, srv, tokenFor(t, "alice", nil), "")
			if r.status != tc.status || tc.keys.refreshes != tc.refreshes {
				t.Errorf("status %d after %d refreshes, want %d after %d: %s", r.status, tc.keys.refreshes, tc.status, tc.refreshes, r.body)
			}
		})
	}
}

func TestNewTokenVerifier(t *testing.T) {
	keys := staticKeys(t)
	for name, err := range map[string]error{
		"no key source": func() error { _, err := NewTokenVerifier(nil, readIssuer, readAudience, nil); return err }(),
		"no issuer":     func() error { _, err := NewTokenVerifier(keys, "", readAudience, nil); return err }(),
		"no audience":   func() error { _, err := NewTokenVerifier(keys, readIssuer, "", nil); return err }(),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	v, err := NewTokenVerifier(keys, readIssuer, readAudience, nil)
	if err != nil || v.now == nil {
		t.Fatalf("NewTokenVerifier = %+v, %v", v, err)
	}
	c, err := v.Authenticate(t.Context(), adminToken(t))
	if err != nil || c != (Caller{Subject: "carol", SeesAll: true}) {
		t.Errorf("Authenticate = %+v, %v; want carol, an admin", c, err)
	}
}

// quotingLister fails the way a database driver can, with an error whose
// message quotes the request's filter, or answers rows holding query text.
type quotingLister struct{ fail bool }

func (q quotingLister) Queries(_ context.Context, _ Scope, f Filter) (Page, error) {
	if q.fail {
		return Page{}, errors.New(`query failed near "` + f.Text + `"`)
	}
	text := secretQuery
	return Page{Scope: "own", Queries: []QueryRecord{{QueryText: &text}}}, nil
}

// The service's own log is operations telemetry, which a cluster log agent
// typically ships off to an operations platform: the token, query text and
// the filters a user searched by must never reach it, on success or on any
// refusal, even at debug level.
func TestReadAPINeverLogsQueryTextFiltersOrTokens(t *testing.T) {
	token := tokenFor(t, "alice", nil)
	search := "q=" + url.QueryEscape("card 4111") + "&user=alice&warehouse=wh-4111"
	for name, tc := range map[string]struct {
		store  QueryLister
		auth   Authenticator
		query  string
		status int
	}{
		"rows returned":       {quotingLister{}, verifierOver(t, staticKeys(t)), search, http.StatusOK},
		"database refuses":    {quotingLister{fail: true}, verifierOver(t, staticKeys(t)), search, http.StatusServiceUnavailable},
		"filter refused":      {quotingLister{}, verifierOver(t, staticKeys(t)), search + "&q=" + strings.Repeat("4111", 100), http.StatusBadRequest},
		"unknown parameter":   {quotingLister{}, verifierOver(t, staticKeys(t)), "4111=card", http.StatusBadRequest},
		"token refused":       {quotingLister{}, verifierOver(t, &failingKeys{set: jose.JSONWebKeySet{}, refreshed: jose.JSONWebKeySet{}}), search, http.StatusUnauthorized},
		"key set unavailable": {quotingLister{}, verifierOver(t, &failingKeys{err: errors.New("jwks: fetch: HTTP 503")}), search, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			var logged bytes.Buffer
			log := slog.New(slog.NewJSONHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
			srv := httptest.NewServer(NewReadHandler(tc.auth, tc.store, log, time.Now))
			t.Cleanup(srv.Close)
			if r := getQueries(t, srv, token, tc.query); r.status != tc.status {
				t.Fatalf("status = %d, want %d: %s", r.status, tc.status, r.body)
			}
			if logged.Len() == 0 {
				t.Fatal("the handler logged nothing; the checks below would pass vacuously")
			}
			for what, s := range map[string]string{"query text or a filter": "4111", "the token": token, "the subject": "alice"} {
				if strings.Contains(logged.String(), s) {
					t.Errorf("the service's log carries %s:\n%s", what, logged.String())
				}
			}
		})
	}
}
