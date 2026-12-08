package catalogapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

const (
	testIssuer   = "https://idp.example.com/realms/acme"
	testAudience = "allodium-data-plane"
	testKID      = "issuer-1"
)

var testNow = time.Unix(1_800_000_000, 0)

type staticKeys struct {
	set jose.JSONWebKeySet
	err error
}

func (s staticKeys) KeySet(context.Context) (jose.JSONWebKeySet, error) { return s.set, s.err }

func testPolicy() domain.Config {
	return domain.Config{Issuer: testIssuer, Audience: testAudience, AllowedOrigin: "https://acme.app.allodium.io"}
}

func newIssuerKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keySetOf(k *ecdsa.PrivateKey) jose.JSONWebKeySet {
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: testKID, Algorithm: "ES256", Use: "sig"}}}
}

// accessToken signs a DPoP access token for the test audience, with edit
// applied to its claims.
func accessToken(t *testing.T, k *ecdsa.PrivateKey, edit func(map[string]any)) string {
	t.Helper()
	claims := map[string]any{
		"iss": testIssuer,
		"sub": "alice",
		"aud": testAudience,
		"exp": testNow.Add(time.Minute).Unix(),
		"typ": "DPoP",
		"cnf": map[string]any{"jkt": "browser-key-thumbprint"},
	}
	edit(claims)
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	opts := (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), testKID)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, opts)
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

func newTestVerifier(t *testing.T, keys staticKeys) *Verifier {
	t.Helper()
	v, err := NewVerifier(keys, testPolicy(), func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifierReadsGroups(t *testing.T) {
	k := newIssuerKey(t)
	v := newTestVerifier(t, staticKeys{set: keySetOf(k)})
	tests := []struct {
		name   string
		groups any
		want   string
	}{
		{name: "array", groups: []string{"analysts", "lakehouse-admins"}, want: "analysts,lakehouse-admins"},
		{name: "single string", groups: "lakehouse-admins", want: "lakehouse-admins"},
		{name: "absent", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			token := accessToken(t, k, func(c map[string]any) {
				if tc.groups != nil {
					c["groups"] = tc.groups
				}
			})
			got, err := v.AdminClaims(t.Context(), token)
			if err != nil || strings.Join(got.Groups, ",") != tc.want || got.CatalogAdmin {
				t.Fatalf("AdminClaims = %+v, %v; want groups %s and no catalog admin", got, err, tc.want)
			}
		})
	}
}

// The catalog admin role comes from allodium_roles alone, exactly; a group
// of its name is just a group.
func TestVerifierReadsCatalogAdmin(t *testing.T) {
	k := newIssuerKey(t)
	v := newTestVerifier(t, staticKeys{set: keySetOf(k)})
	tests := []struct {
		name string
		edit func(map[string]any)
		want bool
	}{
		{name: "role", edit: func(c map[string]any) { c["allodium_roles"] = []string{"compute:user", "catalog:admin"} }, want: true},
		{name: "role and groups", edit: func(c map[string]any) {
			c["allodium_roles"] = []string{"catalog:admin"}
			c["groups"] = []string{"analysts"}
		}, want: true},
		{name: "other roles", edit: func(c map[string]any) { c["allodium_roles"] = []string{"compute:user", "workspace:admin"} }},
		{name: "role differs in case", edit: func(c map[string]any) { c["allodium_roles"] = []string{"Catalog:Admin"} }},
		{name: "role as a group", edit: func(c map[string]any) { c["groups"] = []string{"catalog:admin"} }},
		{name: "no roles", edit: func(map[string]any) {}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := v.AdminClaims(t.Context(), accessToken(t, k, tc.edit))
			if err != nil || got.CatalogAdmin != tc.want {
				t.Fatalf("AdminClaims = %+v, %v; want catalog admin %v", got, err, tc.want)
			}
		})
	}
}

func TestVerifierRefusesWhatExtAuthzWould(t *testing.T) {
	k := newIssuerKey(t)
	other := newIssuerKey(t)
	v := newTestVerifier(t, staticKeys{set: keySetOf(k)})
	withGroups := func(c map[string]any) {
		c["groups"] = []string{"lakehouse-admins"}
		c["allodium_roles"] = []string{"catalog:admin"}
	}
	tests := map[string]string{
		"other signer":       accessToken(t, other, withGroups),
		"other issuer":       accessToken(t, k, func(c map[string]any) { withGroups(c); c["iss"] = "https://evil.example.com" }),
		"other audience":     accessToken(t, k, func(c map[string]any) { withGroups(c); c["aud"] = "trino" }),
		"expired":            accessToken(t, k, func(c map[string]any) { withGroups(c); c["exp"] = testNow.Add(-time.Hour).Unix() }),
		"not a DPoP token":   accessToken(t, k, func(c map[string]any) { withGroups(c); c["typ"] = "Bearer" }),
		"unbound":            accessToken(t, k, func(c map[string]any) { withGroups(c); delete(c, "cnf") }),
		"malformed groups":   accessToken(t, k, func(c map[string]any) { c["groups"] = map[string]any{"x": 1} }),
		"malformed roles":    accessToken(t, k, func(c map[string]any) { c["allodium_roles"] = "catalog:admin" }),
		"unsigned claims":    "eyJhbGciOiJub25lIn0.eyJncm91cHMiOlsibGFrZWhvdXNlLWFkbWlucyJdfQ.",
		"not a token at all": "admin-token",
	}
	for name, token := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := v.AdminClaims(t.Context(), token)
			if !errors.Is(err, ErrInvalidToken) || got.Groups != nil || got.CatalogAdmin {
				t.Fatalf("AdminClaims = %+v, %v; want ErrInvalidToken", got, err)
			}
		})
	}
}

func TestVerifierReadsSubject(t *testing.T) {
	k := newIssuerKey(t)
	v := newTestVerifier(t, staticKeys{set: keySetOf(k)})
	got, err := v.Subject(t.Context(), accessToken(t, k, func(map[string]any) {}))
	if err != nil || got != "alice" {
		t.Fatalf("Subject = %q, %v; want alice", got, err)
	}
}

func TestVerifierRefusesASubjectItCannotVouchFor(t *testing.T) {
	k := newIssuerKey(t)
	other := newIssuerKey(t)
	v := newTestVerifier(t, staticKeys{set: keySetOf(k)})
	tests := map[string]string{
		"no subject":         accessToken(t, k, func(c map[string]any) { delete(c, "sub") }),
		"empty subject":      accessToken(t, k, func(c map[string]any) { c["sub"] = "" }),
		"other signer":       accessToken(t, other, func(map[string]any) {}),
		"expired":            accessToken(t, k, func(c map[string]any) { c["exp"] = testNow.Add(-time.Hour).Unix() }),
		"unbound":            accessToken(t, k, func(c map[string]any) { delete(c, "cnf") }),
		"unsigned claims":    "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.",
		"not a token at all": "user-token",
	}
	for name, token := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := v.Subject(t.Context(), token)
			if !errors.Is(err, ErrInvalidToken) || got != "" {
				t.Fatalf("Subject = %q, %v; want ErrInvalidToken", got, err)
			}
		})
	}
}

func TestVerifierReadsIdentity(t *testing.T) {
	k := newIssuerKey(t)
	v := newTestVerifier(t, staticKeys{set: keySetOf(k)})
	tests := []struct {
		name     string
		edit     func(map[string]any)
		wantName string
	}{
		{name: "preferred_username", edit: func(c map[string]any) { c["preferred_username"] = "alice@example.com" }, wantName: "alice@example.com"},
		{name: "no preferred_username", edit: func(map[string]any) {}, wantName: "alice"},
		{name: "empty preferred_username", edit: func(c map[string]any) { c["preferred_username"] = "" }, wantName: "alice"},
		{name: "preferred_username not a string", edit: func(c map[string]any) { c["preferred_username"] = 7 }, wantName: "alice"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sub, name, err := v.Identity(t.Context(), accessToken(t, k, tc.edit))
			if err != nil || sub != "alice" || name != tc.wantName {
				t.Fatalf("Identity = %q, %q, %v; want alice, %s", sub, name, err, tc.wantName)
			}
		})
	}
}

func TestVerifierRefusesAnIdentityItCannotVouchFor(t *testing.T) {
	k := newIssuerKey(t)
	other := newIssuerKey(t)
	v := newTestVerifier(t, staticKeys{set: keySetOf(k)})
	named := func(c map[string]any) { c["preferred_username"] = "alice@example.com" }
	tests := map[string]string{
		"no subject":         accessToken(t, k, func(c map[string]any) { named(c); delete(c, "sub") }),
		"empty subject":      accessToken(t, k, func(c map[string]any) { named(c); c["sub"] = "" }),
		"other signer":       accessToken(t, other, named),
		"expired":            accessToken(t, k, func(c map[string]any) { named(c); c["exp"] = testNow.Add(-time.Hour).Unix() }),
		"unbound":            accessToken(t, k, func(c map[string]any) { named(c); delete(c, "cnf") }),
		"not a token at all": "user-token",
	}
	for name, token := range tests {
		t.Run(name, func(t *testing.T) {
			sub, user, err := v.Identity(t.Context(), token)
			if !errors.Is(err, ErrInvalidToken) || sub != "" || user != "" {
				t.Fatalf("Identity = %q, %q, %v; want ErrInvalidToken", sub, user, err)
			}
		})
	}
}

func TestVerifierKeySetUnavailable(t *testing.T) {
	k := newIssuerKey(t)
	v := newTestVerifier(t, staticKeys{err: errors.New("jwks: fetch: HTTP 503")})
	token := accessToken(t, k, func(map[string]any) {})
	_, adminErr := v.AdminClaims(t.Context(), token)
	_, subjectErr := v.Subject(t.Context(), token)
	_, _, identityErr := v.Identity(t.Context(), token)
	for _, err := range []error{adminErr, subjectErr, identityErr} {
		if err == nil || errors.Is(err, ErrInvalidToken) || !strings.Contains(err.Error(), "HTTP 503") {
			t.Fatalf("err = %v, want the key set failure", err)
		}
	}
}

func TestNewVerifier(t *testing.T) {
	if _, err := NewVerifier(nil, testPolicy(), nil); err == nil {
		t.Fatal("NewVerifier accepted no key source")
	}
	v, err := NewVerifier(staticKeys{}, testPolicy(), nil)
	if err != nil || v.now == nil {
		t.Fatalf("NewVerifier = %+v, %v", v, err)
	}
}
