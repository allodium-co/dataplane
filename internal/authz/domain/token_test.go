package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
	jose "github.com/go-jose/go-jose/v4"

	gateway "github.com/allodium-co/dataplane/internal/domain"
)

func TestVerifyAccessToken(t *testing.T) {
	k := loadKeys()
	otherIssuer := newP256()

	cases := []struct {
		name  string
		token func(t *testing.T) string
		keys  func() jose.JSONWebKeySet
		want  Reason
	}{
		{name: "valid", token: func(t *testing.T) string { return newToken(t, nil) }},
		{name: "audience as single-element array", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["aud"] = []string{testAudience} })
		}},
		{name: "nbf in the past", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["nbf"] = testNow.Add(-time.Minute).Unix() })
		}},
		{name: "nbf within leeway", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["nbf"] = testNow.Add(5 * time.Second).Unix() })
		}},
		{name: "exp within leeway", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["exp"] = testNow.Add(-5 * time.Second).Unix() })
		}},
		{name: "empty", token: func(*testing.T) string { return "" }, want: ReasonTokenMalformed},
		{name: "too large", token: func(*testing.T) string { return strings.Repeat("a", maxTokenBytes+1) }, want: ReasonTokenMalformed},
		{name: "not a JWS", token: func(*testing.T) string { return "not.a.jws" }, want: ReasonTokenMalformed},
		{name: "alg not accepted", token: func(t *testing.T) string {
			key := jose.SigningKey{Algorithm: jose.ES384, Key: jose.JSONWebKey{Key: newP384(t), KeyID: testKID}}
			return sign(t, key, &jose.SignerOptions{}, tokenClaimsMap(t))
		}, want: ReasonTokenMalformed},
		{name: "alg none", token: func(t *testing.T) string {
			return unsignedJWS(t, map[string]any{"alg": "none", "kid": testKID}, tokenClaimsMap(t))
		}, want: ReasonTokenMalformed},
		{name: "unknown kid", token: func(t *testing.T) string {
			return signToken(t, "rotated-away", tokenClaimsMap(t))
		}, want: ReasonTokenSignature},
		{name: "signed by another key under our kid", token: func(t *testing.T) string {
			key := jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: otherIssuer, KeyID: testKID}}
			return sign(t, key, &jose.SignerOptions{}, tokenClaimsMap(t))
		}, want: ReasonTokenSignature},
		{name: "symmetric key in the set never verifies", token: func(t *testing.T) string { return newToken(t, nil) },
			keys: func() jose.JSONWebKeySet {
				return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: testKID}}}
			}, want: ReasonTokenSignature},
		{name: "claims not JSON object", token: func(t *testing.T) string {
			key := jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: k.issuer, KeyID: testKID}}
			signer, err := jose.NewSigner(key, nil)
			if err != nil {
				t.Fatal(err)
			}
			obj, err := signer.Sign([]byte(`"just a string"`))
			if err != nil {
				t.Fatal(err)
			}
			s, err := obj.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			return s
		}, want: ReasonTokenMalformed},
		{name: "bad issuer", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["iss"] = "https://evil.example.com" })
		}, want: ReasonTokenIssuer},
		{name: "other audience", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["aud"] = "some-other-service" })
		}, want: ReasonTokenAudience},
		{name: "extra second audience", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["aud"] = []string{testAudience, "some-other-service"} })
		}, want: ReasonTokenAudience},
		{name: "no audience", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { delete(c, "aud") })
		}, want: ReasonTokenAudience},
		{name: "ID token for our audience, with cnf.jkt", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["typ"] = "ID" })
		}, want: ReasonTokenType},
		{name: "Bearer access token", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["typ"] = "Bearer" })
		}, want: ReasonTokenType},
		{name: "no typ", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { delete(c, "typ") })
		}, want: ReasonTokenType},
		{name: "typ differs in case", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["typ"] = "dpop" })
		}, want: ReasonTokenType},
		{name: "typ not a string", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["typ"] = 1 })
		}, want: ReasonTokenMalformed},
		{name: "ID token without cnf fails on type, not binding", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["typ"] = "ID"; delete(c, "cnf") })
		}, want: ReasonTokenType},
		{name: "no exp", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { delete(c, "exp") })
		}, want: ReasonTokenMalformed},
		{name: "expired", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["exp"] = testNow.Add(-time.Minute).Unix() })
		}, want: ReasonTokenExpired},
		{name: "expires exactly at now plus leeway", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["exp"] = testNow.Add(-DefaultLeeway).Unix() })
		}, want: ReasonTokenExpired},
		{name: "nbf in the future", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["nbf"] = testNow.Add(time.Minute).Unix() })
		}, want: ReasonTokenNotYetValid},
		{name: "no cnf", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { delete(c, "cnf") })
		}, want: ReasonTokenUnbound},
		{name: "cnf without jkt", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["cnf"] = map[string]any{"x5t#S256": "abc"} })
		}, want: ReasonTokenUnbound},
		{name: "cnf.jkt not a string", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["cnf"] = map[string]any{"jkt": 42} })
		}, want: ReasonTokenUnbound},
		{name: "cnf.jkt empty", token: func(t *testing.T) string {
			return newToken(t, func(c map[string]any) { c["cnf"] = map[string]any{"jkt": ""} })
		}, want: ReasonTokenUnbound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keys := testKeySet()
			if tc.keys != nil {
				keys = tc.keys()
			}
			raw := tc.token(t)
			got, err := VerifyAccessToken(raw, keys, testConfig(), testNow)
			wantReason(t, err, tc.want)
			if tc.want != "" {
				return
			}
			if got.Subject != "user-42" || got.JKT != jktOf(t, k.browser) || got.raw != raw {
				t.Fatalf("unexpected token %+v", got)
			}
		})
	}
}

// The replay quota's subject is the sub's hash; every token without a sub
// is the same subject, distinct from any with one.
func TestAccessTokenSubjectHash(t *testing.T) {
	a := AccessToken{Subject: "user-42", JKT: "k1"}.SubjectHash()
	sum := sha256.Sum256([]byte("user-42"))
	if a != hex.EncodeToString(sum[:]) {
		t.Fatalf("SubjectHash = %q, want the hex SHA-256 of the sub", a)
	}
	if b := (AccessToken{Subject: "user-42", JKT: "k2"}).SubjectHash(); b != a {
		t.Fatal("a fresh browser key must not make a fresh subject")
	}
	if b := (AccessToken{Subject: "user-43"}).SubjectHash(); b == a {
		t.Fatal("two subs must not share a subject")
	}
	none1, none2 := AccessToken{JKT: "k1"}.SubjectHash(), AccessToken{JKT: "k2"}.SubjectHash()
	if none1 != none2 {
		t.Fatal("tokens without a sub must share one subject")
	}
	if none1 == (AccessToken{Subject: "nosub"}).SubjectHash() {
		t.Fatal("the no-sub subject must not be a plain sub's")
	}
}

func TestVerifyAccessTokenTriesEveryKeyWithTheKid(t *testing.T) {
	keys := testKeySet()
	decoy := jose.JSONWebKey{Key: &newP256().PublicKey, KeyID: testKID}
	keys.Keys = append([]jose.JSONWebKey{decoy}, keys.Keys...)
	if _, err := VerifyAccessToken(newToken(t, nil), keys, testConfig(), testNow); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyAccessTokenErrorHidesToken(t *testing.T) {
	raw := newToken(t, func(c map[string]any) { c["iss"] = "https://evil.example.com" })
	_, err := VerifyAccessToken(raw, testKeySet(), testConfig(), testNow)
	if err == nil || strings.Contains(err.Error(), raw) || strings.Contains(err.Error(), "evil") {
		t.Fatalf("error leaks token contents: %v", err)
	}
}

// An unknown kid and a bad signature are the same public reason, so a client
// learns nothing about the key set, but the app layer can tell them apart:
// only an unknown kid is worth a key set refresh.
func TestVerifyAccessTokenDistinguishesUnknownKid(t *testing.T) {
	ourKIDOtherKey := func(t *testing.T) string {
		key := jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: newP256(), KeyID: testKID}}
		return sign(t, key, &jose.SignerOptions{}, tokenClaimsMap(t))
	}
	cases := []struct {
		name        string
		token       func(t *testing.T) string
		wantUnknown bool
	}{
		{name: "unknown kid", token: func(t *testing.T) string { return signToken(t, "rotated-in", tokenClaimsMap(t)) }, wantUnknown: true},
		{name: "no kid at all", token: func(t *testing.T) string { return signToken(t, "", tokenClaimsMap(t)) }, wantUnknown: true},
		{name: "known kid, bad signature", token: ourKIDOtherKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyAccessToken(tc.token(t), testKeySet(), testConfig(), testNow)
			wantReason(t, err, ReasonTokenSignature)
			if got := errors.Is(err, ErrUnknownKeyID); got != tc.wantUnknown {
				t.Fatalf("errors.Is(err, ErrUnknownKeyID) = %v, want %v (err: %v)", got, tc.wantUnknown, err)
			}
		})
	}
}

// The groups claim takes the shapes IdPs emit; anything else is a malformed
// token rather than "no groups", which would silently strip roles.
func TestVerifyAccessTokenGroups(t *testing.T) {
	cases := []struct {
		name   string
		absent bool
		claim  any
		want   []string
		fails  bool
	}{
		{name: "absent", absent: true, want: nil},
		{name: "array", claim: []string{"analysts", "engineers"}, want: []string{"analysts", "engineers"}},
		{name: "empty array", claim: []string{}, want: []string{}},
		{name: "single string is one group", claim: "analysts", want: []string{"analysts"}},
		{name: "null", claim: nil, fails: true},
		{name: "number", claim: 42, fails: true},
		{name: "boolean", claim: true, fails: true},
		{name: "object", claim: map[string]any{"analysts": true}, fails: true},
		{name: "array with a non-string", claim: []any{"analysts", 7}, fails: true},
		{name: "nested array", claim: []any{[]string{"analysts"}}, fails: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := newToken(t, func(c map[string]any) {
				if !tc.absent {
					c["groups"] = tc.claim
				}
			})
			got, err := VerifyAccessToken(raw, testKeySet(), testConfig(), testNow)
			if tc.fails {
				wantReason(t, err, ReasonTokenMalformed)
				return
			}
			wantReason(t, err, "")
			if (got.Groups == nil) != (tc.want == nil) || !slices.Equal(got.Groups, tc.want) {
				t.Fatalf("Groups = %#v, want %#v", got.Groups, tc.want)
			}
		})
	}
}

// The role claim is an array of strings or absent; anything else is a
// malformed token, never "no roles", and only workspace:admin in it makes
// the caller an admin.
func TestVerifyAccessTokenRoles(t *testing.T) {
	cases := []struct {
		name  string
		edit  func(map[string]any)
		want  []string
		admin bool
		fails bool
	}{
		{name: "absent", edit: func(map[string]any) {}},
		{name: "admin", edit: func(c map[string]any) { c["allodium_roles"] = []string{"workspace:admin"} },
			want: []string{"workspace:admin"}, admin: true},
		{name: "admin among others", edit: func(c map[string]any) { c["allodium_roles"] = []string{"viewer", "workspace:admin"} },
			want: []string{"viewer", "workspace:admin"}, admin: true},
		{name: "role differs in case", edit: func(c map[string]any) { c["allodium_roles"] = []string{"Workspace:Admin"} },
			want: []string{"Workspace:Admin"}},
		{name: "area only", edit: func(c map[string]any) { c["allodium_roles"] = []string{"workspace"} },
			want: []string{"workspace"}},
		{name: "other role", edit: func(c map[string]any) { c["allodium_roles"] = []string{"other_role"} },
			want: []string{"other_role"}},
		{name: "empty array", edit: func(c map[string]any) { c["allodium_roles"] = []string{} }, want: []string{}},
		{name: "admin in realm_access only", edit: func(c map[string]any) {
			c["realm_access"] = map[string]any{"roles": []string{"workspace:admin"}}
		}},
		{name: "admin in groups only", edit: func(c map[string]any) { c["groups"] = []string{"workspace:admin"} }},
		{name: "single string", edit: func(c map[string]any) { c["allodium_roles"] = "workspace:admin" }, fails: true},
		{name: "null", edit: func(c map[string]any) { c["allodium_roles"] = nil }, fails: true},
		{name: "number", edit: func(c map[string]any) { c["allodium_roles"] = 1 }, fails: true},
		{name: "object", edit: func(c map[string]any) { c["allodium_roles"] = map[string]any{"workspace:admin": true} }, fails: true},
		{name: "array with a non-string", edit: func(c map[string]any) { c["allodium_roles"] = []any{1} }, fails: true},
		{name: "admin beside a non-string", edit: func(c map[string]any) { c["allodium_roles"] = []any{"workspace:admin", 1} }, fails: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VerifyAccessToken(newToken(t, tc.edit), testKeySet(), testConfig(), testNow)
			if tc.fails {
				wantReason(t, err, ReasonTokenMalformed)
				return
			}
			wantReason(t, err, "")
			if (got.Roles == nil) != (tc.want == nil) || !slices.Equal(got.Roles, tc.want) {
				t.Errorf("Roles = %#v, want %#v", got.Roles, tc.want)
			}
			if got.WorkspaceAdmin() != tc.admin {
				t.Errorf("WorkspaceAdmin() = %v, want %v", got.WorkspaceAdmin(), tc.admin)
			}
		})
	}
}

// The compute predicates read allodium_roles alone, exactly: Use is
// compute:user, compute:manager or workspace:admin; Monitor is
// compute:monitor, compute:manager or workspace:admin. The legacy admin name
// grants neither.
func TestAccessTokenComputeRoles(t *testing.T) {
	cases := []struct {
		name           string
		roles          []string
		uses, monitors bool
	}{
		{name: "absent"},
		{name: "empty", roles: []string{}},
		{name: "compute:user", roles: []string{string(tokenclaims.RoleComputeUser)}, uses: true},
		{name: "compute:manager", roles: []string{string(tokenclaims.RoleComputeManager)}, uses: true, monitors: true},
		{name: "compute:monitor", roles: []string{string(tokenclaims.RoleComputeMonitor)}, monitors: true},
		{name: "workspace:admin", roles: []string{string(tokenclaims.RoleWorkspaceAdmin)}, uses: true, monitors: true},
		{name: "user and monitor", roles: []string{string(tokenclaims.RoleComputeUser), string(tokenclaims.RoleComputeMonitor)}, uses: true, monitors: true},
		{name: "among others", roles: []string{"workspace:viewer", string(tokenclaims.RoleComputeUser)}, uses: true},
		{name: "workspace:viewer", roles: []string{"workspace:viewer"}},
		{name: "legacy admin name", roles: []string{"workspace_admin"}},
		{name: "near misses", roles: []string{"Compute:User", "compute:Monitor", "compute:", "compute:managers", "compute"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := AccessToken{Roles: tc.roles}
			if got := tok.UsesCompute(); got != tc.uses {
				t.Errorf("UsesCompute() = %v, want %v", got, tc.uses)
			}
			if got := tok.MonitorsQueries(); got != tc.monitors {
				t.Errorf("MonitorsQueries() = %v, want %v", got, tc.monitors)
			}
		})
	}
}

func TestAccessTokenHasAnyRole(t *testing.T) {
	tok := AccessToken{Roles: []string{"a", "b"}}
	for _, tc := range []struct {
		roles []string
		want  bool
	}{
		{roles: []string{"a"}, want: true},
		{roles: []string{"x", "b"}, want: true},
		{roles: []string{"x"}},
		{roles: []string{"A"}},
		{},
	} {
		if got := tok.HasAnyRole(tc.roles...); got != tc.want {
			t.Errorf("HasAnyRole(%q) = %v, want %v", tc.roles, got, tc.want)
		}
	}
	if (AccessToken{}).HasAnyRole("a") {
		t.Error("a token without roles has one")
	}
}

// A compute role anywhere but allodium_roles grants nothing.
func TestVerifyAccessTokenComputeRolesOnlyFromAllodiumRoles(t *testing.T) {
	all := []string{string(tokenclaims.RoleComputeUser), string(tokenclaims.RoleComputeManager), string(tokenclaims.RoleComputeMonitor), string(tokenclaims.RoleWorkspaceAdmin)}
	for name, edit := range map[string]func(map[string]any){
		"realm_access": func(c map[string]any) { c["realm_access"] = map[string]any{"roles": all} },
		"groups":       func(c map[string]any) { c["groups"] = all },
		"scope":        func(c map[string]any) { c["scope"] = "compute:user compute:manager compute:monitor" },
	} {
		t.Run(name, func(t *testing.T) {
			got, err := VerifyAccessToken(newToken(t, edit), testKeySet(), testConfig(), testNow)
			wantReason(t, err, "")
			if got.UsesCompute() || got.MonitorsQueries() {
				t.Fatalf("roles in %s granted UsesCompute=%v MonitorsQueries=%v", name, got.UsesCompute(), got.MonitorsQueries())
			}
		})
	}
}

// Only catalog:admin in allodium_roles, exactly, makes the caller the
// catalog's administrator: never a group of that name, realm_access, another
// case, or the workspace admin role.
func TestVerifyAccessTokenCatalogAdmin(t *testing.T) {
	cases := []struct {
		name  string
		edit  func(map[string]any)
		admin bool
	}{
		{name: "absent", edit: func(map[string]any) {}},
		{name: "catalog admin", edit: func(c map[string]any) { c["allodium_roles"] = []string{"catalog:admin"} }, admin: true},
		{name: "catalog admin among others", edit: func(c map[string]any) {
			c["allodium_roles"] = []string{"compute:user", "catalog:admin"}
		}, admin: true},
		{name: "differs in case", edit: func(c map[string]any) { c["allodium_roles"] = []string{"Catalog:Admin"} }},
		{name: "area only", edit: func(c map[string]any) { c["allodium_roles"] = []string{"catalog"} }},
		{name: "underscore spelling", edit: func(c map[string]any) { c["allodium_roles"] = []string{"catalog_admin"} }},
		{name: "workspace admin", edit: func(c map[string]any) { c["allodium_roles"] = []string{"workspace:admin"} }},
		{name: "in groups only", edit: func(c map[string]any) { c["groups"] = []string{"catalog:admin"} }},
		{name: "in realm_access only", edit: func(c map[string]any) {
			c["realm_access"] = map[string]any{"roles": []string{"catalog:admin"}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VerifyAccessToken(newToken(t, tc.edit), testKeySet(), testConfig(), testNow)
			wantReason(t, err, "")
			if got.CatalogAdmin() != tc.admin {
				t.Errorf("CatalogAdmin() = %v, want %v", got.CatalogAdmin(), tc.admin)
			}
		})
	}
}

// A token is a notebook kernel's when its azp is a kernel client, whatever
// roles it carries; an azp of any other shape is not, and never refuses the
// token.
func TestVerifyAccessTokenKernel(t *testing.T) {
	if KernelClientIDPrefix != gateway.ToolKernelClientIDPrefix {
		t.Fatalf("KernelClientIDPrefix = %q, the agent names kernel clients %q", KernelClientIDPrefix, gateway.ToolKernelClientIDPrefix)
	}
	cases := []struct {
		name   string
		azp    any
		kernel bool
	}{
		{name: "absent"},
		{name: "kernel client", azp: "dataplane-kernel-ws-1", kernel: true},
		{name: "workspace client", azp: "allodium-workspace"},
		{name: "prefix not at the start", azp: "x-dataplane-kernel-ws-1"},
		{name: "prefix in another case", azp: "Dataplane-Kernel-ws-1"},
		{name: "not a string", azp: []string{"dataplane-kernel-ws-1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VerifyAccessToken(newToken(t, func(c map[string]any) {
				c["allodium_roles"] = []string{"compute:user", "workspace:viewer"}
				if tc.azp != nil {
					c["azp"] = tc.azp
				}
			}), testKeySet(), testConfig(), testNow)
			wantReason(t, err, "")
			if got.Kernel != tc.kernel {
				t.Errorf("Kernel = %v, want %v", got.Kernel, tc.kernel)
			}
		})
	}
}

// preferred_username is a display name: kept when it is a string, and
// dropped, never refusing the token, when it is anything else.
func TestVerifyAccessTokenPreferredUsername(t *testing.T) {
	cases := []struct {
		name   string
		absent bool
		claim  any
		want   string
	}{
		{name: "absent", absent: true, want: ""},
		{name: "string", claim: "alice@example.com", want: "alice@example.com"},
		{name: "empty", claim: "", want: ""},
		{name: "null", claim: nil, want: ""},
		{name: "number", claim: 42, want: ""},
		{name: "array", claim: []string{"alice"}, want: ""},
		{name: "object", claim: map[string]any{"name": "alice"}, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := newToken(t, func(c map[string]any) {
				if !tc.absent {
					c["preferred_username"] = tc.claim
				}
			})
			got, err := VerifyAccessToken(raw, testKeySet(), testConfig(), testNow)
			wantReason(t, err, "")
			if got.PreferredUsername != tc.want || got.Subject != "user-42" {
				t.Fatalf("PreferredUsername = %q, Subject = %q; want %q, user-42", got.PreferredUsername, got.Subject, tc.want)
			}
		})
	}
}
