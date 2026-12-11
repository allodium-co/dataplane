package machine_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/machine"
)

// kccExtAuthzTimeout is Envoy's ext_authz timeout: a cold mint must answer
// well inside it, or the client gets Envoy's error instead of the
// gateway's answer.
const kccExtAuthzTimeout = 6 * time.Second

// TestKeycloakContract runs the gateway's token source against a real
// Keycloak, in a realm set up the way the control plane provisions one, and
// checks what it mints with the gateway's own machine policy. It proves
// what the unit tests' stand-in endpoint can only assume: that Keycloak
// accepts the gateway's client assertion, and that the token it answers
// with is one the gateway lets through.
func TestKeycloakContract(t *testing.T) {
	admin := newKCAdmin(t)
	realm := newKCRealm(t, admin)
	key := kcKey(t)
	tokens, err := machine.NewKeycloakTokens(machine.KeycloakConfig{TokenEndpoint: realm.tokenEndpoint(), Key: key})
	if err != nil {
		t.Fatalf("NewKeycloakTokens: %v", err)
	}
	kccCheckDiscovery(t, realm)

	t.Run("mints a token the machine policy accepts", func(t *testing.T) {
		const clientID = "svc-dbt"
		realm.addServiceAccount(t, clientID, key)

		start := time.Now()
		raw, err := kccMint(t, tokens, clientID)
		cold := time.Since(start)
		if err != nil {
			t.Fatalf("cold Mint: %v", err)
		}
		t.Logf("cold mint took %v", cold)
		if cold >= kccExtAuthzTimeout {
			t.Errorf("cold mint took %v, want under Envoy's ext_authz timeout of %v", cold, kccExtAuthzTimeout)
		}
		start = time.Now()
		if _, err := kccMint(t, tokens, clientID); err != nil {
			t.Fatalf("warm Mint: %v", err)
		}
		t.Logf("warm mint took %v", time.Since(start))

		token := kccVerify(t, realm, raw, clientID)
		if !slices.Equal(token.Roles, []string{kcaComputeUser}) {
			t.Errorf("allodium_roles = %q, want exactly [%q]", token.Roles, kcaComputeUser)
		}
		warehouse := domain.Request{Method: "POST", Host: "wh-contract.lakehouse.example", Path: "/v1/statement"}
		if err := domain.CheckComputeRole(warehouse, token); err != nil {
			t.Errorf("warehouse role check refused the minted token: %v", err)
		}
		if token.Subject == "" {
			t.Error("token has no sub")
		}
		if want := "service-account-" + clientID; token.PreferredUsername != want {
			t.Errorf("preferred_username = %q, want %q, the name the warehouses run the query as", token.PreferredUsername, want)
		}
		if lifetime := time.Until(token.Expiry); lifetime < domain.MachineTokenMinLifetime {
			t.Errorf("fresh token lives %v, want at least domain.MachineTokenMinLifetime (%v)", lifetime, domain.MachineTokenMinLifetime)
		}
		kccCheckClaims(t, raw, realm.audience)
	})

	t.Run("refuses a client registered with another key", func(t *testing.T) {
		const clientID = "svc-other-key"
		realm.addServiceAccount(t, clientID, kcKey(t))
		kccWantRefused(t, tokens, clientID)
	})

	t.Run("refuses an unknown client", func(t *testing.T) {
		kccWantRefused(t, tokens, "svc-unknown")
	})

	t.Run("refuses a disabled client", func(t *testing.T) {
		const clientID = "svc-disabled"
		id := realm.addServiceAccount(t, clientID, key)
		if _, err := kccMint(t, tokens, clientID); err != nil {
			t.Fatalf("Mint while enabled: %v", err)
		}
		realm.setEnabled(t, id, false)
		kccWantRefused(t, tokens, clientID)
	})
}

// kccMint mints with the deadline the checker gives one mint.
func kccMint(t *testing.T, tokens *machine.KeycloakTokens, clientID string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), kccExtAuthzTimeout)
	defer cancel()
	return tokens.Mint(ctx, app.MachineIdentity{ClientID: clientID})
}

func kccWantRefused(t *testing.T, tokens *machine.KeycloakTokens, clientID string) {
	t.Helper()
	raw, err := kccMint(t, tokens, clientID)
	if !errors.Is(err, app.ErrTokenRefused) {
		t.Fatalf("Mint = %d-byte token, %v; want an error wrapping app.ErrTokenRefused", len(raw), err)
	}
	t.Logf("refused: %v", err)
}

// kccCheckDiscovery fails unless the realm names itself by the issuer and
// token endpoint the test configures the gateway with.
func kccCheckDiscovery(t *testing.T, realm *kcRealm) {
	t.Helper()
	var disc struct {
		Issuer        string `json:"issuer"`
		TokenEndpoint string `json:"token_endpoint"`
		JWKSURI       string `json:"jwks_uri"`
	}
	kcaFetchJSON(t, http.DefaultClient, realm.issuer()+"/.well-known/openid-configuration", &disc)
	if disc.Issuer != realm.issuer() || disc.TokenEndpoint != realm.tokenEndpoint() {
		t.Fatalf("discovery names issuer %q and token endpoint %q; want %q and %q",
			disc.Issuer, disc.TokenEndpoint, realm.issuer(), realm.tokenEndpoint())
	}
	if want := realm.issuer() + "/protocol/openid-connect/certs"; disc.JWKSURI != want {
		t.Fatalf("discovery names jwks_uri %q, want %q", disc.JWKSURI, want)
	}
}

// kccVerify checks raw with the gateway's machine policy for clientID,
// against the realm's published keys, with the algorithms and leeway the
// checker's policy gets by default.
func kccVerify(t *testing.T, realm *kcRealm, raw, clientID string) domain.AccessToken {
	t.Helper()
	var keys jose.JSONWebKeySet
	kcaFetchJSON(t, http.DefaultClient, realm.issuer()+"/protocol/openid-connect/certs", &keys)
	cfg := domain.Config{Issuer: realm.issuer(), Audience: realm.audience}.WithDefaults()
	policy := domain.MachinePolicy{Issuer: cfg.Issuer, Audience: cfg.Audience, TokenAlgs: cfg.TokenAlgs, Leeway: cfg.Leeway}
	token, err := domain.VerifyMachineToken(raw, keys, policy, clientID, time.Now())
	if err != nil {
		t.Fatalf("VerifyMachineToken: %v", err)
	}
	return token
}

// kccCheckClaims checks, beyond the policy, the claims whose shape the
// client and scope setup decides: the marker is JSON true rather than the
// string "true", the audience is the workspace's alone, and no realm or
// client roles ride along outside allodium_roles. It logs the claim names,
// never their values.
func kccCheckClaims(t *testing.T, raw, audience string) {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode token payload: %v", err)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("decode token claims: %v", err)
	}
	names := make([]string, 0, len(claims))
	for name := range claims {
		names = append(names, name)
	}
	slices.Sort(names)
	t.Logf("token claims: %v", names)

	if got := string(claims[tokenclaims.ClaimMachine]); got != "true" {
		t.Errorf("%s = %s, want the JSON literal true", tokenclaims.ClaimMachine, got)
	}
	if got, want := string(claims["aud"]), `"`+audience+`"`; got != want {
		t.Errorf("aud = %s, want %s alone", got, want)
	}
	for _, name := range []string{"realm_access", "resource_access", "allowed-origins", "email", "name"} {
		if _, ok := claims[name]; ok {
			t.Errorf("token carries %s, which none of its scopes should add", name)
		}
	}
	t.Logf("scope = %s, typ = %s, azp = %s", claims["scope"], claims["typ"], claims["azp"])
}
