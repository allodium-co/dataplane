package symptom

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/signing"
)

func TestIssuerMappingDerivesClaimsExclusivelyFromDataPlaneConfigMap(t *testing.T) {
	const (
		issuerURL       = "https://login.lakehouse.example.com"
		workspaceOrigin = "https://acme.app.allodium.io"
		workspaceID     = "ws-mapping-test"
	)

	keyDir := t.TempDir()
	tlsDir := t.TempDir()
	mappingPath := filepath.Join(t.TempDir(), "mapping.json")

	_, privPEM, _ := issuerTestKeyPEMs(t)
	if err := os.WriteFile(filepath.Join(keyDir, signing.DefaultActiveKeyFile), privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	caPEM, leafCertPEM, leafKeyPEM := issuerTestPrivateCA(t)
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.crt"), leafCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.key"), leafKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	initialMapping := `{
		"groups": {
			"entra-gid-analysts": "analysts"
		},
		"role_bindings": {
			"by_group": {
				"entra-gid-analysts": ["workspace:viewer", "compute:user"]
			},
			"by_subject": {
				"google-sub-reader": ["workspace:viewer"]
			}
		},
		"catalog_admin_subjects": [
			"entra-oid-catadmin"
		],
		"service_accounts": {
			"svc-dbt": {
				"groups": ["analysts"],
				"allodium_roles": ["compute:user", "spark:user"]
			}
		}
	}`
	if err := os.WriteFile(mappingPath, []byte(initialMapping), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	rt, err := issuer.NewRuntime(ctx, issuer.Config{
		IssuerURL:       issuerURL,
		WorkspaceOrigin: workspaceOrigin,
		SigningKeyDir:   keyDir,
		SigningKeyFile:  signing.DefaultActiveKeyFile,
		JWKSTLSDir:      tlsDir,
		MappingFile:     mappingPath,
		PublicAddr:      "127.0.0.1:0",
		JWKSAddr:        "127.0.0.1:0",
		HealthAddr:      "127.0.0.1:0",
		ReloadInterval:  20 * time.Millisecond,
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- rt.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-serveDone; err != nil {
			t.Errorf("issuer runtime shutdown: %v", err)
		}
	})

	trustedClient, err := jwks.NewHTTPClient(caPEM)
	if err != nil {
		t.Fatalf("trusted client: %v", err)
	}
	liveJWKS, err := jwks.NewLive("https://"+rt.JWKSAddr+issuer.PathJWKS, trustedClient, nil)
	if err != nil {
		t.Fatalf("live jwks: %v", err)
	}
	keySet, err := liveJWKS.KeySet(ctx)
	if err != nil {
		t.Fatalf("fetch JWKS: %v", err)
	}

	now := time.Now()
	verifyCfg := domain.Config{
		Issuer:    issuerURL,
		Audience:  tokenclaims.Audience(workspaceID),
		TokenAlgs: []string{signing.AlgES256},
		Leeway:    5 * time.Second,
	}

	mintAndVerify := func(t *testing.T, upstream map[string]any, subjectClaim, username string) domain.AccessToken {
		t.Helper()
		in := issuer.IdentityInputFromUpstreamClaims(upstream, subjectClaim, "groups")
		mapped, mapErr := rt.Mapping.MapUser(ctx, in)
		if mapErr != nil {
			t.Fatalf("MapUser(%+v): %v", in, mapErr)
		}
		tok, signErr := issuer.SignDPoPAccessToken(ctx, rt.KeyRing, issuer.AccessTokenRequest{
			Issuer:            issuerURL,
			Subject:           in.Subject,
			WorkspaceID:       workspaceID,
			PreferredUsername: username,
			DPoPJKT:           "browser-jkt",
			Groups:            mapped.Groups,
			Roles:             mapped.Roles,
			Now:               now,
		})
		if signErr != nil {
			t.Fatalf("SignDPoPAccessToken: %v", signErr)
		}
		verified, verifyErr := domain.VerifyAccessToken(tok, keySet, verifyCfg, now)
		if verifyErr != nil {
			t.Fatalf("VerifyAccessToken: %v", verifyErr)
		}
		return verified
	}

	aliceInGroup := mintAndVerify(t, map[string]any{
		"oid":    "entra-oid-alice",
		"groups": []any{"entra-gid-analysts", "unmapped-corp-group"},
	}, "oid", "alice@acme.example")
	if !slices.Equal(aliceInGroup.Groups, []string{"analysts"}) {
		t.Fatalf("alice in mapped group: Groups = %v, want [analysts]", aliceInGroup.Groups)
	}
	if !aliceInGroup.UsesCompute() || aliceInGroup.WorkspaceAdmin() || aliceInGroup.CatalogAdmin() {
		t.Fatalf("alice in mapped group: unexpected roles %+v", aliceInGroup.Roles)
	}

	aliceAfterLeaving := mintAndVerify(t, map[string]any{
		"oid":    "entra-oid-alice",
		"groups": []any{"unmapped-corp-group"},
	}, "oid", "alice@acme.example")
	if len(aliceAfterLeaving.Groups) != 0 || aliceAfterLeaving.UsesCompute() || aliceAfterLeaving.WorkspaceAdmin() || aliceAfterLeaving.CatalogAdmin() {
		t.Fatalf("alice after leaving mapped group retained claims: groups=%v roles=%v", aliceAfterLeaving.Groups, aliceAfterLeaving.Roles)
	}

	kcEscalation := mintAndVerify(t, map[string]any{
		"sub":             "kc-uuid-carol",
		"groups":          []any{"keycloak-admins", "service_admin", "catalog:admin"},
		"allodium_roles":  []any{"workspace:admin", "catalog:admin", "compute:manager"},
		"realm_access":    map[string]any{"roles": []any{"workspace:admin", "catalog:admin"}},
		"resource_access": map[string]any{"allodium": map[string]any{"roles": []any{"workspace:admin"}}},
	}, "sub", "carol@acme.example")
	if len(kcEscalation.Groups) != 0 || len(kcEscalation.Roles) != 0 || kcEscalation.CatalogAdmin() || kcEscalation.WorkspaceAdmin() || kcEscalation.UsesCompute() {
		t.Fatalf("upstream realm privilege claims leaked into token: groups=%v roles=%v", kcEscalation.Groups, kcEscalation.Roles)
	}

	catAdmin := mintAndVerify(t, map[string]any{
		"oid": "entra-oid-catadmin",
	}, "oid", "admin@acme.example")
	if !catAdmin.CatalogAdmin() || catAdmin.WorkspaceAdmin() {
		t.Fatalf("listed catalog_admin_subjects did not get catalog:admin: roles=%v", catAdmin.Roles)
	}

	googleReader := mintAndVerify(t, map[string]any{
		"sub": "google-sub-reader",
	}, "sub", "reader@acme.example")
	if len(googleReader.Groups) != 0 || !slices.Equal(googleReader.Roles, []string{string(tokenclaims.RoleWorkspaceViewer)}) || googleReader.CatalogAdmin() {
		t.Fatalf("google subject mapping mismatch: groups=%v roles=%v", googleReader.Groups, googleReader.Roles)
	}

	saClaims, err := rt.Mapping.MapServiceAccount(ctx, "svc-dbt")
	if err != nil {
		t.Fatalf("MapServiceAccount(svc-dbt): %v", err)
	}
	if !slices.Equal(saClaims.Groups, []string{"analysts"}) || !slices.Equal(saClaims.Roles, []tokenclaims.Role{tokenclaims.RoleComputeUser, tokenclaims.RoleSparkUser}) {
		t.Fatalf("svc-dbt claims = %+v", saClaims)
	}
	if _, err := rt.Mapping.MapServiceAccount(ctx, "svc-unmapped"); !errors.Is(err, issuer.ErrUnmappedServiceAccount) {
		t.Fatalf("MapServiceAccount(svc-unmapped) err = %v, want ErrUnmappedServiceAccount", err)
	}

	if err := os.WriteFile(mappingPath, []byte(`{"groups":{},"catalog_admin_subjects":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		afterRevoke, err := rt.Mapping.MapUser(ctx, issuer.IdentityInput{Subject: "entra-oid-catadmin"})
		if err == nil && len(afterRevoke.Roles) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("catalog_admin_subjects removal never reloaded: roles=%v err=%v", afterRevoke.Roles, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	for _, forbiddenRole := range []tokenclaims.Role{tokenclaims.RoleWorkspaceAdmin, tokenclaims.RoleCatalogAdmin} {
		badPath := filepath.Join(t.TempDir(), "bad-sa.json")
		body := `{"service_accounts":{"svc-bad":{"allodium_roles":["` + string(forbiddenRole) + `"]}}}`
		if err := os.WriteFile(badPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := issuer.NewRuntime(ctx, issuer.Config{
			IssuerURL:       issuerURL,
			WorkspaceOrigin: workspaceOrigin,
			SigningKeyDir:   keyDir,
			SigningKeyFile:  signing.DefaultActiveKeyFile,
			JWKSTLSDir:      tlsDir,
			MappingFile:     badPath,
			PublicAddr:      "127.0.0.1:0",
			JWKSAddr:        "127.0.0.1:0",
			HealthAddr:      "127.0.0.1:0",
		}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if !errors.Is(err, issuer.ErrForbiddenServiceAccountRole) {
			t.Fatalf("NewRuntime with SA role %s err = %v, want ErrForbiddenServiceAccountRole", forbiddenRole, err)
		}
	}
}

func TestIssuerValidatorsMatchAuthzAndContract(t *testing.T) {
	groupSamples := []string{
		"", "a", "analysts", "Data.Team_01-eu", strings.Repeat("a", 64), strings.Repeat("a", 65),
		"-bad", ".bad", "_bad", "bad group", "catalog:admin",
		"service_admin", "ALL", "trino-catalog-reader", "spark-catalog-writer",
	}
	for _, g := range groupSamples {
		if issuer.ValidGroupName(g) != app.ValidGroupName(g) {
			t.Errorf("ValidGroupName(%q): issuer=%v authz=%v", g, issuer.ValidGroupName(g), app.ValidGroupName(g))
		}
	}

	saSamples := []string{
		"", "dbt", "svc-", "svc-a", "svc-dbt", "svc-etl-01", "svc--bad", "svc-bad-", "svc-Bad",
		"svc-" + strings.Repeat("a", 59), "svc-" + strings.Repeat("a", 60),
	}
	for _, id := range saSamples {
		if issuer.ValidServiceAccountClientID(id) != clusterspec.ValidServiceAccountClientID(id) {
			t.Errorf("ValidServiceAccountClientID(%q): issuer=%v clusterspec=%v", id, issuer.ValidServiceAccountClientID(id), clusterspec.ValidServiceAccountClientID(id))
		}
	}
}
