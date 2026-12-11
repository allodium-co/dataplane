package issuer_test

import (
	"bytes"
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

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/signing"
)

func writeMappingFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mapping.json")
	writeBytes(t, path, []byte(content))
	return path
}

func TestValidGroupName(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"analysts", true},
		{"Data.Team_01-eu", true},
		{"a", true},
		{strings.Repeat("a", 64), true},
		{"", false},
		{"-leading-dash", false},
		{".leading-dot", false},
		{"_leading-underscore", false},
		{"has space", false},
		{"has:colon", false},
		{"has/slash", false},
		{strings.Repeat("a", 65), false},
		{"service_admin", false},
		{"ALL", false},
		{"trino-catalog-reader", false},
		{"spark-catalog-writer", false},
		{"catalog:admin", false},
	}
	for _, tc := range cases {
		if got := issuer.ValidGroupName(tc.name); got != tc.want {
			t.Errorf("ValidGroupName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestValidServiceAccountClientID(t *testing.T) {
	cases := []struct {
		id   string
		want bool
	}{
		{"svc-dbt", true},
		{"svc-a", true},
		{"svc-etl-01", true},
		{"svc-" + strings.Repeat("a", 59), true},
		{"svc-" + strings.Repeat("a", 60), false},
		{"", false},
		{"dbt", false},
		{"svc-", false},
		{"svc--bad", false},
		{"svc-bad-", false},
		{"svc-Bad", false},
		{"svc-bad_1", false},
	}
	for _, tc := range cases {
		if got := issuer.ValidServiceAccountClientID(tc.id); got != tc.want {
			t.Errorf("ValidServiceAccountClientID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestLoadFileMappingStoreValidation(t *testing.T) {
	if _, err := issuer.LoadFileMappingStore("", nil); err == nil {
		t.Fatal("empty path succeeded, want error")
	}
	if _, err := issuer.LoadFileMappingStore(filepath.Join(t.TempDir(), "missing.json"), nil); err == nil {
		t.Fatal("missing file succeeded, want error")
	}

	invalidCases := []struct {
		name    string
		json    string
		wantErr error
	}{
		{"empty body", "", nil},
		{"null json", "null", nil},
		{"array json", "[]", nil},
		{"malformed json", "{", nil},
		{"trailing json", "{}{}", nil},
		{"unknown top-level field", `{"unexpected": true}`, nil},
		{"unknown role_bindings field", `{"role_bindings":{"unknown":{}}}`, nil},
		{"unknown service_account field", `{"service_accounts":{"svc-dbt":{"roles":["compute:user"]}}}`, nil},
		{"empty groups key", `{"groups":{"":"analysts"}}`, nil},
		{"whitespace groups key", `{"groups":{"   ":"analysts"}}`, nil},
		{"invalid group pattern", `{"groups":{"idp-a":"-bad"}}`, nil},
		{"group too long", `{"groups":{"idp-a":"` + strings.Repeat("a", 65) + `"}}`, nil},
		{"reserved group service_admin", `{"groups":{"idp-a":"service_admin"}}`, nil},
		{"reserved group ALL", `{"groups":{"idp-a":"ALL"}}`, nil},
		{"reserved group trino-catalog-reader", `{"groups":{"idp-a":"trino-catalog-reader"}}`, nil},
		{"reserved group spark-catalog-writer", `{"groups":{"idp-a":"spark-catalog-writer"}}`, nil},
		{"empty by_group key", `{"role_bindings":{"by_group":{"":["compute:user"]}}}`, nil},
		{"unknown role in by_group", `{"role_bindings":{"by_group":{"idp-a":["super:admin"]}}}`, tokenclaims.ErrUnknownRole},
		{"empty by_subject key", `{"role_bindings":{"by_subject":{"":["compute:user"]}}}`, nil},
		{"unknown role in by_subject", `{"role_bindings":{"by_subject":{"sub-1":["bogus:role"]}}}`, tokenclaims.ErrUnknownRole},
		{"empty catalog_admin_subjects entry", `{"catalog_admin_subjects":["sub-1",""]}`, nil},
		{"invalid sa id missing prefix", `{"service_accounts":{"dbt":{"groups":["analysts"]}}}`, nil},
		{"invalid sa id uppercase", `{"service_accounts":{"svc-DBT":{"groups":["analysts"]}}}`, nil},
		{"invalid sa id too long", `{"service_accounts":{"svc-` + strings.Repeat("a", 60) + `":{"groups":["analysts"]}}}`, nil},
		{"invalid sa group pattern", `{"service_accounts":{"svc-dbt":{"groups":["bad group"]}}}`, nil},
		{"reserved sa group", `{"service_accounts":{"svc-dbt":{"groups":["service_admin"]}}}`, nil},
		{"unknown sa role", `{"service_accounts":{"svc-dbt":{"allodium_roles":["not:a:role"]}}}`, tokenclaims.ErrUnknownRole},
		{"sa workspace admin forbidden", `{"service_accounts":{"svc-dbt":{"allodium_roles":["compute:user","workspace:admin"]}}}`, issuer.ErrForbiddenServiceAccountRole},
		{"sa catalog admin forbidden", `{"service_accounts":{"svc-dbt":{"allodium_roles":["catalog:admin"]}}}`, issuer.ErrForbiddenServiceAccountRole},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMappingFile(t, tc.json)
			_, err := issuer.LoadFileMappingStore(path, nil)
			if err == nil {
				t.Fatalf("LoadFileMappingStore(%s) succeeded, want error", tc.name)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestFileMappingStoreEvaluationAndFailClosed(t *testing.T) {
	path := writeMappingFile(t, `{
		"groups": {
			"entra-gid-analysts": "analysts",
			"entra-gid-eu-analysts": "analysts",
			"entra-gid-eng": "engineering"
		},
		"role_bindings": {
			"by_group": {
				"entra-gid-analysts": ["workspace:viewer", "compute:user"],
				"entra-gid-eng": ["compute:user", "spark:user", "compute:monitor"],
				"entra-gid-admins": ["workspace:admin", "compute:manager"]
			},
			"by_subject": {
				"google-sub-alice": ["workspace:viewer", "compute:user"],
				"google-sub-catadmin": ["catalog:admin"]
			}
		},
		"catalog_admin_subjects": [
			"entra-oid-catadmin",
			"google-sub-catadmin"
		],
		"service_accounts": {
			"svc-dbt": {
				"groups": ["engineering", "analysts", "analysts"],
				"allodium_roles": ["compute:user", "spark:user", "compute:user"]
			},
			"svc-empty": {}
		}
	}`)

	store, err := issuer.LoadFileMappingStore(path, nil)
	if err != nil {
		t.Fatalf("LoadFileMappingStore: %v", err)
	}

	got, err := store.MapUser(t.Context(), issuer.IdentityInput{
		Subject: "entra-oid-bob",
		Groups:  []string{"entra-gid-analysts", "entra-gid-eu-analysts", "unmapped-group", "service_admin"},
	})
	if err != nil {
		t.Fatalf("MapUser mapped: %v", err)
	}
	if !slices.Equal(got.Groups, []string{"analysts"}) {
		t.Fatalf("Groups = %v, want [analysts]", got.Groups)
	}
	if !slices.Equal(got.Roles, []tokenclaims.Role{tokenclaims.RoleComputeUser, tokenclaims.RoleWorkspaceViewer}) {
		t.Fatalf("Roles = %v, want [compute:user workspace:viewer]", got.Roles)
	}

	got, err = store.MapUser(t.Context(), issuer.IdentityInput{
		Subject: "entra-oid-bob",
		Groups:  []string{"unmapped-group", "catalog:admin"},
	})
	if err != nil {
		t.Fatalf("MapUser unmapped: %v", err)
	}
	if len(got.Groups) != 0 || len(got.Roles) != 0 {
		t.Fatalf("unmapped user got %+v, want empty", got)
	}

	got, err = store.MapUser(t.Context(), issuer.IdentityInput{
		Subject: "google-sub-alice",
	})
	if err != nil {
		t.Fatalf("MapUser google subject: %v", err)
	}
	if len(got.Groups) != 0 || !slices.Equal(got.Roles, []tokenclaims.Role{tokenclaims.RoleComputeUser, tokenclaims.RoleWorkspaceViewer}) {
		t.Fatalf("google subject got %+v", got)
	}

	got, err = store.MapUser(t.Context(), issuer.IdentityInput{
		Subject: "entra-oid-catadmin",
	})
	if err != nil {
		t.Fatalf("MapUser catalog admin: %v", err)
	}
	if !slices.Equal(got.Roles, []tokenclaims.Role{tokenclaims.RoleCatalogAdmin}) {
		t.Fatalf("catalog admin roles = %v, want [catalog:admin]", got.Roles)
	}

	got, err = store.MapUser(t.Context(), issuer.IdentityInput{
		Subject: "google-sub-catadmin",
	})
	if err != nil {
		t.Fatalf("MapUser dedup catalog admin: %v", err)
	}
	if !slices.Equal(got.Roles, []tokenclaims.Role{tokenclaims.RoleCatalogAdmin}) {
		t.Fatalf("dedup catalog admin roles = %v, want [catalog:admin]", got.Roles)
	}

	got, err = store.MapUser(t.Context(), issuer.IdentityInput{})
	if err != nil || len(got.Groups) != 0 || len(got.Roles) != 0 {
		t.Fatalf("empty identity got (%+v, %v), want empty nil", got, err)
	}

	saClaims, err := store.MapServiceAccount(t.Context(), "svc-dbt")
	if err != nil {
		t.Fatalf("MapServiceAccount svc-dbt: %v", err)
	}
	if !slices.Equal(saClaims.Groups, []string{"analysts", "engineering"}) {
		t.Fatalf("sa groups = %v, want [analysts engineering]", saClaims.Groups)
	}
	if !slices.Equal(saClaims.Roles, []tokenclaims.Role{tokenclaims.RoleComputeUser, tokenclaims.RoleSparkUser}) {
		t.Fatalf("sa roles = %v, want [compute:user spark:user]", saClaims.Roles)
	}
	saClaims.Groups[0] = "mutated"
	saAgain, err := store.MapServiceAccount(t.Context(), "svc-dbt")
	if err != nil || saAgain.Groups[0] != "analysts" {
		t.Fatalf("snapshot mutated through returned slice: %+v, %v", saAgain, err)
	}

	emptySA, err := store.MapServiceAccount(t.Context(), "svc-empty")
	if err != nil || len(emptySA.Groups) != 0 || len(emptySA.Roles) != 0 {
		t.Fatalf("svc-empty = (%+v, %v), want empty nil", emptySA, err)
	}

	for _, unmapped := range []string{"", "not-svc", "svc-missing", "svc-INVALID"} {
		if _, err := store.MapServiceAccount(t.Context(), unmapped); !errors.Is(err, issuer.ErrUnmappedServiceAccount) {
			t.Fatalf("MapServiceAccount(%q) err = %v, want ErrUnmappedServiceAccount", unmapped, err)
		}
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := store.MapUser(canceled, issuer.IdentityInput{Subject: "u"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("MapUser canceled err = %v, want context.Canceled", err)
	}
	if _, err := store.MapServiceAccount(canceled, "svc-dbt"); !errors.Is(err, context.Canceled) {
		t.Fatalf("MapServiceAccount canceled err = %v, want context.Canceled", err)
	}
}

func TestFileMappingStoreReloadKeepsLastGoodOnError(t *testing.T) {
	path := writeMappingFile(t, `{"groups":{"g1":"analysts"}}`)
	var changes []issuer.MappingChange
	store, err := issuer.LoadFileMappingStore(path, func(c issuer.MappingChange) {
		changes = append(changes, c)
	})
	if err != nil {
		t.Fatalf("LoadFileMappingStore: %v", err)
	}

	changed, err := store.Reload()
	if err != nil || changed {
		t.Fatalf("unchanged Reload = (%v, %v), want (false, nil)", changed, err)
	}

	writeBytes(t, path, []byte(`{"groups":{"g2":"finance"},"catalog_admin_subjects":["oid-1"]}`))
	changed, err = store.Reload()
	if err != nil || !changed {
		t.Fatalf("updated Reload = (%v, %v), want (true, nil)", changed, err)
	}
	if len(changes) != 1 || changes[0].Groups != 1 || changes[0].CatalogAdminSubjects != 1 {
		t.Fatalf("changes = %+v", changes)
	}

	got, err := store.MapUser(t.Context(), issuer.IdentityInput{Subject: "oid-1", Groups: []string{"g1", "g2"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Groups, []string{"finance"}) || !slices.Equal(got.Roles, []tokenclaims.Role{tokenclaims.RoleCatalogAdmin}) {
		t.Fatalf("after reload got %+v", got)
	}

	writeBytes(t, path, []byte(`{"service_accounts":{"svc-bad":{"allodium_roles":["workspace:admin"]}}}`))
	if changed, err := store.Reload(); err == nil || changed {
		t.Fatalf("invalid Reload = (%v, %v), want (false, error)", changed, err)
	}

	got, err = store.MapUser(t.Context(), issuer.IdentityInput{Subject: "oid-1", Groups: []string{"g2"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Groups, []string{"finance"}) || !slices.Equal(got.Roles, []tokenclaims.Role{tokenclaims.RoleCatalogAdmin}) {
		t.Fatalf("after failed reload previous snapshot was not preserved: %+v", got)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if changed, err := store.Reload(); err == nil || changed {
		t.Fatalf("missing file Reload = (%v, %v), want (false, error)", changed, err)
	}
}

func TestIdentityInputFromUpstreamClaimsIgnoresPrivilegeClaims(t *testing.T) {
	raw := map[string]any{
		"sub":            "kc-sub-1",
		"oid":            "entra-oid-1",
		"groups":         []any{"g-mapped", 42, "g-other"},
		"allodium_roles": []any{"workspace:admin", "catalog:admin"},
		"realm_access":   map[string]any{"roles": []any{"workspace:admin"}},
		"resource_access": map[string]any{
			"allodium": map[string]any{"roles": []any{"catalog:admin"}},
		},
	}

	got := issuer.IdentityInputFromUpstreamClaims(raw, "", "")
	if got.Subject != "kc-sub-1" || !slices.Equal(got.Groups, []string{"g-mapped", "g-other"}) {
		t.Fatalf("default claims = %+v", got)
	}

	entra := issuer.IdentityInputFromUpstreamClaims(raw, "oid", "missing_groups")
	if entra.Subject != "entra-oid-1" || len(entra.Groups) != 0 {
		t.Fatalf("entra claims = %+v", entra)
	}

	typed := issuer.IdentityInputFromUpstreamClaims(map[string]any{
		"sub":    "u1",
		"groups": []string{"a", "b"},
	}, "sub", "groups")
	if typed.Subject != "u1" || !slices.Equal(typed.Groups, []string{"a", "b"}) {
		t.Fatalf("typed string slice = %+v", typed)
	}

	onlyNonStrings := issuer.IdentityInputFromUpstreamClaims(map[string]any{
		"sub":    "u1",
		"groups": []any{1, true},
	}, "sub", "groups")
	if len(onlyNonStrings.Groups) != 0 {
		t.Fatalf("non-string groups = %+v", onlyNonStrings)
	}
}

func TestRuntimeRejectsInvalidMappingAndReloadsValidMapping(t *testing.T) {
	keyDir := t.TempDir()
	tlsDir := t.TempDir()
	_, privPEM := generateP256PEM(t)
	writeBytes(t, filepath.Join(keyDir, signing.DefaultActiveKeyFile), privPEM)
	_, leafCert, leafKey := generateTestCAAndLeaf(t, "localhost")
	writeBytes(t, filepath.Join(tlsDir, "tls.crt"), leafCert)
	writeBytes(t, filepath.Join(tlsDir, "tls.key"), leafKey)

	badPath := writeMappingFile(t, `{"service_accounts":{"svc-bad":{"allodium_roles":["catalog:admin"]}}}`)
	baseCfg := issuer.Config{
		IssuerURL:       "https://login.lakehouse.example.com",
		WorkspaceOrigin: "https://acme.app.allodium.io",
		SigningKeyDir:   keyDir,
		SigningKeyFile:  signing.DefaultActiveKeyFile,
		JWKSTLSDir:      tlsDir,
		MappingFile:     badPath,
		PublicAddr:      "127.0.0.1:0",
		JWKSAddr:        "127.0.0.1:0",
		HealthAddr:      "127.0.0.1:0",
		ReloadInterval:  15 * time.Millisecond,
	}
	if _, err := issuer.NewRuntime(t.Context(), baseCfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil))); !errors.Is(err, issuer.ErrForbiddenServiceAccountRole) {
		t.Fatalf("NewRuntime with forbidden SA role err = %v, want ErrForbiddenServiceAccountRole", err)
	}

	goodPath := writeMappingFile(t, `{"groups":{"g1":"analysts"}}`)
	baseCfg.MappingFile = goodPath
	ctx, cancel := context.WithCancel(t.Context())
	rt, err := issuer.NewRuntime(ctx, baseCfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		cancel()
		t.Fatalf("NewRuntime valid: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve shutdown: %v", err)
		}
	})

	writeBytes(t, goodPath, []byte(`{"groups":{"g1":"finance"}}`))
	deadline := time.Now().Add(2 * time.Second)
	for {
		got, err := rt.Mapping.MapUser(ctx, issuer.IdentityInput{Subject: "u1", Groups: []string{"g1"}})
		if err == nil && slices.Equal(got.Groups, []string{"finance"}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("runtime mapping never reloaded; last = %+v, err = %v", got, err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	writeBytes(t, goodPath, []byte(`{"role_bindings":{"by_group":{"g1":["unknown:role"]}}}`))
	deadline = time.Now().Add(2 * time.Second)
	for {
		var buf bytes.Buffer
		rt.Metrics.WritePrometheus(&buf)
		if !strings.Contains(buf.String(), "allodium_issuer_mapping_reload_errors_total 0") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("mapping reload error metric never incremented:\n%s", buf.String())
		}
		time.Sleep(15 * time.Millisecond)
	}
}
