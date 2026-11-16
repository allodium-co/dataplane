package run

import (
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

const testJWKS = `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1",` +
	`"x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`

func baseEnv() map[string]string {
	return map[string]string{
		"AUTHZ_ISSUER":          "https://idp.example.com/",
		"AUTHZ_AUDIENCE":        "dataplane-acme",
		"AUTHZ_ALLOWED_ORIGIN":  "https://acme.app.example.com",
		"AUTHZ_JWKS_JSON":       testJWKS,
		"AUTHZ_VALKEY_ADDR":     "valkey.authz.svc:6379",
		"AUTHZ_VALKEY_PASSWORD": " pass word ",
	}
}

func getenvFrom(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := LoadConfig(getenvFrom(baseEnv()))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Policy.Issuer != "https://idp.example.com/" || cfg.Policy.Audience != "dataplane-acme" ||
		cfg.Policy.AllowedOrigin != "https://acme.app.example.com" {
		t.Fatalf("policy = %+v", cfg.Policy)
	}
	if cfg.Policy.ProofMaxAge != domain.DefaultProofMaxAge || cfg.Policy.ProofMaxFuture != domain.DefaultProofMaxFuture ||
		cfg.Policy.Leeway != domain.DefaultLeeway || len(cfg.Policy.ProofAlgs) == 0 {
		t.Fatalf("policy defaults not applied: %+v", cfg.Policy)
	}
	if cfg.GRPCAddr != "127.0.0.1:9191" || cfg.HealthAddr != ":9192" {
		t.Fatalf("addrs = %q, %q", cfg.GRPCAddr, cfg.HealthAddr)
	}
	if cfg.ValkeyPassword != " pass word " {
		t.Fatalf("password must be taken verbatim, got %q", cfg.ValkeyPassword)
	}
	if cfg.JWKSJSON != testJWKS || cfg.JWKSURI != "" {
		t.Fatalf("jwks = %q / %q", cfg.JWKSJSON, cfg.JWKSURI)
	}
}

func TestLoadConfigOverrides(t *testing.T) {
	env := baseEnv()
	delete(env, "AUTHZ_JWKS_JSON")
	env["AUTHZ_JWKS_URI"] = " https://idp.example.com/jwks "
	env["AUTHZ_JWKS_CA_FILE"] = "/etc/authz/ca/ca.crt"
	env["AUTHZ_PROOF_MAX_AGE"] = "30s"
	env["AUTHZ_PROOF_MAX_FUTURE"] = "2m"
	env["AUTHZ_LEEWAY"] = "5s"
	env["AUTHZ_GRPC_ADDR"] = "127.0.0.1:7000"
	env["AUTHZ_HEALTH_ADDR"] = "0.0.0.0:7001"

	cfg, err := LoadConfig(getenvFrom(env))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.JWKSURI != "https://idp.example.com/jwks" || cfg.JWKSCAFile != "/etc/authz/ca/ca.crt" {
		t.Fatalf("jwks = %q, ca = %q", cfg.JWKSURI, cfg.JWKSCAFile)
	}
	if cfg.Policy.ProofMaxAge != 30*time.Second || cfg.Policy.ProofMaxFuture != 2*time.Minute || cfg.Policy.Leeway != 5*time.Second {
		t.Fatalf("durations = %+v", cfg.Policy)
	}
	if cfg.GRPCAddr != "127.0.0.1:7000" || cfg.HealthAddr != "0.0.0.0:7001" {
		t.Fatalf("addrs = %q, %q", cfg.GRPCAddr, cfg.HealthAddr)
	}
}

func TestLoadConfigErrors(t *testing.T) {
	tests := []struct {
		name string
		edit func(env map[string]string)
		want []string
	}{
		{
			name: "everything missing",
			edit: func(env map[string]string) { clear(env) },
			want: []string{
				"AUTHZ_ISSUER is required", "AUTHZ_AUDIENCE is required", "AUTHZ_ALLOWED_ORIGIN is required",
				"AUTHZ_VALKEY_ADDR is required", "AUTHZ_VALKEY_PASSWORD is required",
				"one of AUTHZ_JWKS_URI and AUTHZ_JWKS_JSON is required",
			},
		},
		{
			name: "both key sources",
			edit: func(env map[string]string) { env["AUTHZ_JWKS_URI"] = "https://idp.example.com/jwks" },
			want: []string{"set only one of AUTHZ_JWKS_URI and AUTHZ_JWKS_JSON"},
		},
		{
			name: "plain http jwks uri",
			edit: func(env map[string]string) {
				delete(env, "AUTHZ_JWKS_JSON")
				env["AUTHZ_JWKS_URI"] = "http://idp.example.com/jwks"
			},
			want: []string{"AUTHZ_JWKS_URI:", "https://"},
		},
		{
			name: "ca file without uri",
			edit: func(env map[string]string) { env["AUTHZ_JWKS_CA_FILE"] = "/ca.crt" },
			want: []string{"AUTHZ_JWKS_CA_FILE is only used with AUTHZ_JWKS_URI"},
		},
		{
			name: "bad durations",
			edit: func(env map[string]string) {
				env["AUTHZ_PROOF_MAX_AGE"] = "sixty"
				env["AUTHZ_PROOF_MAX_FUTURE"] = "-1s"
				env["AUTHZ_LEEWAY"] = "0s"
			},
			want: []string{
				"AUTHZ_PROOF_MAX_AGE:", "not a Go duration",
				"AUTHZ_PROOF_MAX_FUTURE must be positive", "AUTHZ_LEEWAY must be positive",
			},
		},
		{
			name: "bad addresses",
			edit: func(env map[string]string) {
				env["AUTHZ_VALKEY_ADDR"] = "valkey"
				env["AUTHZ_GRPC_ADDR"] = "127.0.0.1"
				env["AUTHZ_HEALTH_ADDR"] = "host:"
			},
			want: []string{
				`AUTHZ_VALKEY_ADDR: "valkey" is not host:port`,
				`AUTHZ_GRPC_ADDR: "127.0.0.1" is not host:port`,
				`AUTHZ_HEALTH_ADDR: "host:" is not host:port`,
			},
		},
		{
			name: "origin with a path",
			edit: func(env map[string]string) { env["AUTHZ_ALLOWED_ORIGIN"] = "https://acme.app.example.com/" },
			want: []string{"AUTHZ_ALLOWED_ORIGIN:", "scheme://host[:port]"},
		},
		{
			name: "origin in upper case",
			edit: func(env map[string]string) { env["AUTHZ_ALLOWED_ORIGIN"] = "https://ACME.app.example.com" },
			want: []string{"AUTHZ_ALLOWED_ORIGIN:"},
		},
		{
			name: "whitespace-only issuer",
			edit: func(env map[string]string) { env["AUTHZ_ISSUER"] = "   " },
			want: []string{"AUTHZ_ISSUER is required"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := baseEnv()
			tc.edit(env)
			cfg, err := LoadConfig(getenvFrom(env))
			if err == nil {
				t.Fatalf("LoadConfig succeeded: %+v", cfg)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "pass word") {
				t.Errorf("error leaks the Valkey password: %q", err)
			}
		})
	}
}

func identitySyncEnv() map[string]string {
	env := baseEnv()
	env["AUTHZ_CATALOG_HOST"] = "catalog.lakehouse.acme.internal"
	env["AUTHZ_POLARIS_URL"] = " http://polaris:8181 "
	env["AUTHZ_POLARIS_CREDENTIAL_FILE"] = "/etc/authz/polaris/identity-sync-credential"
	return env
}

func TestLoadConfigIdentitySync(t *testing.T) {
	t.Run("none set disables it", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(baseEnv()))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.IdentitySync.Enabled() || cfg.IdentitySync != (IdentitySyncConfig{}) {
			t.Fatalf("identity sync = %+v, want zero", cfg.IdentitySync)
		}
	})
	t.Run("all set enables it", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(identitySyncEnv()))
		if err != nil {
			t.Fatal(err)
		}
		want := IdentitySyncConfig{ //nolint:gosec // a mount path, not a credential value
			CatalogHost:    "catalog.lakehouse.acme.internal",
			PolarisURL:     "http://polaris:8181",
			CredentialFile: "/etc/authz/polaris/identity-sync-credential",
			CatalogsAddr:   "127.0.0.1:9193",
		}
		if cfg.IdentitySync != want || !cfg.IdentitySync.Enabled() {
			t.Fatalf("identity sync = %+v, want %+v", cfg.IdentitySync, want)
		}
	})
	t.Run("ttl", func(t *testing.T) {
		env := identitySyncEnv()
		env["AUTHZ_IDENTITY_SYNC_TTL"] = "90s"
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.IdentitySync.TTL != 90*time.Second {
			t.Fatalf("ttl = %s", cfg.IdentitySync.TTL)
		}
	})
	t.Run("catalog admin group", func(t *testing.T) {
		env := identitySyncEnv()
		env["AUTHZ_CATALOG_ADMIN_GROUP"] = " lakehouse-admins "
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.IdentitySync.CatalogAdminGroup != "lakehouse-admins" {
			t.Fatalf("catalog admin group = %q", cfg.IdentitySync.CatalogAdminGroup)
		}
	})
	t.Run("catalog list on another loopback address", func(t *testing.T) {
		for _, addr := range []string{"127.0.0.2:8000", "[::1]:9193"} {
			env := identitySyncEnv()
			env["AUTHZ_CATALOGS_ADDR"] = addr
			cfg, err := LoadConfig(getenvFrom(env))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.IdentitySync.CatalogsAddr != addr {
				t.Fatalf("catalogs addr = %q, want %q", cfg.IdentitySync.CatalogsAddr, addr)
			}
		}
	})
}

func TestLoadConfigIdentitySyncErrors(t *testing.T) {
	tests := []struct {
		name string
		edit func(env map[string]string)
		want []string
	}{
		{
			name: "only the host",
			edit: func(env map[string]string) {
				delete(env, "AUTHZ_POLARIS_URL")
				delete(env, "AUTHZ_POLARIS_CREDENTIAL_FILE")
			},
			want: []string{"missing AUTHZ_POLARIS_URL, AUTHZ_POLARIS_CREDENTIAL_FILE"},
		},
		{
			name: "no credential file",
			edit: func(env map[string]string) { env["AUTHZ_POLARIS_CREDENTIAL_FILE"] = "  " },
			want: []string{"missing AUTHZ_POLARIS_CREDENTIAL_FILE"},
		},
		{
			name: "no host",
			edit: func(env map[string]string) { delete(env, "AUTHZ_CATALOG_HOST") },
			want: []string{"missing AUTHZ_CATALOG_HOST"},
		},
		{
			name: "ttl without the sync",
			edit: func(env map[string]string) {
				for _, n := range identitySyncVars {
					delete(env, n)
				}
				env["AUTHZ_IDENTITY_SYNC_TTL"] = "1m"
			},
			want: []string{"AUTHZ_IDENTITY_SYNC_TTL is only used with"},
		},
		{
			name: "catalogs addr without the sync",
			edit: func(env map[string]string) {
				for _, n := range identitySyncVars {
					delete(env, n)
				}
				env["AUTHZ_CATALOGS_ADDR"] = "127.0.0.1:9193"
			},
			want: []string{"AUTHZ_CATALOGS_ADDR is only used with"},
		},
		{
			name: "catalog admin group without the sync",
			edit: func(env map[string]string) {
				for _, n := range identitySyncVars {
					delete(env, n)
				}
				env["AUTHZ_CATALOG_ADMIN_GROUP"] = "lakehouse-admins"
			},
			want: []string{"AUTHZ_CATALOG_ADMIN_GROUP is only used with"},
		},
		{
			name: "catalog admin group with a slash",
			edit: func(env map[string]string) { env["AUTHZ_CATALOG_ADMIN_GROUP"] = "/lakehouse-admins" },
			want: []string{"AUTHZ_CATALOG_ADMIN_GROUP:", "1-64 characters"},
		},
		{
			name: "catalog admin group too long",
			edit: func(env map[string]string) { env["AUTHZ_CATALOG_ADMIN_GROUP"] = strings.Repeat("a", 65) },
			want: []string{"AUTHZ_CATALOG_ADMIN_GROUP:"},
		},
		{
			name: "catalog admin group reserved",
			edit: func(env map[string]string) { env["AUTHZ_CATALOG_ADMIN_GROUP"] = "service_admin" },
			want: []string{"AUTHZ_CATALOG_ADMIN_GROUP:", "principal role"},
		},
		{
			name: "catalogs addr on every interface",
			edit: func(env map[string]string) { env["AUTHZ_CATALOGS_ADDR"] = ":9193" },
			want: []string{"AUTHZ_CATALOGS_ADDR:", "loopback"},
		},
		{
			name: "catalogs addr on a pod address",
			edit: func(env map[string]string) { env["AUTHZ_CATALOGS_ADDR"] = "0.0.0.0:9193" },
			want: []string{"AUTHZ_CATALOGS_ADDR:", "loopback"},
		},
		{
			name: "catalogs addr by host name",
			edit: func(env map[string]string) { env["AUTHZ_CATALOGS_ADDR"] = "localhost:9193" },
			want: []string{"AUTHZ_CATALOGS_ADDR:", "loopback"},
		},
		{
			name: "catalogs addr not host:port",
			edit: func(env map[string]string) { env["AUTHZ_CATALOGS_ADDR"] = "127.0.0.1" },
			want: []string{"AUTHZ_CATALOGS_ADDR:", "not host:port"},
		},
		{
			name: "bad ttl",
			edit: func(env map[string]string) { env["AUTHZ_IDENTITY_SYNC_TTL"] = "-5m" },
			want: []string{"AUTHZ_IDENTITY_SYNC_TTL must be positive"},
		},
		{
			name: "unparsable ttl",
			edit: func(env map[string]string) { env["AUTHZ_IDENTITY_SYNC_TTL"] = "soon" },
			want: []string{"AUTHZ_IDENTITY_SYNC_TTL:", "not a Go duration"},
		},
		{
			name: "host with a port",
			edit: func(env map[string]string) { env["AUTHZ_CATALOG_HOST"] = "catalog.acme.internal:443" },
			want: []string{"AUTHZ_CATALOG_HOST:", "without a port"},
		},
		{
			name: "host in upper case",
			edit: func(env map[string]string) { env["AUTHZ_CATALOG_HOST"] = "Catalog.acme.internal" },
			want: []string{"AUTHZ_CATALOG_HOST:"},
		},
		{
			name: "url with a query",
			edit: func(env map[string]string) { env["AUTHZ_POLARIS_URL"] = "http://polaris:8181?realm=x" },
			want: []string{"AUTHZ_POLARIS_URL:", "no query"},
		},
		{
			name: "url not http",
			edit: func(env map[string]string) { env["AUTHZ_POLARIS_URL"] = "polaris:8181" },
			want: []string{"AUTHZ_POLARIS_URL:"},
		},
		{
			name: "url without host",
			edit: func(env map[string]string) { env["AUTHZ_POLARIS_URL"] = "https:///api" },
			want: []string{"AUTHZ_POLARIS_URL:"},
		},
		{
			name: "every problem at once",
			edit: func(env map[string]string) {
				env["AUTHZ_CATALOG_HOST"] = "catalog_bad"
				env["AUTHZ_POLARIS_URL"] = "ftp://polaris"
				env["AUTHZ_IDENTITY_SYNC_TTL"] = "0s"
				delete(env, "AUTHZ_ISSUER")
			},
			want: []string{"AUTHZ_CATALOG_HOST:", "AUTHZ_POLARIS_URL:", "AUTHZ_IDENTITY_SYNC_TTL must be positive", "AUTHZ_ISSUER is required"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := identitySyncEnv()
			tc.edit(env)
			cfg, err := LoadConfig(getenvFrom(env))
			if err == nil {
				t.Fatalf("LoadConfig succeeded: %+v", cfg.IdentitySync)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}
}
