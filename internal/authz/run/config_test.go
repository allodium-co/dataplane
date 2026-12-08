package run

import (
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
	"github.com/allodium-co/dataplane/internal/authz/sparkgate"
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
		"AUTHZ_VALKEY_CA_FILE":  "/etc/valkey-ca/ca.crt",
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
		cfg.Policy.Leeway != domain.DefaultLeeway || len(cfg.Policy.ProofAlgs) == 0 ||
		cfg.Policy.ProofsPerSubject != domain.DefaultProofsPerSubject {
		t.Fatalf("policy defaults not applied: %+v", cfg.Policy)
	}
	if cfg.GRPCAddr != "127.0.0.1:9191" || cfg.HealthAddr != ":9192" || cfg.ActivityAddr != ":9195" {
		t.Fatalf("addrs = %q, %q, %q", cfg.GRPCAddr, cfg.HealthAddr, cfg.ActivityAddr)
	}
	if cfg.ValkeyPassword != " pass word " {
		t.Fatalf("password must be taken verbatim, got %q", cfg.ValkeyPassword)
	}
	if cfg.ValkeyCAFile != "/etc/valkey-ca/ca.crt" {
		t.Fatalf("valkey CA file = %q", cfg.ValkeyCAFile)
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
	env["AUTHZ_PROOFS_PER_SUBJECT"] = " 50 "
	env["AUTHZ_GRPC_ADDR"] = "127.0.0.1:7000"
	env["AUTHZ_HEALTH_ADDR"] = "0.0.0.0:7001"
	env["AUTHZ_ACTIVITY_ADDR"] = " 0.0.0.0:7002 "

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
	if cfg.Policy.ProofsPerSubject != 50 {
		t.Fatalf("proofs per subject = %d, want 50", cfg.Policy.ProofsPerSubject)
	}
	if cfg.GRPCAddr != "127.0.0.1:7000" || cfg.HealthAddr != "0.0.0.0:7001" || cfg.ActivityAddr != "0.0.0.0:7002" {
		t.Fatalf("addrs = %q, %q, %q", cfg.GRPCAddr, cfg.HealthAddr, cfg.ActivityAddr)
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
				"AUTHZ_VALKEY_CA_FILE is required",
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
			name: "zero proofs per subject",
			edit: func(env map[string]string) { env["AUTHZ_PROOFS_PER_SUBJECT"] = "0" },
			want: []string{`AUTHZ_PROOFS_PER_SUBJECT: "0" is not a positive integer`},
		},
		{
			name: "negative proofs per subject",
			edit: func(env map[string]string) { env["AUTHZ_PROOFS_PER_SUBJECT"] = "-3" },
			want: []string{`AUTHZ_PROOFS_PER_SUBJECT: "-3" is not a positive integer`},
		},
		{
			name: "proofs per subject not a number",
			edit: func(env map[string]string) { env["AUTHZ_PROOFS_PER_SUBJECT"] = "1.5" },
			want: []string{`AUTHZ_PROOFS_PER_SUBJECT: "1.5" is not a positive integer`},
		},
		{
			name: "bad addresses",
			edit: func(env map[string]string) {
				env["AUTHZ_VALKEY_ADDR"] = "valkey"
				env["AUTHZ_GRPC_ADDR"] = "127.0.0.1"
				env["AUTHZ_HEALTH_ADDR"] = "host:"
				env["AUTHZ_ACTIVITY_ADDR"] = "9195"
			},
			want: []string{
				`AUTHZ_VALKEY_ADDR: "valkey" is not host:port`,
				`AUTHZ_GRPC_ADDR: "127.0.0.1" is not host:port`,
				`AUTHZ_HEALTH_ADDR: "host:" is not host:port`,
				`AUTHZ_ACTIVITY_ADDR: "9195" is not host:port`,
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
			// There is no plaintext mode to fall back to without it.
			name: "no valkey CA file",
			edit: func(env map[string]string) { env["AUTHZ_VALKEY_CA_FILE"] = " " },
			want: []string{"AUTHZ_VALKEY_CA_FILE is required"},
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

func kernelIdPEnv() map[string]string {
	env := baseEnv()
	env["AUTHZ_KERNEL_CLIENT_ID"] = " dataplane-kernel-ws-7f3a "
	env["AUTHZ_KERNEL_TOKEN_ENDPOINT"] = "https://idp.acme.internal/realms/acme/protocol/openid-connect/token"
	return env
}

func TestLoadConfigKernelIdP(t *testing.T) {
	t.Run("neither set disables it", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(baseEnv()))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.KernelIdP.Enabled() || cfg.KernelIdP != (KernelIdPConfig{}) {
			t.Fatalf("kernel IdP = %+v, want zero", cfg.KernelIdP)
		}
	})
	t.Run("both set enable it on the default address", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(kernelIdPEnv()))
		if err != nil {
			t.Fatal(err)
		}
		want := KernelIdPConfig{ //nolint:gosec // a public client ID and an endpoint, not credentials
			ClientID:      "dataplane-kernel-ws-7f3a",
			TokenEndpoint: "https://idp.acme.internal/realms/acme/protocol/openid-connect/token",
			Addr:          ":9194",
		}
		if cfg.KernelIdP != want || !cfg.KernelIdP.Enabled() {
			t.Fatalf("kernel IdP = %+v, want %+v", cfg.KernelIdP, want)
		}
	})
	t.Run("another address", func(t *testing.T) {
		env := kernelIdPEnv()
		env["AUTHZ_KERNEL_IDP_ADDR"] = "0.0.0.0:8094"
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.KernelIdP.Addr != "0.0.0.0:8094" {
			t.Fatalf("addr = %q", cfg.KernelIdP.Addr)
		}
	})
	t.Run("CA file with static keys", func(t *testing.T) {
		env := kernelIdPEnv()
		env["AUTHZ_JWKS_CA_FILE"] = "/etc/authz/ca/ca.crt"
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.JWKSCAFile != "/etc/authz/ca/ca.crt" || cfg.JWKSJSON == "" {
			t.Fatalf("ca = %q, jwks json set = %v", cfg.JWKSCAFile, cfg.JWKSJSON != "")
		}
	})
}

func TestLoadConfigKernelIdPErrors(t *testing.T) {
	tests := []struct {
		name string
		edit func(env map[string]string)
		want []string
	}{
		{
			name: "only the client id",
			edit: func(env map[string]string) { delete(env, "AUTHZ_KERNEL_TOKEN_ENDPOINT") },
			want: []string{"the kernel IdP route needs", "missing AUTHZ_KERNEL_TOKEN_ENDPOINT"},
		},
		{
			name: "only the token endpoint",
			edit: func(env map[string]string) { env["AUTHZ_KERNEL_CLIENT_ID"] = "  " },
			want: []string{"missing AUTHZ_KERNEL_CLIENT_ID"},
		},
		{
			name: "address without the route",
			edit: func(env map[string]string) {
				delete(env, "AUTHZ_KERNEL_CLIENT_ID")
				delete(env, "AUTHZ_KERNEL_TOKEN_ENDPOINT")
				env["AUTHZ_KERNEL_IDP_ADDR"] = ":9194"
			},
			want: []string{"AUTHZ_KERNEL_IDP_ADDR is only used with"},
		},
		{
			name: "CA file without a use",
			edit: func(env map[string]string) {
				delete(env, "AUTHZ_KERNEL_CLIENT_ID")
				delete(env, "AUTHZ_KERNEL_TOKEN_ENDPOINT")
				env["AUTHZ_JWKS_CA_FILE"] = "/ca.crt"
			},
			want: []string{"AUTHZ_JWKS_CA_FILE is only used with AUTHZ_JWKS_URI, AUTHZ_KERNEL_TOKEN_ENDPOINT or AUTHZ_MACHINE_TOKEN_ENDPOINT"},
		},
		{
			name: "plain http token endpoint",
			edit: func(env map[string]string) { env["AUTHZ_KERNEL_TOKEN_ENDPOINT"] = "http://idp.acme.internal/token" },
			want: []string{"AUTHZ_KERNEL_TOKEN_ENDPOINT:", "https://"},
		},
		{
			name: "token endpoint with user info",
			edit: func(env map[string]string) {
				env["AUTHZ_KERNEL_TOKEN_ENDPOINT"] = "https://kernel:secret@idp.acme.internal/token"
			},
			want: []string{"AUTHZ_KERNEL_TOKEN_ENDPOINT:"},
		},
		{
			name: "token endpoint with a query",
			edit: func(env map[string]string) {
				env["AUTHZ_KERNEL_TOKEN_ENDPOINT"] = "https://idp.acme.internal/token?x=1"
			},
			want: []string{"AUTHZ_KERNEL_TOKEN_ENDPOINT:"},
		},
		{
			name: "client id of another client",
			edit: func(env map[string]string) { env["AUTHZ_KERNEL_CLIENT_ID"] = "workspace-ui" },
			want: []string{"AUTHZ_KERNEL_CLIENT_ID:", "dataplane-kernel-"},
		},
		{
			name: "client id with only the prefix",
			edit: func(env map[string]string) { env["AUTHZ_KERNEL_CLIENT_ID"] = "dataplane-kernel-" },
			want: []string{"AUTHZ_KERNEL_CLIENT_ID:"},
		},
		{
			name: "client id with a dot",
			edit: func(env map[string]string) { env["AUTHZ_KERNEL_CLIENT_ID"] = "dataplane-kernel-ws.1" },
			want: []string{"AUTHZ_KERNEL_CLIENT_ID:"},
		},
		{
			name: "address not host:port",
			edit: func(env map[string]string) { env["AUTHZ_KERNEL_IDP_ADDR"] = "9194" },
			want: []string{`AUTHZ_KERNEL_IDP_ADDR: "9194" is not host:port`},
		},
		{
			name: "every problem at once",
			edit: func(env map[string]string) {
				env["AUTHZ_KERNEL_CLIENT_ID"] = "kernel"
				env["AUTHZ_KERNEL_TOKEN_ENDPOINT"] = "ftp://idp"
				env["AUTHZ_KERNEL_IDP_ADDR"] = "x"
				delete(env, "AUTHZ_ISSUER")
			},
			want: []string{"AUTHZ_KERNEL_CLIENT_ID:", "AUTHZ_KERNEL_TOKEN_ENDPOINT:", "AUTHZ_KERNEL_IDP_ADDR:", "AUTHZ_ISSUER is required"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := kernelIdPEnv()
			tc.edit(env)
			cfg, err := LoadConfig(getenvFrom(env))
			if err == nil {
				t.Fatalf("LoadConfig succeeded: %+v", cfg.KernelIdP)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("error leaks the endpoint's user info: %q", err)
			}
		})
	}
}

const (
	testRulesPasswordFile = "/etc/authz/rules-db/password-xyzzy" //nolint:gosec // a mount path, not a credential value
	testCanaryURL         = "http://allodium-netpol-canary.acme-compute.svc.cluster.local:9197/probe"
)

func rulesEnv() map[string]string {
	env := identitySyncEnv()
	env["AUTHZ_RULES_DB_HOST"] = " postgres.acme-dataplane.svc "
	env["AUTHZ_RULES_DB_PASSWORD_FILE"] = testRulesPasswordFile
	env["AUTHZ_NETPOL_CANARY_URL"] = " " + testCanaryURL + " "
	return env
}

func TestLoadConfigRules(t *testing.T) {
	t.Run("none set disables it", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(identitySyncEnv()))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Rules.Enabled() || cfg.Rules != (RulesConfig{}) {
			t.Fatalf("rules = %+v, want zero", cfg.Rules)
		}
	})
	t.Run("host and password file enable it with defaults", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(rulesEnv()))
		if err != nil {
			t.Fatal(err)
		}
		want := RulesConfig{DB: rulestore.Config{
			Host: "postgres.acme-dataplane.svc", Port: 5432, Database: "access_rules", User: "access_rules_verifier",
			PasswordFile: testRulesPasswordFile,
		}, NetpolCanaryURL: testCanaryURL}
		if cfg.Rules != want || !cfg.Rules.Enabled() || cfg.Rules.DryRunEnabled() {
			t.Fatalf("rules = %+v, want %+v", cfg.Rules, want)
		}
	})
	t.Run("overrides and warehouses", func(t *testing.T) {
		env := rulesEnv()
		env["AUTHZ_RULES_DB_HOST"] = "10.0.0.7"
		env["AUTHZ_RULES_DB_PORT"] = " 6432 "
		env["AUTHZ_RULES_DB_NAME"] = "rules"
		env["AUTHZ_RULES_DB_USER"] = "verifier"
		env["AUTHZ_WAREHOUSE_NAMESPACE"] = "acme-compute"
		env["AUTHZ_WAREHOUSE_CATALOG"] = " lakehouse "
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil {
			t.Fatal(err)
		}
		want := RulesConfig{
			DB:                 rulestore.Config{Host: "10.0.0.7", Port: 6432, Database: "rules", User: "verifier", PasswordFile: testRulesPasswordFile},
			WarehouseNamespace: "acme-compute",
			WarehouseCatalog:   "lakehouse",
			NetpolCanaryURL:    testCanaryURL,
		}
		if cfg.Rules != want || !cfg.Rules.DryRunEnabled() {
			t.Fatalf("rules = %+v, want %+v", cfg.Rules, want)
		}
	})
	t.Run("an IPv6 host", func(t *testing.T) {
		env := rulesEnv()
		env["AUTHZ_RULES_DB_HOST"] = "fd00::7"
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil || cfg.Rules.DB.Host != "fd00::7" {
			t.Fatalf("rules = %+v, %v", cfg.Rules, err)
		}
	})
}

// The rules API learns from the canary whether the cluster enforces
// NetworkPolicy; only an explicit override, for test stacks, lets it start
// without one.
func TestLoadConfigRulesNetworkPolicyCanary(t *testing.T) {
	tests := []struct {
		name      string
		canary    string // "-" leaves it unset
		override  string // "-" leaves it unset
		wantURL   string
		wantAllow bool
	}{
		{name: "canary only", canary: testCanaryURL, override: "-", wantURL: testCanaryURL},
		{name: "canary, override false", canary: testCanaryURL, override: "false", wantURL: testCanaryURL},
		{name: "canary, override empty", canary: testCanaryURL, override: " ", wantURL: testCanaryURL},
		{name: "canary and override", canary: testCanaryURL, override: "true", wantURL: testCanaryURL, wantAllow: true},
		{name: "override without a canary", canary: "-", override: " true ", wantAllow: true},
		{name: "https canary", canary: "https://canary.acme:9197/probe", override: "-", wantURL: "https://canary.acme:9197/probe"},
		{name: "IP canary", canary: "http://10.96.0.12:9197/probe", override: "-", wantURL: "http://10.96.0.12:9197/probe"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := rulesEnv()
			setOrDelete(env, "AUTHZ_NETPOL_CANARY_URL", tc.canary)
			setOrDelete(env, "AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY", tc.override)
			cfg, err := LoadConfig(getenvFrom(env))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Rules.NetpolCanaryURL != tc.wantURL || cfg.Rules.AllowUnenforcedNetworkPolicy != tc.wantAllow {
				t.Fatalf("canary = %q, allow = %v; want %q, %v", cfg.Rules.NetpolCanaryURL, cfg.Rules.AllowUnenforcedNetworkPolicy, tc.wantURL, tc.wantAllow)
			}
		})
	}
}

func setOrDelete(env map[string]string, name, v string) {
	if v == "-" {
		delete(env, name)
		return
	}
	env[name] = v
}

func TestLoadConfigRulesErrors(t *testing.T) {
	tests := []struct {
		name string
		edit func(env map[string]string)
		want []string
	}{
		{
			name: "only the host",
			edit: func(env map[string]string) { delete(env, "AUTHZ_RULES_DB_PASSWORD_FILE") },
			want: []string{"the rules API needs AUTHZ_RULES_DB_HOST, AUTHZ_RULES_DB_PASSWORD_FILE together; missing AUTHZ_RULES_DB_PASSWORD_FILE"},
		},
		{
			name: "only the password file",
			edit: func(env map[string]string) { delete(env, "AUTHZ_RULES_DB_HOST") },
			want: []string{"missing AUTHZ_RULES_DB_HOST"},
		},
		{
			name: "settings without the rules API",
			edit: func(env map[string]string) {
				delete(env, "AUTHZ_RULES_DB_HOST")
				delete(env, "AUTHZ_RULES_DB_PASSWORD_FILE")
				env["AUTHZ_RULES_DB_PORT"] = "5432"
				env["AUTHZ_RULES_DB_NAME"] = "access_rules"
				env["AUTHZ_RULES_DB_USER"] = "access_rules_verifier"
				env["AUTHZ_WAREHOUSE_NAMESPACE"] = "acme-compute"
				env["AUTHZ_WAREHOUSE_CATALOG"] = "lakehouse"
			},
			want: []string{
				"AUTHZ_RULES_DB_PORT is only used with the rules API (AUTHZ_RULES_DB_HOST)",
				"AUTHZ_RULES_DB_NAME is only used with", "AUTHZ_RULES_DB_USER is only used with",
				"AUTHZ_WAREHOUSE_NAMESPACE is only used with", "AUTHZ_WAREHOUSE_CATALOG is only used with",
			},
		},
		{
			name: "rules without the identity sync",
			edit: func(env map[string]string) {
				for _, n := range identitySyncVars {
					delete(env, n)
				}
			},
			want: []string{"the rules API (AUTHZ_RULES_DB_HOST) needs the catalog identity sync (AUTHZ_CATALOG_HOST)"},
		},
		{
			name: "no canary and no override",
			edit: func(env map[string]string) { delete(env, "AUTHZ_NETPOL_CANARY_URL") },
			want: []string{"the rules API (AUTHZ_RULES_DB_HOST) needs AUTHZ_NETPOL_CANARY_URL", "unless AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY is true"},
		},
		{
			name: "no canary, override false",
			edit: func(env map[string]string) {
				delete(env, "AUTHZ_NETPOL_CANARY_URL")
				env["AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY"] = "false"
			},
			want: []string{"needs AUTHZ_NETPOL_CANARY_URL"},
		},
		{
			name: "override neither true nor false",
			edit: func(env map[string]string) { env["AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY"] = "yes" },
			want: []string{`AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY: "yes" must be true or false`},
		},
		{
			name: "override in another case",
			edit: func(env map[string]string) {
				delete(env, "AUTHZ_NETPOL_CANARY_URL")
				env["AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY"] = "TRUE"
			},
			want: []string{"must be true or false", "needs AUTHZ_NETPOL_CANARY_URL"},
		},
		{
			name: "canary not a URL",
			edit: func(env map[string]string) { env["AUTHZ_NETPOL_CANARY_URL"] = "allodium-netpol-canary:9197" },
			want: []string{"AUTHZ_NETPOL_CANARY_URL: must be an absolute http:// or https:// URL"},
		},
		{
			name: "canary on another scheme",
			edit: func(env map[string]string) { env["AUTHZ_NETPOL_CANARY_URL"] = "tcp://canary:9197/probe" },
			want: []string{"AUTHZ_NETPOL_CANARY_URL: must be an absolute"},
		},
		{
			name: "canary without a host",
			edit: func(env map[string]string) { env["AUTHZ_NETPOL_CANARY_URL"] = "http:///probe" },
			want: []string{"AUTHZ_NETPOL_CANARY_URL: must be an absolute"},
		},
		{
			name: "canary unparsable",
			edit: func(env map[string]string) { env["AUTHZ_NETPOL_CANARY_URL"] = "http://[::1/probe" },
			want: []string{"AUTHZ_NETPOL_CANARY_URL: must be an absolute"},
		},
		{
			name: "canary with user info",
			edit: func(env map[string]string) { env["AUTHZ_NETPOL_CANARY_URL"] = "http://user:hunter2@canary:9197/probe" },
			want: []string{"AUTHZ_NETPOL_CANARY_URL: must not carry user info"},
		},
		{
			name: "canary and override without the rules API",
			edit: func(env map[string]string) {
				delete(env, "AUTHZ_RULES_DB_HOST")
				delete(env, "AUTHZ_RULES_DB_PASSWORD_FILE")
				env["AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY"] = "false"
			},
			want: []string{
				"AUTHZ_NETPOL_CANARY_URL is only used with the rules API (AUTHZ_RULES_DB_HOST)",
				"AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY is only used with the rules API (AUTHZ_RULES_DB_HOST)",
			},
		},
		{
			name: "only the warehouse namespace",
			edit: func(env map[string]string) { env["AUTHZ_WAREHOUSE_NAMESPACE"] = "acme-compute" },
			want: []string{"the rules API's dry runs need AUTHZ_WAREHOUSE_NAMESPACE, AUTHZ_WAREHOUSE_CATALOG together; missing AUTHZ_WAREHOUSE_CATALOG"},
		},
		{
			name: "only the warehouse catalog",
			edit: func(env map[string]string) { env["AUTHZ_WAREHOUSE_CATALOG"] = "lakehouse" },
			want: []string{"missing AUTHZ_WAREHOUSE_NAMESPACE"},
		},
		{
			name: "warehouse namespace not a DNS label",
			edit: func(env map[string]string) {
				env["AUTHZ_WAREHOUSE_NAMESPACE"] = "Acme_Compute"
				env["AUTHZ_WAREHOUSE_CATALOG"] = "lakehouse"
			},
			want: []string{"AUTHZ_WAREHOUSE_NAMESPACE:", "DNS label"},
		},
		{
			name: "port not a number",
			edit: func(env map[string]string) { env["AUTHZ_RULES_DB_PORT"] = "pg" },
			want: []string{`AUTHZ_RULES_DB_PORT: "pg" is not a TCP port`},
		},
		{
			name: "port out of range",
			edit: func(env map[string]string) { env["AUTHZ_RULES_DB_PORT"] = "70000" },
			want: []string{"AUTHZ_RULES_DB_PORT:", "not a TCP port"},
		},
		{
			name: "host with a port",
			edit: func(env map[string]string) { env["AUTHZ_RULES_DB_HOST"] = "postgres:5432" },
			want: []string{"AUTHZ_RULES_DB_HOST must be a host name or IP address, without a port"},
		},
		{
			name: "host as a URL",
			edit: func(env map[string]string) { env["AUTHZ_RULES_DB_HOST"] = "postgres/access_rules" },
			want: []string{"AUTHZ_RULES_DB_HOST must be"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := rulesEnv()
			tc.edit(env)
			_, err := LoadConfig(getenvFrom(env))
			if err == nil {
				t.Fatal("LoadConfig succeeded")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "password-xyzzy") {
				t.Errorf("error %q names the password file's path", err)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("error %q quotes the canary URL's user info", err)
			}
		})
	}
}

const (
	testSaltKeyFile       = "/etc/authz/rule-bundle/salt-plugh" //nolint:gosec // a mount path, not a credential value
	testBundleSA          = "system:serviceaccount:acme-compute:allodium-warehouse"
	testBundleAudience    = "allodium-rule-bundle"
	testKubernetesAPIBase = "https://10.96.0.1:443"
)

func ruleBundleEnv() map[string]string {
	env := baseEnv()
	env["AUTHZ_RULE_BUNDLE_ADDR"] = " :9196 "
	env["AUTHZ_RULE_BUNDLE_CATALOG"] = " lakehouse "
	env["AUTHZ_RULE_BUNDLE_SALT_KEY_FILE"] = testSaltKeyFile
	env["AUTHZ_RULE_BUNDLE_AUDIENCE"] = testBundleAudience
	env["AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"] = " " + testBundleSA + " "
	env["KUBERNETES_SERVICE_HOST"] = "10.96.0.1"
	env["KUBERNETES_SERVICE_PORT"] = "443"
	return env
}

func TestLoadConfigRuleBundle(t *testing.T) {
	t.Run("none set disables it", func(t *testing.T) {
		env := baseEnv()
		env["KUBERNETES_SERVICE_HOST"] = "10.96.0.1"
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.RuleBundle.Enabled() || cfg.RuleBundle != (RuleBundleConfig{}) {
			t.Fatalf("rule bundle = %+v, want zero", cfg.RuleBundle)
		}
	})
	t.Run("all set enable it", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(ruleBundleEnv()))
		if err != nil {
			t.Fatal(err)
		}
		want := RuleBundleConfig{ //nolint:gosec // mount paths, not credential values
			Addr: ":9196", Catalog: "lakehouse", SaltKeyFile: testSaltKeyFile,
			Audience: testBundleAudience, ServiceAccount: testBundleSA,
			APIServer:    testKubernetesAPIBase,
			APICAFile:    "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
			APITokenFile: "/var/run/secrets/kubernetes.io/serviceaccount/token",
		}
		if cfg.RuleBundle != want || !cfg.RuleBundle.Enabled() {
			t.Fatalf("rule bundle = %+v, want %+v", cfg.RuleBundle, want)
		}
	})
	t.Run("beside the rules API", func(t *testing.T) {
		env := rulesEnv()
		for k, v := range ruleBundleEnv() {
			env[k] = v
		}
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil || !cfg.RuleBundle.Enabled() || !cfg.Rules.Enabled() {
			t.Fatalf("rule bundle = %+v, rules = %+v, %v", cfg.RuleBundle, cfg.Rules, err)
		}
	})
	t.Run("an IPv6 API server", func(t *testing.T) {
		env := ruleBundleEnv()
		env["KUBERNETES_SERVICE_HOST"] = "fd00:10:96::1"
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil || cfg.RuleBundle.APIServer != "https://[fd00:10:96::1]:443" {
			t.Fatalf("API server = %q, %v", cfg.RuleBundle.APIServer, err)
		}
	})
}

func TestLoadConfigRuleBundleErrors(t *testing.T) {
	tests := []struct {
		name string
		edit func(env map[string]string)
		want []string
	}{
		{
			name: "only the address",
			edit: func(env map[string]string) {
				for _, k := range []string{"AUTHZ_RULE_BUNDLE_CATALOG", "AUTHZ_RULE_BUNDLE_SALT_KEY_FILE", "AUTHZ_RULE_BUNDLE_AUDIENCE", "AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"} {
					delete(env, k)
				}
			},
			want: []string{"the rule bundle needs AUTHZ_RULE_BUNDLE_ADDR, AUTHZ_RULE_BUNDLE_CATALOG, AUTHZ_RULE_BUNDLE_SALT_KEY_FILE, " +
				"AUTHZ_RULE_BUNDLE_AUDIENCE, AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT together; missing AUTHZ_RULE_BUNDLE_CATALOG, " +
				"AUTHZ_RULE_BUNDLE_SALT_KEY_FILE, AUTHZ_RULE_BUNDLE_AUDIENCE, AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"},
		},
		{
			name: "no salt key file",
			edit: func(env map[string]string) { delete(env, "AUTHZ_RULE_BUNDLE_SALT_KEY_FILE") },
			want: []string{"missing AUTHZ_RULE_BUNDLE_SALT_KEY_FILE"},
		},
		{
			name: "no audience",
			edit: func(env map[string]string) { delete(env, "AUTHZ_RULE_BUNDLE_AUDIENCE") },
			want: []string{"missing AUTHZ_RULE_BUNDLE_AUDIENCE"},
		},
		{
			name: "no service account",
			edit: func(env map[string]string) { delete(env, "AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT") },
			want: []string{"missing AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"},
		},
		{
			name: "a blank catalog",
			edit: func(env map[string]string) { env["AUTHZ_RULE_BUNDLE_CATALOG"] = "  " },
			want: []string{"missing AUTHZ_RULE_BUNDLE_CATALOG"},
		},
		{
			name: "a catalog with a control character",
			edit: func(env map[string]string) { env["AUTHZ_RULE_BUNDLE_CATALOG"] = "lake\x1fhouse" },
			want: []string{"AUTHZ_RULE_BUNDLE_CATALOG must be a catalog name without control characters"},
		},
		{
			name: "an audience with a control character",
			edit: func(env map[string]string) { env["AUTHZ_RULE_BUNDLE_AUDIENCE"] = "allodium\x00rule-bundle" },
			want: []string{"AUTHZ_RULE_BUNDLE_AUDIENCE must be an audience without control characters"},
		},
		{
			name: "an address without a port",
			edit: func(env map[string]string) { env["AUTHZ_RULE_BUNDLE_ADDR"] = "gateway-rules" },
			want: []string{`AUTHZ_RULE_BUNDLE_ADDR: "gateway-rules" is not host:port`},
		},
		{
			name: "the bare ServiceAccount name",
			edit: func(env map[string]string) { env["AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"] = "allodium-warehouse" },
			want: []string{`AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT: "allodium-warehouse" is not system:serviceaccount:<namespace>:<name>`},
		},
		{
			name: "no namespace",
			edit: func(env map[string]string) {
				env["AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"] = "system:serviceaccount::allodium-warehouse"
			},
			want: []string{"AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"},
		},
		{
			name: "an upper-case namespace",
			edit: func(env map[string]string) {
				env["AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"] = "system:serviceaccount:Acme:allodium-warehouse"
			},
			want: []string{"AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"},
		},
		{
			name: "a namespace past 63 characters",
			edit: func(env map[string]string) {
				env["AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"] = "system:serviceaccount:" + strings.Repeat("a", 64) + ":allodium-warehouse"
			},
			want: []string{"AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"},
		},
		{
			name: "a name past 253 characters",
			edit: func(env map[string]string) {
				env["AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"] = "system:serviceaccount:acme:" + strings.Repeat("a", 254)
			},
			want: []string{"AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"},
		},
		{
			name: "a user, not a ServiceAccount",
			edit: func(env map[string]string) { env["AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"] = "system:node:worker-1" },
			want: []string{"AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"},
		},
		{
			name: "a fourth part",
			edit: func(env map[string]string) { env["AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"] = testBundleSA + ":extra" },
			want: []string{"AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"},
		},
		{
			name: "outside a pod",
			edit: func(env map[string]string) {
				delete(env, "KUBERNETES_SERVICE_HOST")
				delete(env, "KUBERNETES_SERVICE_PORT")
			},
			want: []string{"needs KUBERNETES_SERVICE_HOST, KUBERNETES_SERVICE_PORT, which every pod has; missing KUBERNETES_SERVICE_HOST, KUBERNETES_SERVICE_PORT"},
		},
		{
			name: "a bad API server port",
			edit: func(env map[string]string) { env["KUBERNETES_SERVICE_PORT"] = "https" },
			want: []string{`KUBERNETES_SERVICE_PORT: "https" is not a TCP port`},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := ruleBundleEnv()
			tc.edit(env)
			_, err := LoadConfig(getenvFrom(env))
			if err == nil {
				t.Fatal("LoadConfig succeeded")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "salt-plugh") {
				t.Errorf("error %q names the salt key file's path", err)
			}
		})
	}
}

// The ServiceAccount names Kubernetes accepts are accepted.
func TestValidateServiceAccount(t *testing.T) {
	for _, sa := range []string{
		testBundleSA,
		"system:serviceaccount:a:b",
		"system:serviceaccount:ns-1:sa.with.dots",
		"system:serviceaccount:" + strings.Repeat("a", 63) + ":" + strings.Repeat("b", 253),
	} {
		if err := validateServiceAccount(sa); err != nil {
			t.Errorf("%q: %v", sa, err)
		}
	}
}

const testRetiredKeyDir = "/var/run/allodium/retired-spark-key-quux"

// retiredKeyEnv is baseEnv with Spark off and the retired key group set,
// as the chart renders it once Spark is switched off with its key still
// given.
func retiredKeyEnv() map[string]string {
	env := baseEnv()
	env["AUTHZ_SPARK_ENABLED"] = "false"
	env["AUTHZ_RETIRED_SPARK_KEY_DIR"] = testRetiredKeyDir
	env["AUTHZ_OBJECT_STORE_ENDPOINT"] = "https://minio.acme-storage.svc:9000"
	env["AUTHZ_OBJECT_STORE_REGION"] = "us-east-1"
	env["AUTHZ_OBJECT_STORE_BUCKET"] = "acme-lakehouse"
	return env
}

func TestLoadConfigSpark(t *testing.T) {
	withRetiredKey := func(edit func(env map[string]string)) func(env map[string]string) {
		return func(env map[string]string) {
			maps.Copy(env, retiredKeyEnv())
			edit(env)
		}
	}
	tests := []struct {
		name string
		edit func(env map[string]string)
		want SparkConfig
	}{
		{
			name: "unset counts as on, so rules are refused",
			edit: func(map[string]string) {},
			want: SparkConfig{Enabled: true, Principal: "spark"},
		},
		{
			name: "on",
			edit: func(env map[string]string) { env["AUTHZ_SPARK_ENABLED"] = "true" },
			want: SparkConfig{Enabled: true, Principal: "spark"},
		},
		{
			name: "off, without a retired key",
			edit: func(env map[string]string) { env["AUTHZ_SPARK_ENABLED"] = " false " },
			want: SparkConfig{Enabled: false, Principal: "spark"},
		},
		{
			name: "another principal",
			edit: func(env map[string]string) {
				env["AUTHZ_SPARK_ENABLED"] = "false"
				env["AUTHZ_SPARK_PRINCIPAL"] = "acme-spark_2.writer"
			},
			want: SparkConfig{Enabled: false, Principal: "acme-spark_2.writer"},
		},
		{
			name: "off, with a retired key",
			edit: withRetiredKey(func(map[string]string) {}),
			want: SparkConfig{Principal: "spark", RetiredKey: &sparkgate.RetiredKey{
				Dir: testRetiredKeyDir, Endpoint: "https://minio.acme-storage.svc:9000", Region: "us-east-1", Bucket: "acme-lakehouse",
			}},
		},
		{
			name: "an IP endpoint without a port, with a trailing slash",
			edit: withRetiredKey(func(env map[string]string) { env["AUTHZ_OBJECT_STORE_ENDPOINT"] = "http://[fd00::9]/" }),
			want: SparkConfig{Principal: "spark", RetiredKey: &sparkgate.RetiredKey{
				Dir: testRetiredKeyDir, Endpoint: "http://[fd00::9]/", Region: "us-east-1", Bucket: "acme-lakehouse",
			}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := baseEnv()
			tc.edit(env)
			cfg, err := LoadConfig(getenvFrom(env))
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if !reflect.DeepEqual(cfg.Spark, tc.want) {
				t.Fatalf("spark = %+v (key %+v), want %+v (key %+v)", cfg.Spark, cfg.Spark.RetiredKey, tc.want, tc.want.RetiredKey)
			}
		})
	}
}

func TestLoadConfigSparkErrors(t *testing.T) {
	tests := []struct {
		name string
		edit func(env map[string]string)
		want []string
	}{
		{
			name: "a value that is neither true nor false",
			edit: func(env map[string]string) { env["AUTHZ_SPARK_ENABLED"] = "False" },
			want: []string{`AUTHZ_SPARK_ENABLED: "False" must be "true" or "false"`},
		},
		{
			name: "a number",
			edit: func(env map[string]string) { env["AUTHZ_SPARK_ENABLED"] = "0" },
			want: []string{"AUTHZ_SPARK_ENABLED:"},
		},
		{
			name: "a principal with a slash",
			edit: func(env map[string]string) { env["AUTHZ_SPARK_PRINCIPAL"] = "spark/../root" },
			want: []string{`AUTHZ_SPARK_PRINCIPAL: "spark/../root" must be 1-64 characters`},
		},
		{
			name: "a principal starting with a dot",
			edit: func(env map[string]string) { env["AUTHZ_SPARK_PRINCIPAL"] = ".spark" },
			want: []string{"AUTHZ_SPARK_PRINCIPAL:"},
		},
		{
			name: "a principal too long",
			edit: func(env map[string]string) { env["AUTHZ_SPARK_PRINCIPAL"] = strings.Repeat("s", 65) },
			want: []string{"AUTHZ_SPARK_PRINCIPAL:"},
		},
		{
			name: "only the key directory",
			edit: func(env map[string]string) {
				delete(env, "AUTHZ_OBJECT_STORE_ENDPOINT")
				delete(env, "AUTHZ_OBJECT_STORE_REGION")
				delete(env, "AUTHZ_OBJECT_STORE_BUCKET")
			},
			want: []string{"the retired Spark key check needs AUTHZ_RETIRED_SPARK_KEY_DIR, AUTHZ_OBJECT_STORE_ENDPOINT, " +
				"AUTHZ_OBJECT_STORE_REGION, AUTHZ_OBJECT_STORE_BUCKET together; missing AUTHZ_OBJECT_STORE_ENDPOINT, " +
				"AUTHZ_OBJECT_STORE_REGION, AUTHZ_OBJECT_STORE_BUCKET"},
		},
		{
			name: "the object store without the key directory",
			edit: func(env map[string]string) { delete(env, "AUTHZ_RETIRED_SPARK_KEY_DIR") },
			want: []string{"missing AUTHZ_RETIRED_SPARK_KEY_DIR"},
		},
		{
			name: "a retired key with Spark on",
			edit: func(env map[string]string) { env["AUTHZ_SPARK_ENABLED"] = "true" },
			want: []string{`the retired Spark key (AUTHZ_RETIRED_SPARK_KEY_DIR) is only used with Spark off (AUTHZ_SPARK_ENABLED="false")`},
		},
		{
			name: "a retired key with Spark unset, which counts as on",
			edit: func(env map[string]string) { delete(env, "AUTHZ_SPARK_ENABLED") },
			want: []string{"is only used with Spark off"},
		},
		{
			name: "a relative key directory",
			edit: func(env map[string]string) { env["AUTHZ_RETIRED_SPARK_KEY_DIR"] = "retired-spark-key-quux" },
			want: []string{"AUTHZ_RETIRED_SPARK_KEY_DIR must be an absolute path"},
		},
		{
			name: "an endpoint with a path",
			edit: func(env map[string]string) {
				env["AUTHZ_OBJECT_STORE_ENDPOINT"] = "https://minio.acme-storage.svc:9000/acme-lakehouse"
			},
			want: []string{"AUTHZ_OBJECT_STORE_ENDPOINT must be http(s)://host[:port] with no path"},
		},
		{
			name: "an endpoint with user info",
			edit: func(env map[string]string) {
				env["AUTHZ_OBJECT_STORE_ENDPOINT"] = "https://AKIAXYZZY:hunter2@minio.acme-storage.svc"
			},
			want: []string{"AUTHZ_OBJECT_STORE_ENDPOINT must be"},
		},
		{
			name: "an endpoint with a query",
			edit: func(env map[string]string) { env["AUTHZ_OBJECT_STORE_ENDPOINT"] = "https://minio.acme-storage.svc?x=1" },
			want: []string{"AUTHZ_OBJECT_STORE_ENDPOINT must be"},
		},
		{
			name: "an endpoint of another scheme",
			edit: func(env map[string]string) { env["AUTHZ_OBJECT_STORE_ENDPOINT"] = "s3://minio.acme-storage.svc" },
			want: []string{"AUTHZ_OBJECT_STORE_ENDPOINT must be"},
		},
		{
			name: "a region with a slash",
			edit: func(env map[string]string) { env["AUTHZ_OBJECT_STORE_REGION"] = "us-east-1/s3" },
			want: []string{`AUTHZ_OBJECT_STORE_REGION: "us-east-1/s3" must be`},
		},
		{
			name: "a bucket as a URL",
			edit: func(env map[string]string) { env["AUTHZ_OBJECT_STORE_BUCKET"] = "s3://acme-lakehouse" },
			want: []string{`AUTHZ_OBJECT_STORE_BUCKET: "s3://acme-lakehouse" is not an S3 bucket name`},
		},
		{
			name: "a bucket in upper case",
			edit: func(env map[string]string) { env["AUTHZ_OBJECT_STORE_BUCKET"] = "Acme-Lakehouse" },
			want: []string{"AUTHZ_OBJECT_STORE_BUCKET:"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := retiredKeyEnv()
			tc.edit(env)
			_, err := LoadConfig(getenvFrom(env))
			if err == nil {
				t.Fatal("LoadConfig succeeded")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
			for _, leak := range []string{"retired-spark-key-quux", "hunter2", "AKIAXYZZY"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error %q carries %q", err, leak)
				}
			}
		})
	}
}

const (
	testMachineKeyFile       = "/etc/authz/machine-key/key-frobozz.pem"                                            //nolint:gosec // a mount path, not a credential value
	testMachineTokenEndpoint = "http://keycloak.acme-dataplane.svc:8080/realms/acme/protocol/openid-connect/token" //nolint:gosec // an endpoint URL, not a credential value
)

// machineEnv is baseEnv with machine access fully configured, as the chart
// renders it, inside a pod.
func machineEnv() map[string]string {
	env := baseEnv()
	env["AUTHZ_MACHINE_WAREHOUSE_DOMAIN"] = " warehouses.acme.example.com "
	env["AUTHZ_MACHINE_KEY_FILE"] = testMachineKeyFile
	env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = testMachineTokenEndpoint
	env["AUTHZ_CLUSTER_SPEC_NAMESPACE"] = "acme-compute"
	env["AUTHZ_CLUSTER_SPEC_NAME"] = "allodium"
	env["KUBERNETES_SERVICE_HOST"] = "10.96.0.1"
	env["KUBERNETES_SERVICE_PORT"] = "443"
	return env
}

func TestLoadConfigMachine(t *testing.T) {
	t.Run("none set disables it", func(t *testing.T) {
		env := baseEnv()
		env["KUBERNETES_SERVICE_HOST"] = "10.96.0.1"
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Machine.Enabled() || cfg.Machine != (MachineConfig{}) {
			t.Fatalf("machine = %+v, want zero", cfg.Machine)
		}
	})
	t.Run("all set enable it", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(machineEnv()))
		if err != nil {
			t.Fatal(err)
		}
		want := MachineConfig{ //nolint:gosec // a mount path and an endpoint, not credential values
			WarehouseDomain:      "warehouses.acme.example.com",
			KeyFile:              testMachineKeyFile,
			TokenEndpoint:        testMachineTokenEndpoint,
			ClusterSpecNamespace: "acme-compute",
			ClusterSpecName:      "allodium",
			APIServer:            testKubernetesAPIBase,
			APICAFile:            "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
			APITokenFile:         "/var/run/secrets/kubernetes.io/serviceaccount/token",
		}
		if cfg.Machine != want || !cfg.Machine.Enabled() {
			t.Fatalf("machine = %+v, want %+v", cfg.Machine, want)
		}
	})
	t.Run("beside the rule bundle, on the same API server", func(t *testing.T) {
		env := ruleBundleEnv()
		maps.Copy(env, machineEnv())
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil || !cfg.Machine.Enabled() || !cfg.RuleBundle.Enabled() || cfg.Machine.APIServer != cfg.RuleBundle.APIServer {
			t.Fatalf("machine = %+v, rule bundle = %+v, %v", cfg.Machine, cfg.RuleBundle, err)
		}
	})
	t.Run("the CA file is used for the token endpoint with static keys", func(t *testing.T) {
		env := machineEnv()
		env["AUTHZ_JWKS_CA_FILE"] = "/etc/authz/ca/ca.crt"
		cfg, err := LoadConfig(getenvFrom(env))
		if err != nil || cfg.JWKSCAFile != "/etc/authz/ca/ca.crt" {
			t.Fatalf("ca = %q, %v", cfg.JWKSCAFile, err)
		}
	})
	t.Run("an https token endpoint and a dotted name", func(t *testing.T) {
		env := machineEnv()
		env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = "https://idp.acme.example.com/realms/acme/protocol/openid-connect/token"
		env["AUTHZ_CLUSTER_SPEC_NAME"] = "allodium.v1"
		if _, err := LoadConfig(getenvFrom(env)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestLoadConfigMachineErrors(t *testing.T) {
	tests := []struct {
		name string
		edit func(env map[string]string)
		want []string
	}{
		{
			name: "only the domain",
			edit: func(env map[string]string) {
				for _, k := range machineVars[1:] {
					delete(env, k)
				}
			},
			want: []string{"machine access needs AUTHZ_MACHINE_WAREHOUSE_DOMAIN, AUTHZ_MACHINE_KEY_FILE, AUTHZ_MACHINE_TOKEN_ENDPOINT, " +
				"AUTHZ_CLUSTER_SPEC_NAMESPACE, AUTHZ_CLUSTER_SPEC_NAME together; missing AUTHZ_MACHINE_KEY_FILE, " +
				"AUTHZ_MACHINE_TOKEN_ENDPOINT, AUTHZ_CLUSTER_SPEC_NAMESPACE, AUTHZ_CLUSTER_SPEC_NAME"},
		},
		{name: "no key file", edit: func(env map[string]string) { delete(env, "AUTHZ_MACHINE_KEY_FILE") }, want: []string{"missing AUTHZ_MACHINE_KEY_FILE"}},
		{name: "a blank token endpoint", edit: func(env map[string]string) { env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = " " }, want: []string{"missing AUTHZ_MACHINE_TOKEN_ENDPOINT"}},
		{name: "no namespace", edit: func(env map[string]string) { delete(env, "AUTHZ_CLUSTER_SPEC_NAMESPACE") }, want: []string{"missing AUTHZ_CLUSTER_SPEC_NAMESPACE"}},
		{name: "no name", edit: func(env map[string]string) { delete(env, "AUTHZ_CLUSTER_SPEC_NAME") }, want: []string{"missing AUTHZ_CLUSTER_SPEC_NAME"}},
		{
			name: "a domain with a port",
			edit: func(env map[string]string) { env["AUTHZ_MACHINE_WAREHOUSE_DOMAIN"] = "warehouses.acme.example.com:443" },
			want: []string{"AUTHZ_MACHINE_WAREHOUSE_DOMAIN:", "lower-case DNS name without a port"},
		},
		{
			name: "an upper-case domain",
			edit: func(env map[string]string) { env["AUTHZ_MACHINE_WAREHOUSE_DOMAIN"] = "Warehouses.acme.example.com" },
			want: []string{"AUTHZ_MACHINE_WAREHOUSE_DOMAIN:"},
		},
		{
			name: "a URL for a domain",
			edit: func(env map[string]string) {
				env["AUTHZ_MACHINE_WAREHOUSE_DOMAIN"] = "https://warehouses.acme.example.com"
			},
			want: []string{"AUTHZ_MACHINE_WAREHOUSE_DOMAIN:"},
		},
		{
			name: "a token endpoint without a scheme",
			edit: func(env map[string]string) { env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = "keycloak/realms/acme/token" },
			want: []string{"AUTHZ_MACHINE_TOKEN_ENDPOINT: must be an absolute http:// or https:// URL with a host"},
		},
		{
			name: "a token endpoint on another scheme",
			edit: func(env map[string]string) { env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = "ftp://keycloak/token" },
			want: []string{"AUTHZ_MACHINE_TOKEN_ENDPOINT: must be an absolute"},
		},
		{
			name: "a token endpoint with user info",
			edit: func(env map[string]string) { env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = "https://gw:secret@keycloak/token" },
			want: []string{"AUTHZ_MACHINE_TOKEN_ENDPOINT: must not carry user info"},
		},
		{
			name: "a token endpoint with a query",
			edit: func(env map[string]string) {
				env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = testMachineTokenEndpoint + "?secret=1"
			},
			want: []string{"AUTHZ_MACHINE_TOKEN_ENDPOINT: must not carry a query or a fragment"},
		},
		{
			name: "a token endpoint with an empty query",
			edit: func(env map[string]string) { env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = testMachineTokenEndpoint + "?" },
			want: []string{"AUTHZ_MACHINE_TOKEN_ENDPOINT: must not carry a query or a fragment"},
		},
		{
			name: "a token endpoint with a fragment",
			edit: func(env map[string]string) {
				env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = testMachineTokenEndpoint + "#secret"
			},
			want: []string{"AUTHZ_MACHINE_TOKEN_ENDPOINT: must not carry a query or a fragment"},
		},
		{
			name: "a token endpoint that does not parse",
			edit: func(env map[string]string) { env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = "https://gw:secret@keycloak/%zz" },
			want: []string{"AUTHZ_MACHINE_TOKEN_ENDPOINT: must be an absolute"},
		},
		{
			name: "an upper-case namespace",
			edit: func(env map[string]string) { env["AUTHZ_CLUSTER_SPEC_NAMESPACE"] = "Acme" },
			want: []string{`AUTHZ_CLUSTER_SPEC_NAMESPACE: "Acme" is not a Kubernetes namespace name`},
		},
		{
			name: "a dotted namespace",
			edit: func(env map[string]string) { env["AUTHZ_CLUSTER_SPEC_NAMESPACE"] = "acme.compute" },
			want: []string{"AUTHZ_CLUSTER_SPEC_NAMESPACE:"},
		},
		{
			name: "a namespace past 63 characters",
			edit: func(env map[string]string) { env["AUTHZ_CLUSTER_SPEC_NAMESPACE"] = strings.Repeat("a", 64) },
			want: []string{"AUTHZ_CLUSTER_SPEC_NAMESPACE:"},
		},
		{
			name: "a name with a slash",
			edit: func(env map[string]string) { env["AUTHZ_CLUSTER_SPEC_NAME"] = "allodium/status" },
			want: []string{`AUTHZ_CLUSTER_SPEC_NAME: "allodium/status" is not a Kubernetes object name`},
		},
		{
			name: "a name past 253 characters",
			edit: func(env map[string]string) { env["AUTHZ_CLUSTER_SPEC_NAME"] = strings.Repeat("a", 254) },
			want: []string{"AUTHZ_CLUSTER_SPEC_NAME:"},
		},
		{
			name: "outside a pod",
			edit: func(env map[string]string) {
				delete(env, "KUBERNETES_SERVICE_HOST")
				delete(env, "KUBERNETES_SERVICE_PORT")
			},
			want: []string{"machine access watches the ClusterSpec's service accounts with the Kubernetes API, and needs " +
				"KUBERNETES_SERVICE_HOST, KUBERNETES_SERVICE_PORT, which every pod has; missing KUBERNETES_SERVICE_HOST, KUBERNETES_SERVICE_PORT"},
		},
		{
			name: "every problem at once",
			edit: func(env map[string]string) {
				env["AUTHZ_MACHINE_WAREHOUSE_DOMAIN"] = "-bad-"
				env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = "keycloak"
				env["AUTHZ_CLUSTER_SPEC_NAMESPACE"] = "_"
				env["AUTHZ_CLUSTER_SPEC_NAME"] = "_"
				delete(env, "AUTHZ_ISSUER")
			},
			want: []string{
				"AUTHZ_MACHINE_WAREHOUSE_DOMAIN:", "AUTHZ_MACHINE_TOKEN_ENDPOINT:", "AUTHZ_CLUSTER_SPEC_NAMESPACE:",
				"AUTHZ_CLUSTER_SPEC_NAME:", "AUTHZ_ISSUER is required",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := machineEnv()
			tc.edit(env)
			_, err := LoadConfig(getenvFrom(env))
			if err == nil {
				t.Fatal("LoadConfig succeeded")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "frobozz") {
				t.Errorf("error %q quotes the token endpoint or names the key file's path", err)
			}
		})
	}
}

// The names Kubernetes accepts for a namespace and a ClusterSpec are
// accepted.
func TestLoadConfigMachineAcceptsKubernetesNames(t *testing.T) {
	for _, tc := range []struct{ namespace, name string }{
		{"a", "b"},
		{"ns-1", "spec.with.dots"},
		{strings.Repeat("a", 63), strings.Repeat("b", 253)},
	} {
		env := machineEnv()
		env["AUTHZ_CLUSTER_SPEC_NAMESPACE"], env["AUTHZ_CLUSTER_SPEC_NAME"] = tc.namespace, tc.name
		if _, err := LoadConfig(getenvFrom(env)); err != nil {
			t.Errorf("%q/%q: %v", tc.namespace, tc.name, err)
		}
	}
}
