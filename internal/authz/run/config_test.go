package run

import (
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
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
			want: []string{"AUTHZ_JWKS_CA_FILE is only used with AUTHZ_JWKS_URI or AUTHZ_KERNEL_TOKEN_ENDPOINT"},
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

const testRulesPasswordFile = "/etc/authz/rules-db/password-xyzzy" //nolint:gosec // a mount path, not a credential value

func rulesEnv() map[string]string {
	env := identitySyncEnv()
	env["AUTHZ_RULES_DB_HOST"] = " postgres.acme-dataplane.svc "
	env["AUTHZ_RULES_DB_PASSWORD_FILE"] = testRulesPasswordFile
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
		}}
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
		})
	}
}

const testBundleTokenFile = "/etc/authz/rule-bundle/token-plugh" //nolint:gosec // a mount path, not a credential value

func ruleBundleEnv() map[string]string {
	env := baseEnv()
	env["AUTHZ_RULE_BUNDLE_ADDR"] = " :9196 "
	env["AUTHZ_RULE_BUNDLE_TOKEN_FILE"] = testBundleTokenFile
	env["AUTHZ_RULE_BUNDLE_CATALOG"] = " lakehouse "
	return env
}

func TestLoadConfigRuleBundle(t *testing.T) {
	t.Run("none set disables it", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(baseEnv()))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.RuleBundle.Enabled() || cfg.RuleBundle != (RuleBundleConfig{}) {
			t.Fatalf("rule bundle = %+v, want zero", cfg.RuleBundle)
		}
	})
	t.Run("all set enable it, without the rules API", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(ruleBundleEnv()))
		if err != nil {
			t.Fatal(err)
		}
		want := RuleBundleConfig{Addr: ":9196", TokenFile: testBundleTokenFile, Catalog: "lakehouse"}
		if cfg.RuleBundle != want || !cfg.RuleBundle.Enabled() || cfg.Rules.Enabled() {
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
				delete(env, "AUTHZ_RULE_BUNDLE_TOKEN_FILE")
				delete(env, "AUTHZ_RULE_BUNDLE_CATALOG")
			},
			want: []string{"the rule bundle needs AUTHZ_RULE_BUNDLE_ADDR, AUTHZ_RULE_BUNDLE_TOKEN_FILE, AUTHZ_RULE_BUNDLE_CATALOG together; missing AUTHZ_RULE_BUNDLE_TOKEN_FILE, AUTHZ_RULE_BUNDLE_CATALOG"},
		},
		{
			name: "no token file",
			edit: func(env map[string]string) { delete(env, "AUTHZ_RULE_BUNDLE_TOKEN_FILE") },
			want: []string{"missing AUTHZ_RULE_BUNDLE_TOKEN_FILE"},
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
			name: "an address without a port",
			edit: func(env map[string]string) { env["AUTHZ_RULE_BUNDLE_ADDR"] = "gateway-rules" },
			want: []string{`AUTHZ_RULE_BUNDLE_ADDR: "gateway-rules" is not host:port`},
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
			if strings.Contains(err.Error(), "token-plugh") {
				t.Errorf("error %q names the token file's path", err)
			}
		})
	}
}
