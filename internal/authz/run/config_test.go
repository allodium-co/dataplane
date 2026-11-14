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
