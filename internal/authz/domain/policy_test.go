package domain

import (
	"strings"
	"testing"
	"time"
)

func TestConfigWithDefaults(t *testing.T) {
	got := Config{}.WithDefaults()
	if strings.Join(got.TokenAlgs, ",") != "RS256,PS256,ES256" || strings.Join(got.ProofAlgs, ",") != "ES256" {
		t.Fatalf("default algs = %v / %v", got.TokenAlgs, got.ProofAlgs)
	}
	if got.ProofMaxAge != 60*time.Second || got.ProofMaxFuture != 60*time.Second || got.Leeway != 10*time.Second {
		t.Fatalf("default durations = %v / %v / %v", got.ProofMaxAge, got.ProofMaxFuture, got.Leeway)
	}
	if got.ProofsPerSubject != 3000 {
		t.Fatalf("default proofs per subject = %d, want 3000", got.ProofsPerSubject)
	}
	if set := (Config{ProofsPerSubject: 7}).WithDefaults(); set.ProofsPerSubject != 7 {
		t.Fatalf("explicit proofs per subject overridden: %d", set.ProofsPerSubject)
	}

	algs := []string{"PS256"}
	set := Config{TokenAlgs: algs, ProofAlgs: []string{"EdDSA"}, ProofMaxAge: time.Second, ProofMaxFuture: 2 * time.Second, Leeway: 3 * time.Second}.WithDefaults()
	if set.TokenAlgs[0] != "PS256" || set.ProofAlgs[0] != "EdDSA" || set.ProofMaxAge != time.Second || set.ProofMaxFuture != 2*time.Second || set.Leeway != 3*time.Second {
		t.Fatalf("explicit values overridden: %+v", set)
	}
	algs[0] = "HS256"
	if set.TokenAlgs[0] != "PS256" {
		t.Fatal("WithDefaults aliases the caller's alg slice")
	}
}

func TestConfigValidate(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(c *Config)
		wantErr string
	}{
		{name: "valid", mutate: func(*Config) {}},
		{name: "origin with port", mutate: func(c *Config) { c.AllowedOrigin = "https://acme.app.allodium.io:8443" }},
		{name: "http origin for local development", mutate: func(c *Config) { c.AllowedOrigin = "http://localhost:3000" }},
		{name: "no issuer", mutate: func(c *Config) { c.Issuer = " " }, wantErr: "issuer is required"},
		{name: "no audience", mutate: func(c *Config) { c.Audience = "" }, wantErr: "audience is required"},
		{name: "no origin", mutate: func(c *Config) { c.AllowedOrigin = "" }, wantErr: "allowed origin is required"},
		{name: "origin with path", mutate: func(c *Config) { c.AllowedOrigin = testOrigin + "/" }, wantErr: "allowed origin"},
		{name: "origin with query", mutate: func(c *Config) { c.AllowedOrigin = testOrigin + "?a=b" }, wantErr: "allowed origin"},
		{name: "origin upper case", mutate: func(c *Config) { c.AllowedOrigin = "https://ACME.app.allodium.io" }, wantErr: "allowed origin"},
		{name: "origin without scheme", mutate: func(c *Config) { c.AllowedOrigin = "acme.app.allodium.io" }, wantErr: "allowed origin"},
		{name: "origin other scheme", mutate: func(c *Config) { c.AllowedOrigin = "ftp://acme.app.allodium.io" }, wantErr: "allowed origin"},
		{name: "origin unparseable", mutate: func(c *Config) { c.AllowedOrigin = "https://acme\x7f.io" }, wantErr: "allowed origin"},
		{name: "origin with userinfo", mutate: func(c *Config) { c.AllowedOrigin = "https://u@acme.app.allodium.io" }, wantErr: "allowed origin"},
		{name: "origin with a CSP separator", mutate: func(c *Config) { c.AllowedOrigin = "https://acme.io;script-src" }, wantErr: "allowed origin"},
		{name: "origin with a quote", mutate: func(c *Config) { c.AllowedOrigin = "https://acme.io'unsafe-inline'" }, wantErr: "allowed origin"},
		{name: "no token algs", mutate: func(c *Config) { c.TokenAlgs = nil }, wantErr: "token algorithms are required"},
		{name: "token alg none", mutate: func(c *Config) { c.TokenAlgs = []string{"RS256", "none"} }, wantErr: `token algorithm "none"`},
		{name: "token alg HS256", mutate: func(c *Config) { c.TokenAlgs = []string{"HS256"} }, wantErr: `token algorithm "HS256"`},
		{name: "proof alg HS512", mutate: func(c *Config) { c.ProofAlgs = []string{"HS512"} }, wantErr: `proof algorithm "HS512"`},
		{name: "proof alg unknown", mutate: func(c *Config) { c.ProofAlgs = []string{"ES257"} }, wantErr: `proof algorithm "ES257"`},
		{name: "negative max age", mutate: func(c *Config) { c.ProofMaxAge = -time.Second }, wantErr: "must not be negative"},
		{name: "negative leeway", mutate: func(c *Config) { c.Leeway = -time.Second }, wantErr: "must not be negative"},
		{name: "one proof per subject", mutate: func(c *Config) { c.ProofsPerSubject = 1 }},
		{name: "no proofs per subject", mutate: func(c *Config) { c.ProofsPerSubject = 0 }, wantErr: "proofs per subject must be at least 1"},
		{name: "negative proofs per subject", mutate: func(c *Config) { c.ProofsPerSubject = -5 }, wantErr: "proofs per subject must be at least 1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestReplayTTL(t *testing.T) {
	cfg := Config{ProofMaxAge: 30 * time.Second, ProofMaxFuture: 5 * time.Second}
	if got := ReplayTTL(cfg); got != 35*time.Second {
		t.Fatalf("ReplayTTL = %v", got)
	}
}
