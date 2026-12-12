package issuer_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/allodium-co/dataplane/internal/issuer"
)

func TestClaimExtractorPresetsAndOverrides(t *testing.T) {
	cases := []struct {
		name     string
		cfg      issuer.ClaimExtractorConfig
		payload  string
		wantSub  string
		wantUser string
		wantGrps []string
		wantErr  error
	}{
		{
			name:     "generic reads sub preferred_username and groups while ignoring privilege claims",
			cfg:      issuer.ClaimExtractorConfig{},
			payload:  `{"sub":"kc-1","preferred_username":"alice@acme.test","groups":["eng","analysts"],"allodium_roles":["workspace:admin","catalog:admin"],"realm_access":{"roles":["admin"]},"resource_access":{"account":{"roles":["manage"]}}}`,
			wantSub:  "kc-1",
			wantUser: "alice@acme.test",
			wantGrps: []string{"eng", "analysts"},
		},
		{
			name:     "entra uses oid and preferred_username",
			cfg:      issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetEntra},
			payload:  `{"sub":"pairwise-sub","oid":"entra-oid-9","preferred_username":"bob@contoso.com","groups":["g1"]}`,
			wantSub:  "entra-oid-9",
			wantUser: "bob@contoso.com",
			wantGrps: []string{"g1"},
		},
		{
			name:     "entra falls back to upn when preferred_username absent",
			cfg:      issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetEntra},
			payload:  `{"oid":"entra-oid-10","upn":"carol@contoso.com","groups":"single-group"}`,
			wantSub:  "entra-oid-10",
			wantUser: "carol@contoso.com",
			wantGrps: []string{"single-group"},
		},
		{
			name:     "okta uses sub and falls back to email",
			cfg:      issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetOkta},
			payload:  `{"sub":"okta-1","email":"dave@okta.test","groups":["data"]}`,
			wantSub:  "okta-1",
			wantUser: "dave@okta.test",
			wantGrps: []string{"data"},
		},
		{
			name:     "google uses sub and verified email with matching hd",
			cfg:      issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGoogle, HostedDomain: "corp.test"},
			payload:  `{"sub":"google-1","email":"eve@corp.test","email_verified":true,"hd":"corp.test"}`,
			wantSub:  "google-1",
			wantUser: "eve@corp.test",
		},
		{
			name:    "google refuses personal gmail missing hd",
			cfg:     issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGoogle, HostedDomain: "corp.test"},
			payload: `{"sub":"google-gmail","email":"eve@gmail.com","email_verified":true}`,
			wantErr: issuer.ErrHostedDomainMismatch,
		},
		{
			name:    "google refuses foreign workspace hd",
			cfg:     issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGoogle, HostedDomain: "corp.test"},
			payload: `{"sub":"google-other","email":"eve@other.test","email_verified":true,"hd":"other.test"}`,
			wantErr: issuer.ErrHostedDomainMismatch,
		},
		{
			name:    "google refuses unverified email",
			cfg:     issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGoogle, HostedDomain: "corp.test"},
			payload: `{"sub":"google-2","email":"eve@corp.test","email_verified":false,"hd":"corp.test"}`,
			wantErr: issuer.ErrUnverifiedEmail,
		},
		{
			name:    "google refuses string true email_verified",
			cfg:     issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGoogle, HostedDomain: "corp.test"},
			payload: `{"sub":"google-3","email":"eve@corp.test","email_verified":"true","hd":"corp.test"}`,
			wantErr: issuer.ErrUnverifiedEmail,
		},
		{
			name:     "custom claim overrides replace preset defaults",
			cfg:      issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGeneric, SubjectClaim: "uid", UsernameClaim: "login", GroupsClaim: "teams"},
			payload:  `{"uid":"u-42","login":"frank","teams":["t1"," ","t2"]}`,
			wantSub:  "u-42",
			wantUser: "frank",
			wantGrps: []string{"t1", "t2"},
		},
		{
			name:    "entra overage via hasgroups true fails closed",
			cfg:     issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetEntra},
			payload: `{"oid":"entra-1","preferred_username":"alice@contoso.com","hasgroups":true}`,
			wantErr: issuer.ErrEntraGroupOverage,
		},
		{
			name:    "entra overage via _claim_names.groups fails closed even on generic preset",
			cfg:     issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGeneric},
			payload: `{"sub":"entra-2","preferred_username":"alice@contoso.com","_claim_names":{"groups":"src1"}}`,
			wantErr: issuer.ErrEntraGroupOverage,
		},
		{
			name:    "entra overage via custom groups claim in _claim_names fails closed",
			cfg:     issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetEntra, GroupsClaim: "app_groups"},
			payload: `{"oid":"entra-3","preferred_username":"alice@contoso.com","_claim_names":{"app_groups":"src1"}}`,
			wantErr: issuer.ErrEntraGroupOverage,
		},
		{
			name:    "empty subject fails closed",
			cfg:     issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGeneric},
			payload: `{"sub":"   ","preferred_username":"alice@acme.test"}`,
			wantErr: issuer.ErrEmptySubject,
		},
		{
			name:    "empty username fails closed",
			cfg:     issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGeneric},
			payload: `{"sub":"u1","preferred_username":""}`,
			wantErr: issuer.ErrEmptyUsername,
		},
		{
			name:    "malformed groups claim fails closed",
			cfg:     issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGeneric},
			payload: `{"sub":"u1","preferred_username":"alice","groups":{"nested":true}}`,
			wantErr: issuer.ErrMalformedGroupsClaim,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ext, err := issuer.NewClaimExtractor(tc.cfg)
			if err != nil {
				t.Fatalf("NewClaimExtractor: %v", err)
			}
			got, err := ext.Extract([]byte(tc.payload))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Extract err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Extract unexpected error: %v", err)
			}
			if got.Subject != tc.wantSub || got.PreferredUsername != tc.wantUser || !slices.Equal(got.Groups, tc.wantGrps) {
				t.Fatalf("Extract = %+v, want sub=%q user=%q groups=%v", got, tc.wantSub, tc.wantUser, tc.wantGrps)
			}
		})
	}

	if _, err := issuer.NewClaimExtractor(issuer.ClaimExtractorConfig{Preset: "unknown"}); !errors.Is(err, issuer.ErrInvalidIdPPreset) {
		t.Fatalf("unknown preset err = %v, want ErrInvalidIdPPreset", err)
	}
	if _, err := issuer.NewClaimExtractor(issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGoogle}); !errors.Is(err, issuer.ErrMissingHostedDomain) {
		t.Fatalf("google without hosted_domain err = %v, want ErrMissingHostedDomain", err)
	}
	for _, badHD := range []string{"localhost", "ACME.COM", "-bad.com", "bad-.com", "bad..com", "bad_domain.com"} {
		if _, err := issuer.NewClaimExtractor(issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGoogle, HostedDomain: badHD}); !errors.Is(err, issuer.ErrInvalidHostedDomain) {
			t.Fatalf("hosted_domain %q err = %v, want ErrInvalidHostedDomain", badHD, err)
		}
	}
	ext, err := issuer.NewClaimExtractor(issuer.ClaimExtractorConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ext.Extract([]byte("not-json")); err == nil {
		t.Fatal("expected error for invalid JSON payload")
	}
}
