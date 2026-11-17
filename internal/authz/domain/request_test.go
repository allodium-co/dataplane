package domain

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestPrecheck(t *testing.T) {
	cases := []struct {
		name string
		req  func(r *Request)
		want Reason
	}{
		{name: "valid", req: func(*Request) {}},
		{name: "no origin is allowed", req: func(r *Request) { r.Origin = "" }},
		{name: "scheme is case-insensitive", req: func(r *Request) { r.Authorization = "dpop tok.en.sig" }},
		{name: "wrong origin", req: func(r *Request) { r.Origin = "https://evil.example.com" }, want: ReasonOriginMismatch},
		{name: "origin with trailing slash", req: func(r *Request) { r.Origin = testOrigin + "/" }, want: ReasonOriginMismatch},
		{name: "null origin", req: func(r *Request) { r.Origin = "null" }, want: ReasonOriginMismatch},
		{name: "no authorization", req: func(r *Request) { r.Authorization = "" }, want: ReasonMissingToken},
		{name: "bearer scheme", req: func(r *Request) { r.Authorization = "Bearer tok.en.sig" }, want: ReasonBadAuthScheme},
		{name: "basic scheme", req: func(r *Request) { r.Authorization = "Basic dXNlcjpwdw==" }, want: ReasonBadAuthScheme},
		{name: "leading space", req: func(r *Request) { r.Authorization = " DPoP tok.en.sig" }, want: ReasonBadAuthScheme},
		{name: "tab separator", req: func(r *Request) { r.Authorization = "DPoP\ttok.en.sig" }, want: ReasonBadAuthScheme},
		{name: "scheme only", req: func(r *Request) { r.Authorization = "DPoP" }, want: ReasonTokenMalformed},
		{name: "empty token", req: func(r *Request) { r.Authorization = "DPoP " }, want: ReasonTokenMalformed},
		{name: "two spaces", req: func(r *Request) { r.Authorization = "DPoP  tok.en.sig" }, want: ReasonTokenMalformed},
		{name: "trailing space", req: func(r *Request) { r.Authorization = "DPoP tok.en.sig " }, want: ReasonTokenMalformed},
		{name: "two authorization headers", req: func(r *Request) { r.Authorization = "DPoP a.b.c,DPoP d.e.f" }, want: ReasonTokenMalformed},
		{name: "token too large", req: func(r *Request) { r.Authorization = "DPoP " + strings.Repeat("a", maxTokenBytes+1) }, want: ReasonTokenMalformed},
		{name: "missing DPoP", req: func(r *Request) { r.DPoP = "" }, want: ReasonProofMissing},
		{name: "two DPoP values", req: func(r *Request) { r.DPoP = "a.b.c,d.e.f" }, want: ReasonProofMalformed},
		{name: "proof too large", req: func(r *Request) { r.DPoP = strings.Repeat("a", maxProofBytes+1) }, want: ReasonProofMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := testRequest("tok.en.sig", "pro.of.sig")
			tc.req(&req)
			creds, err := Precheck(req, testConfig())
			wantReason(t, err, tc.want)
			if tc.want == "" && (creds.Token != "tok.en.sig" || creds.Proof != "pro.of.sig") {
				t.Fatalf("unexpected credentials %+v", creds)
			}
		})
	}
}

func TestDeny(t *testing.T) {
	cfg := testConfig()
	cases := []struct {
		reason    Reason
		status    int
		challenge string
	}{
		{reason: ReasonOriginMismatch, status: 403},
		{reason: ReasonKeySourceUnavailable, status: 503},
		{reason: ReasonReplayStoreUnavailable, status: 503},
		{reason: ReasonMissingToken, status: 401, challenge: `DPoP algs="ES256"`},
		{reason: ReasonBadAuthScheme, status: 401, challenge: `DPoP algs="ES256", error="invalid_token"`},
		{reason: ReasonTokenExpired, status: 401, challenge: `DPoP algs="ES256", error="invalid_token"`},
		{reason: ReasonTokenType, status: 401, challenge: `DPoP algs="ES256", error="invalid_token"`},
		{reason: ReasonTokenUnbound, status: 401, challenge: `DPoP algs="ES256", error="invalid_token"`},
		{reason: ReasonProofHTU, status: 401, challenge: `DPoP algs="ES256", error="invalid_dpop_proof"`},
		{reason: ReasonProofReplayed, status: 401, challenge: `DPoP algs="ES256", error="invalid_dpop_proof"`},
	}
	for _, tc := range cases {
		t.Run(string(tc.reason), func(t *testing.T) {
			d := Deny(tc.reason, cfg)
			if d.Allow || d.Status != tc.status || d.Reason != tc.reason || d.WWWAuthenticate != tc.challenge {
				t.Fatalf("unexpected decision %+v", d)
			}
			if d.SetHeaders != nil || d.RemoveHeaders != nil || d.Subject != "" {
				t.Fatalf("deny must not rewrite headers: %+v", d)
			}
		})
	}
}

func TestDenyAdvertisesEveryProofAlg(t *testing.T) {
	cfg := testConfig()
	cfg.ProofAlgs = []string{"ES256", "EdDSA"}
	if got := Deny(ReasonProofAlg, cfg).WWWAuthenticate; got != `DPoP algs="ES256 EdDSA", error="invalid_dpop_proof"` {
		t.Fatalf("challenge = %s", got)
	}
}

func TestAllow(t *testing.T) {
	d := Allow(AccessToken{Subject: "user-42", JKT: "k", raw: "a.b.c"})
	if !d.Allow || d.Status != 0 || d.Reason != "" || d.WWWAuthenticate != "" || d.Subject != "user-42" {
		t.Fatalf("unexpected decision %+v", d)
	}
	wantSet := map[string]string{ //nolint:gosec // a test token, not a credential
		"authorization":            "Bearer a.b.c",
		"x-trino-extra-credential": "token=a.b.c",
	}
	if !maps.Equal(d.SetHeaders, wantSet) {
		t.Fatalf("SetHeaders = %v, want %v", d.SetHeaders, wantSet)
	}
	// A set header already replaces what the client sent. Listing it for
	// removal too is unnecessary, and depending on the order Envoy applies
	// the two lists it could strip the gateway's own value.
	if slices.Contains(d.RemoveHeaders, "x-trino-extra-credential") {
		t.Fatalf("RemoveHeaders = %v must not remove the header the gateway sets", d.RemoveHeaders)
	}
	want := []string{"dpop", "x-trino-user", "x-trino-original-user"}
	if !slices.Equal(d.RemoveHeaders, want) {
		t.Fatalf("RemoveHeaders = %v, want %v", d.RemoveHeaders, want)
	}
}

func TestReasonOf(t *testing.T) {
	wrapped := fmt.Errorf("outer: %w", NewError(ReasonProofIAT, "x"))
	if got := ReasonOf(wrapped); got != ReasonProofIAT {
		t.Fatalf("ReasonOf(wrapped) = %s", got)
	}
	if got := ReasonOf(errors.New("no reason")); got != ReasonTokenMalformed {
		t.Fatalf("ReasonOf(plain) = %s, want fail-closed %s", got, ReasonTokenMalformed)
	}
	if got := NewError(ReasonProofIAT, "detail").Error(); got != "authz: proof_iat: detail" {
		t.Fatalf("Error() = %s", got)
	}
}
