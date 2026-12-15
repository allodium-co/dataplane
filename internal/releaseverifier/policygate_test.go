package releaseverifier

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
)

type stubApprovalReader struct {
	items []ReleaseApproval
	err   error
}

func (s stubApprovalReader) List(context.Context) ([]ReleaseApproval, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.items, nil
}

type stubServerClock struct {
	now time.Time
	err error
}

func (s stubServerClock) ServerTime(context.Context) (time.Time, error) {
	if s.err != nil {
		return time.Time{}, s.err
	}
	return s.now, nil
}

func mustDurationPtr(d time.Duration) *time.Duration {
	return &d
}

func mustGenerateECDSA(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, mustMarshalPKIXPEM(t, &priv.PublicKey)
}

func mustGenerateEd25519(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, mustMarshalPKIXPEM(t, pub)
}

func mustGenerateRSA(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return priv, mustMarshalPKIXPEM(t, &priv.PublicKey)
}

func mustMarshalPKIXPEM(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func testPolicyManifest(version string, seq int64, kind release.Kind) release.Manifest {
	return release.Manifest{
		Schema:   release.CurrentSchemaVersion,
		Version:  version,
		Sequence: seq,
		Channel:  release.ChannelStable,
		Kind:     kind,
		Source:   release.Source{Repo: "allodium-co/dataplane", Tag: "v" + version, Commit: strings.Repeat("a", 40)},
		Requires: release.Requirements{Updater: 1},
		Components: []release.Component{{
			Name:      "agent",
			Module:    release.ModuleBase,
			Namespace: "compute",
			Images: []release.Image{{
				Name:   "allodium-agent",
				Digest: release.Digest("sha256:" + strings.Repeat("1", 64)),
				Origin: release.OriginFirstParty,
			}},
		}},
	}
}

func TestK8sServerClock(t *testing.T) {
	t.Parallel()

	var nilClock *K8sServerClock
	if _, err := nilClock.ServerTime(context.Background()); err == nil {
		t.Fatal("expected error for nil K8sServerClock")
	}
	if _, err := NewK8sServerClock(nil, "compute").ServerTime(context.Background()); err == nil {
		t.Fatal("expected error for nil k8s client")
	}

	want := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/"+APIVersion+"/namespaces/compute/"+ReleaseResource {
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Date", want.Format(http.TimeFormat))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := k8sclient.NewWithBaseURL(srv.URL, "tok", &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}})
	clock := NewK8sServerClock(client, "compute")
	got, err := clock.ServerTime(context.Background())
	if err != nil {
		t.Fatalf("ServerTime: %v", err)
	}
	if !got.Equal(want) {
		t.Fatalf("ServerTime = %v, want %v", got, want)
	}
}

func TestCosignParsingSigningAndVerification(t *testing.T) {
	t.Parallel()

	digest := release.Digest("sha256:" + strings.Repeat("d", 64))
	if got := string(CosignPayload(digest, 42)); got != string(digest)+"\n42\n" {
		t.Fatalf("CosignPayload = %q", got)
	}

	p256Priv, p256PEM := mustGenerateECDSA(t, elliptic.P256())
	p384Priv, p384PEM := mustGenerateECDSA(t, elliptic.P384())
	edPriv, edPEM := mustGenerateEd25519(t)
	p521Priv, p521PEM := mustGenerateECDSA(t, elliptic.P521())
	rsaPriv, rsaPEM := mustGenerateRSA(t)

	if keys, err := ParseCosignPublicKeysPEM(nil); err != nil || len(keys) != 0 {
		t.Fatalf("empty slice parse = (%d, %v), want (0, nil)", len(keys), err)
	}

	combinedPEM := p256PEM + "\n" + p384PEM
	keys, err := ParseCosignPublicKeysPEM([]string{combinedPEM, edPEM})
	if err != nil || len(keys) != 3 {
		t.Fatalf("ParseCosignPublicKeysPEM = (%d, %v), want (3, nil)", len(keys), err)
	}

	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("abc")}))
	badDERPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not-der")}))
	badPEMs := [][]string{
		{""},
		{"   \n\t "},
		{"leading garbage\n" + p256PEM},
		{p256PEM + "\ntrailing garbage"},
		{"-----BEGIN PUBLIC KEY-----\nbroken"},
		{certPEM},
		{badDERPEM},
		{p521PEM},
		{rsaPEM},
	}
	for i, bp := range badPEMs {
		if _, err := ParseCosignPublicKeysPEM(bp); err == nil {
			t.Errorf("badPEMs[%d] unexpectedly succeeded", i)
		}
	}

	for name, signer := range map[string]crypto.Signer{
		"p256":    p256Priv,
		"p384":    p384Priv,
		"ed25519": edPriv,
	} {
		sig, err := SignCosignPayload(digest, 42, signer)
		if err != nil {
			t.Fatalf("%s SignCosignPayload: %v", name, err)
		}
		if !VerifyCosignature(digest, 42, "  "+sig+"\n", keys) {
			t.Fatalf("%s VerifyCosignature failed", name)
		}
		if VerifyCosignature(digest, 43, sig, keys) {
			t.Fatalf("%s verified wrong sequence", name)
		}
		otherDigest := release.Digest("sha256:" + strings.Repeat("e", 64))
		if VerifyCosignature(otherDigest, 42, sig, keys) {
			t.Fatalf("%s verified wrong digest", name)
		}
		otherPriv, otherPEM := mustGenerateEd25519(t)
		_ = otherPriv
		otherKeys, err := ParseCosignPublicKeysPEM([]string{otherPEM})
		if err != nil {
			t.Fatal(err)
		}
		if VerifyCosignature(digest, 42, sig, otherKeys) {
			t.Fatalf("%s verified against unrelated key", name)
		}
	}

	if _, err := SignCosignPayload(digest, 42, nil); err == nil {
		t.Fatal("expected error for nil signer")
	}
	if _, err := SignCosignPayload(digest, 42, p521Priv); err == nil {
		t.Fatal("expected error for P-521 signer")
	}
	if _, err := SignCosignPayload(digest, 42, rsaPriv); err == nil {
		t.Fatal("expected error for RSA signer")
	}

	if VerifyCosignature(digest, 42, "", keys) {
		t.Fatal("empty signature must fail")
	}
	if VerifyCosignature(digest, 42, "not-base64!!!", keys) {
		t.Fatal("invalid base64 must fail")
	}
	if VerifyCosignature(digest, 42, base64.StdEncoding.EncodeToString([]byte("sig")), nil) {
		t.Fatal("empty keys must fail")
	}
	if VerifyCosignature(digest, 42, base64.StdEncoding.EncodeToString([]byte("sig")), []crypto.PublicKey{&p521Priv.PublicKey, &rsaPriv.PublicKey}) {
		t.Fatal("unsupported key types must fail")
	}
}

func TestNewU2PolicyGateConfigValidation(t *testing.T) {
	t.Parallel()

	g, err := NewU2PolicyGate(U2PolicyGateConfig{})
	if err != nil {
		t.Fatalf("default config failed: %v", err)
	}
	if g.ring != DefaultRing || g.securitySoak != DefaultSecuritySoak || g.featureSoak != DefaultFeatureSoak || g.approvalSoak != DefaultApprovalSoak || g.maxClockSkew != DefaultMaxClockSkew {
		t.Fatalf("unexpected defaults: %+v", g)
	}

	gZero, err := NewU2PolicyGate(U2PolicyGateConfig{
		Ring:         release.RingEarly,
		SecuritySoak: mustDurationPtr(0),
		FeatureSoak:  mustDurationPtr(0),
		ApprovalSoak: mustDurationPtr(0),
		MaxClockSkew: 2 * time.Minute,
	})
	if err != nil {
		t.Fatalf("explicit zero soaks failed: %v", err)
	}
	if gZero.ring != release.RingEarly || gZero.securitySoak != 0 || gZero.featureSoak != 0 || gZero.approvalSoak != 0 || gZero.maxClockSkew != 2*time.Minute {
		t.Fatalf("unexpected overrides: %+v", gZero)
	}

	badConfigs := []U2PolicyGateConfig{
		{Ring: release.Ring("bogus")},
		{SecuritySoak: mustDurationPtr(-time.Second)},
		{FeatureSoak: mustDurationPtr(-time.Second)},
		{ApprovalSoak: mustDurationPtr(-time.Second)},
		{MaxClockSkew: -time.Second},
		{CosignPublicKeys: []string{"invalid pem"}},
	}
	for i, cfg := range badConfigs {
		if _, err := NewU2PolicyGate(cfg); err == nil {
			t.Errorf("badConfigs[%d] unexpectedly succeeded", i)
		}
	}
}

func TestU2PolicyGateManualMode(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	digest := release.Digest("sha256:" + strings.Repeat("a", 64))
	manifest := testPolicyManifest("1.4.1", 10, release.KindFeature)

	_, edPEM := mustGenerateEd25519(t)

	gateNoTarget, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion:   "1.4.0",
		CosignPublicKeys: []string{edPEM},
		ServerClock:      stubServerClock{now: now.Add(10 * time.Minute)},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := gateNoTarget.Evaluate(ctx, UpdatePolicyManual, manifest, digest, now, now)
	if d.Satisfied() || d.SoakSatisfied || d.Approved || !d.ClockSkewed || d.Cosigned {
		t.Fatalf("unexpected empty target decision: %+v", d)
	}
	wantWait := []string{WaitReasonManualVersion, WaitReasonCosign, WaitReasonClockSkew}
	if !slices.Equal(d.WaitingFor, wantWait) {
		t.Fatalf("WaitingFor = %v, want %v", d.WaitingFor, wantWait)
	}

	gateMismatch, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion: "1.4.0",
		ReleaseVersion: "1.4.2",
	})
	if err != nil {
		t.Fatal(err)
	}
	d = gateMismatch.Evaluate(ctx, UpdatePolicyManual, manifest, digest, now, now)
	if d.Satisfied() || !slices.Equal(d.WaitingFor, []string{WaitReasonManualVersion}) {
		t.Fatalf("unexpected mismatch decision: %+v", d)
	}

	gateMatch, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion: "1.4.0",
		ReleaseVersion: "1.4.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	d = gateMatch.Evaluate(ctx, UpdatePolicyManual, manifest, digest, now, now)
	if !d.Satisfied() || !d.SoakSatisfied || !d.Approved || !d.Cosigned || len(d.WaitingFor) != 0 {
		t.Fatalf("expected manual match to promote immediately: %+v", d)
	}

	irrev := manifest
	irrev.Migrations = []release.Migration{{ID: "m1", Component: "polaris", Job: "migrate", Class: release.MigrationIrreversible}}
	d = gateMatch.Evaluate(ctx, UpdatePolicyManual, irrev, digest, now, now)
	if d.Satisfied() || !d.SoakSatisfied || d.Approved || !slices.Equal(d.WaitingFor, []string{WaitReasonApproval}) {
		t.Fatalf("manual irreversible without approval: %+v", d)
	}

	gateMatchApproved, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion: "1.4.0",
		ReleaseVersion: "1.4.1",
		Approvals: stubApprovalReader{items: []ReleaseApproval{{
			Metadata: ObjectMeta{Name: "approval-1.4.1"},
			Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest)},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	d = gateMatchApproved.Evaluate(ctx, UpdatePolicyManual, irrev, digest, now, now)
	if !d.Satisfied() || d.ApprovalName != "approval-1.4.1" {
		t.Fatalf("manual irreversible with approval should promote: %+v", d)
	}
}

func TestU2PolicyGateApproveModeAndApprovals(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	first := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	digest := release.Digest("sha256:" + strings.Repeat("b", 64))
	otherDigest := release.Digest("sha256:" + strings.Repeat("c", 64))
	manifest := testPolicyManifest("1.4.1", 10, release.KindSecurity)

	gateWrongDigest, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion: "1.4.0",
		Approvals: stubApprovalReader{items: []ReleaseApproval{{
			Metadata: ObjectMeta{Name: "approval-wrong"},
			Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(otherDigest)},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := gateWrongDigest.Evaluate(ctx, UpdatePolicyApprove, manifest, digest, first, first.Add(24*time.Hour))
	if d.Satisfied() || d.Approved || d.SoakSatisfied || d.ApprovalName != "" {
		t.Fatalf("wrong digest approval must not match: %+v", d)
	}
	if !slices.Equal(d.WaitingFor, []string{WaitReasonSoak, WaitReasonApproval}) {
		t.Fatalf("WaitingFor = %v", d.WaitingFor)
	}

	gateApproved, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion: "1.4.0",
		Approvals: stubApprovalReader{items: []ReleaseApproval{{
			Metadata: ObjectMeta{Name: "approval-1.4.1"},
			Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest)},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dDuring := gateApproved.Evaluate(ctx, UpdatePolicyApprove, manifest, digest, first, first.Add(72*time.Hour-time.Second))
	if dDuring.Satisfied() || !dDuring.Approved || dDuring.SoakSatisfied || dDuring.ApprovalName != "approval-1.4.1" {
		t.Fatalf("during soak decision: %+v", dDuring)
	}
	if !slices.Equal(dDuring.WaitingFor, []string{WaitReasonSoak}) {
		t.Fatalf("WaitingFor = %v", dDuring.WaitingFor)
	}

	dAfter := gateApproved.Evaluate(ctx, UpdatePolicyApprove, manifest, digest, first, first.Add(72*time.Hour))
	if !dAfter.Satisfied() || !dAfter.Approved || !dAfter.SoakSatisfied || len(dAfter.WaitingFor) != 0 {
		t.Fatalf("after soak decision: %+v", dAfter)
	}

	gateSkipSoak, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion: "1.4.0",
		Approvals: stubApprovalReader{items: []ReleaseApproval{{
			Metadata: ObjectMeta{Name: "approval-1.4.1-skip"},
			Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest), SkipSoak: true},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dSkip := gateSkipSoak.Evaluate(ctx, UpdatePolicyApprove, manifest, digest, first, first.Add(time.Minute))
	if !dSkip.Satisfied() || !dSkip.SkipSoak || !dSkip.SoakSatisfied || dSkip.ApprovalName != "approval-1.4.1-skip" {
		t.Fatalf("skipSoak decision: %+v", dSkip)
	}

	gateStoreErr, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion: "1.4.0",
		Approvals:      stubApprovalReader{err: errors.New("apiserver unreachable")},
	})
	if err != nil {
		t.Fatal(err)
	}
	dErr := gateStoreErr.Evaluate(ctx, UpdatePolicyApprove, manifest, digest, first, first.Add(200*time.Hour))
	if dErr.Satisfied() || dErr.Approved || dErr.ApprovalName != "" {
		t.Fatalf("approval store error must fail closed: %+v", dErr)
	}
}

func TestU2PolicyGateSecurityAutoAndEffectiveKind(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	first := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	digest := release.Digest("sha256:" + strings.Repeat("1", 64))

	gate, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion: "1.4.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	secPatch := testPolicyManifest("1.4.1", 10, release.KindSecurity)
	dBefore := gate.Evaluate(ctx, UpdatePolicySecurityAuto, secPatch, digest, first, first.Add(72*time.Hour-time.Second))
	if dBefore.Satisfied() || !dBefore.Approved || dBefore.SoakSatisfied {
		t.Fatalf("security patch before 72h: %+v", dBefore)
	}
	dAt := gate.Evaluate(ctx, UpdatePolicySecurityAuto, secPatch, digest, first, first.Add(72*time.Hour))
	if !dAt.Satisfied() {
		t.Fatalf("security patch at 72h should promote: %+v", dAt)
	}

	secWithMigration := testPolicyManifest("1.4.1", 10, release.KindSecurity)
	secWithMigration.Migrations = []release.Migration{{ID: "m1", Component: "polaris", Job: "expand", Class: release.MigrationExpand}}
	dMig := gate.Evaluate(ctx, UpdatePolicySecurityAuto, secWithMigration, digest, first, first.Add(200*time.Hour))
	if dMig.Satisfied() || dMig.Approved || !slices.Equal(dMig.WaitingFor, []string{WaitReasonApproval}) {
		t.Fatalf("security with migration must require approval: %+v", dMig)
	}

	secNewMinor := testPolicyManifest("1.5.0", 10, release.KindSecurity)
	dMinor := gate.Evaluate(ctx, UpdatePolicySecurityAuto, secNewMinor, digest, first, first.Add(200*time.Hour))
	if dMinor.Satisfied() || dMinor.Approved || !slices.Equal(dMinor.WaitingFor, []string{WaitReasonApproval}) {
		t.Fatalf("security on newer minor must require approval: %+v", dMinor)
	}

	installed := testPolicyManifest("1.4.0", 9, release.KindFeature)
	gateInstalled, err := NewU2PolicyGate(U2PolicyGateConfig{
		InstalledManifest: &installed,
	})
	if err != nil {
		t.Fatal(err)
	}
	dMinorInst := gateInstalled.Evaluate(ctx, UpdatePolicySecurityAuto, secNewMinor, digest, first, first.Add(200*time.Hour))
	if dMinorInst.Satisfied() || dMinorInst.Approved {
		t.Fatalf("security on newer minor vs installed manifest must require approval: %+v", dMinorInst)
	}

	secIrrev := testPolicyManifest("1.4.1", 10, release.KindSecurity)
	secIrrev.Migrations = []release.Migration{{ID: "m2", Component: "polaris", Job: "drop", Class: release.MigrationIrreversible}}
	dIrrev := gate.Evaluate(ctx, UpdatePolicySecurityAuto, secIrrev, digest, first, first.Add(200*time.Hour))
	if dIrrev.Satisfied() || dIrrev.Approved {
		t.Fatalf("security with irreversible migration must require approval: %+v", dIrrev)
	}
}

func TestU2PolicyGateAutoModeIrreversibleAndUnknownPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	first := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	digest := release.Digest("sha256:" + strings.Repeat("2", 64))

	gate, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion: "1.4.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	feat := testPolicyManifest("1.5.0", 11, release.KindFeature)
	dBefore := gate.Evaluate(ctx, UpdatePolicyAuto, feat, digest, first, first.Add(7*24*time.Hour-time.Second))
	if dBefore.Satisfied() || !dBefore.Approved || dBefore.SoakSatisfied {
		t.Fatalf("auto feature before 7d: %+v", dBefore)
	}
	dAt := gate.Evaluate(ctx, UpdatePolicyAuto, feat, digest, first, first.Add(7*24*time.Hour))
	if !dAt.Satisfied() {
		t.Fatalf("auto feature at 7d should promote: %+v", dAt)
	}

	sec := testPolicyManifest("1.4.1", 10, release.KindSecurity)
	dSec := gate.Evaluate(ctx, UpdatePolicyAuto, sec, digest, first, first.Add(72*time.Hour))
	if !dSec.Satisfied() {
		t.Fatalf("auto security at 72h should promote: %+v", dSec)
	}

	irrev := feat
	irrev.Migrations = []release.Migration{{ID: "m1", Component: "polaris", Job: "drop", Class: release.MigrationIrreversible}}
	dIrrev := gate.Evaluate(ctx, UpdatePolicyAuto, irrev, digest, first, first.Add(10*24*time.Hour))
	if dIrrev.Satisfied() || dIrrev.Approved || !slices.Equal(dIrrev.WaitingFor, []string{WaitReasonApproval}) {
		t.Fatalf("auto irreversible without approval must wait: %+v", dIrrev)
	}

	gateApproved, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion: "1.4.0",
		Approvals: stubApprovalReader{items: []ReleaseApproval{{
			Metadata: ObjectMeta{Name: "approval-1.5.0"},
			Spec:     ReleaseApprovalSpec{Version: "1.5.0", Digest: string(digest)},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dIrrevApproved := gateApproved.Evaluate(ctx, UpdatePolicyAuto, irrev, digest, first, first.Add(72*time.Hour))
	if !dIrrevApproved.Satisfied() {
		t.Fatalf("auto irreversible with approval at 72h approval soak should promote: %+v", dIrrevApproved)
	}

	dUnknown := gate.Evaluate(ctx, UpdatePolicy("custom"), feat, digest, first, first.Add(30*24*time.Hour))
	if dUnknown.Satisfied() || dUnknown.Approved || dUnknown.SoakSatisfied {
		t.Fatalf("unknown policy must fail closed: %+v", dUnknown)
	}
	if !slices.Equal(dUnknown.WaitingFor, []string{WaitReasonSoak, WaitReasonApproval}) {
		t.Fatalf("unknown policy WaitingFor = %v", dUnknown.WaitingFor)
	}
}

func TestU2PolicyGateRingDelaysAndFreshInstall(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	first := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	digest := release.Digest("sha256:" + strings.Repeat("3", 64))

	cases := []struct {
		name        string
		ring        release.Ring
		rollout     *release.Rollout
		wantDelayHr int
	}{
		{"positive delay", release.RingLate, &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingLate: 48}}, 48},
		{"zero delay", release.RingEarly, &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingEarly: 0}}, 0},
		{"missing ring key", release.RingStandard, &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingLate: 24}}, 0},
		{"nil rollout", release.RingStandard, nil, 0},
		{"negative delay clamped to zero", release.RingStandard, &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingStandard: -24}}, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gate, err := NewU2PolicyGate(U2PolicyGateConfig{
				RunningVersion: "1.4.0",
				Ring:           tc.ring,
			})
			if err != nil {
				t.Fatal(err)
			}
			m := testPolicyManifest("1.5.0", 10, release.KindFeature)
			m.Rollout = tc.rollout
			wantEnd := first.Add(DefaultFeatureSoak + time.Duration(tc.wantDelayHr)*time.Hour)

			dBefore := gate.Evaluate(ctx, UpdatePolicyAuto, m, digest, first, wantEnd.Add(-time.Second))
			if dBefore.Satisfied() || dBefore.RingDelayHours != tc.wantDelayHr || !dBefore.SoakEndsAt.Equal(wantEnd) || dBefore.Ring != tc.ring {
				t.Fatalf("before end: %+v", dBefore)
			}
			dAt := gate.Evaluate(ctx, UpdatePolicyAuto, m, digest, first, wantEnd)
			if !dAt.Satisfied() || dAt.RingDelayHours != tc.wantDelayHr || !dAt.SoakEndsAt.Equal(wantEnd) {
				t.Fatalf("at end: %+v", dAt)
			}
		})
	}

	t.Run("security release ignores ring delay", func(t *testing.T) {
		t.Parallel()
		gate, err := NewU2PolicyGate(U2PolicyGateConfig{
			RunningVersion: "1.4.0",
			Ring:           release.RingStandard,
		})
		if err != nil {
			t.Fatal(err)
		}
		sec := testPolicyManifest("1.4.1", 10, release.KindSecurity)
		sec.Rollout = &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingStandard: 48}}
		wantEnd := first.Add(DefaultSecuritySoak)

		dBefore := gate.Evaluate(ctx, UpdatePolicySecurityAuto, sec, digest, first, wantEnd.Add(-time.Second))
		if dBefore.Satisfied() || dBefore.RingDelayHours != 0 || !dBefore.SoakEndsAt.Equal(wantEnd) {
			t.Fatalf("security before 72h: %+v", dBefore)
		}
		dAt := gate.Evaluate(ctx, UpdatePolicySecurityAuto, sec, digest, first, wantEnd)
		if !dAt.Satisfied() || dAt.RingDelayHours != 0 || !dAt.SoakEndsAt.Equal(wantEnd) {
			t.Fatalf("security at 72h should ignore ring delay: %+v", dAt)
		}
	})

	t.Run("overflowing ring delay saturates instead of wrapping negative", func(t *testing.T) {
		t.Parallel()
		gate, err := NewU2PolicyGate(U2PolicyGateConfig{
			RunningVersion: "1.4.0",
			Ring:           release.RingStandard,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, hugeHours := range []int{2562048, math.MaxInt32} {
			m := testPolicyManifest("1.5.0", 11, release.KindFeature)
			m.Rollout = &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingStandard: hugeHours}}
			dFirst := gate.Evaluate(ctx, UpdatePolicyAuto, m, digest, first, first)
			if dFirst.Satisfied() || dFirst.SoakSatisfied || !dFirst.SoakEndsAt.After(first.Add(365*24*time.Hour)) {
				t.Fatalf("huge ring delay %d must saturate far in future: %+v", hugeHours, dFirst)
			}
			dLater := gate.Evaluate(ctx, UpdatePolicyAuto, m, digest, first, first.Add(10*24*time.Hour))
			if dLater.Satisfied() || dLater.SoakSatisfied || !slices.Equal(dLater.WaitingFor, []string{WaitReasonSoak}) {
				t.Fatalf("huge ring delay %d must not satisfy after 10d: %+v", hugeHours, dLater)
			}
		}
	})

	freshGate, err := NewU2PolicyGate(U2PolicyGateConfig{
		Ring: release.RingLate,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := testPolicyManifest("1.5.0", 11, release.KindFeature)
	m.Rollout = &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingLate: 72}}
	dFresh := freshGate.Evaluate(ctx, UpdatePolicyAuto, m, digest, first, first)
	if !dFresh.Satisfied() || !dFresh.SoakSatisfied || dFresh.RingDelayHours != 0 || !dFresh.SoakEndsAt.IsZero() {
		t.Fatalf("fresh install should skip soak and ring delay: %+v", dFresh)
	}
	dFreshApprove := freshGate.Evaluate(ctx, UpdatePolicyApprove, m, digest, first, first)
	if dFreshApprove.Satisfied() || !dFreshApprove.SoakSatisfied || dFreshApprove.Approved || !slices.Equal(dFreshApprove.WaitingFor, []string{WaitReasonApproval}) {
		t.Fatalf("fresh install in approve mode still requires approval: %+v", dFreshApprove)
	}
}

func TestU2PolicyGateCosigning(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	first := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	now := first.Add(10 * 24 * time.Hour)
	digest := release.Digest("sha256:" + strings.Repeat("4", 64))
	manifest := testPolicyManifest("1.4.1", 25, release.KindSecurity)

	p256Priv, p256PEM := mustGenerateECDSA(t, elliptic.P256())
	p384Priv, p384PEM := mustGenerateECDSA(t, elliptic.P384())
	edPriv, edPEM := mustGenerateEd25519(t)
	roguePriv, _ := mustGenerateEd25519(t)

	allPEMs := []string{p256PEM, p384PEM, edPEM}

	for name, signer := range map[string]crypto.Signer{
		"p256":    p256Priv,
		"p384":    p384Priv,
		"ed25519": edPriv,
	} {
		sig, err := SignCosignPayload(digest, manifest.Sequence, signer)
		if err != nil {
			t.Fatalf("%s sign: %v", name, err)
		}
		gate, err := NewU2PolicyGate(U2PolicyGateConfig{
			RunningVersion:   "1.4.0",
			CosignPublicKeys: allPEMs,
			Approvals: stubApprovalReader{items: []ReleaseApproval{{
				Metadata: ObjectMeta{Name: "cosig-" + name},
				Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest), Cosignature: sig},
			}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		d := gate.Evaluate(ctx, UpdatePolicyAuto, manifest, digest, first, now)
		if !d.Satisfied() || !d.Cosigned {
			t.Fatalf("%s 1-of-N cosign failed: %+v", name, d)
		}
	}

	rogueSig, err := SignCosignPayload(digest, manifest.Sequence, roguePriv)
	if err != nil {
		t.Fatal(err)
	}
	wrongSeqSig, err := SignCosignPayload(digest, manifest.Sequence+1, edPriv)
	if err != nil {
		t.Fatal(err)
	}
	otherDigest := release.Digest("sha256:" + strings.Repeat("5", 64))
	wrongDigestSig, err := SignCosignPayload(otherDigest, manifest.Sequence, edPriv)
	if err != nil {
		t.Fatal(err)
	}

	for name, approvals := range map[string][]ReleaseApproval{
		"no approval": nil,
		"wrong key": {{
			Metadata: ObjectMeta{Name: "a1"},
			Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest), Cosignature: rogueSig},
		}},
		"wrong sequence": {{
			Metadata: ObjectMeta{Name: "a2"},
			Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest), Cosignature: wrongSeqSig},
		}},
		"wrong digest": {{
			Metadata: ObjectMeta{Name: "a3"},
			Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(otherDigest), Cosignature: wrongDigestSig},
		}},
	} {
		gate, err := NewU2PolicyGate(U2PolicyGateConfig{
			RunningVersion:   "1.4.0",
			CosignPublicKeys: allPEMs,
			Approvals:        stubApprovalReader{items: approvals},
		})
		if err != nil {
			t.Fatal(err)
		}
		d := gate.Evaluate(ctx, UpdatePolicyAuto, manifest, digest, first, now)
		if d.Satisfied() || d.Cosigned || !slices.Equal(d.WaitingFor, []string{WaitReasonCosign}) {
			t.Fatalf("%s expected cosign failure: %+v", name, d)
		}
	}

	validEdSig, err := SignCosignPayload(digest, manifest.Sequence, edPriv)
	if err != nil {
		t.Fatal(err)
	}
	gateSeparate, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion:   "1.4.0",
		CosignPublicKeys: allPEMs,
		Approvals: stubApprovalReader{items: []ReleaseApproval{
			{
				Metadata: ObjectMeta{Name: "approval-skip"},
				Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest), SkipSoak: true},
			},
			{
				Metadata: ObjectMeta{Name: "approval-cosig"},
				Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest), Cosignature: validEdSig},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dSep := gateSeparate.Evaluate(ctx, UpdatePolicyApprove, manifest, digest, first, first.Add(time.Minute))
	if !dSep.Satisfied() || !dSep.SkipSoak || !dSep.Cosigned || dSep.ApprovalName != "approval-skip" {
		t.Fatalf("separate cosig approval should satisfy both skipSoak and cosign: %+v", dSep)
	}

	gateEmptyDigest, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion:   "1.4.0",
		CosignPublicKeys: allPEMs,
		Approvals: stubApprovalReader{items: []ReleaseApproval{{
			Metadata: ObjectMeta{Name: "a"},
			Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest), Cosignature: validEdSig},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dEmpty := gateEmptyDigest.Evaluate(ctx, UpdatePolicyAuto, manifest, "", first, now); dEmpty.Cosigned {
		t.Fatalf("empty digest must not be cosigned: %+v", dEmpty)
	}

	gateErr, err := NewU2PolicyGate(U2PolicyGateConfig{
		RunningVersion:   "1.4.0",
		CosignPublicKeys: allPEMs,
		Approvals:        stubApprovalReader{err: errors.New("list failed")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dErr := gateErr.Evaluate(ctx, UpdatePolicyAuto, manifest, digest, first, now); dErr.Cosigned || dErr.Satisfied() {
		t.Fatalf("approval list error must fail cosign closed: %+v", dErr)
	}
}

func TestU2PolicyGateServerClockSkew(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	first := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	now := first.Add(10 * 24 * time.Hour)
	digest := release.Digest("sha256:" + strings.Repeat("6", 64))
	manifest := testPolicyManifest("1.4.1", 10, release.KindSecurity)

	cases := []struct {
		name       string
		clock      ServerClock
		wantSkewed bool
	}{
		{"nil clock", nil, false},
		{"exact match", stubServerClock{now: now}, false},
		{"+5m within bound", stubServerClock{now: now.Add(5 * time.Minute)}, false},
		{"-5m within bound", stubServerClock{now: now.Add(-5 * time.Minute)}, false},
		{"+6m exceeds bound", stubServerClock{now: now.Add(6 * time.Minute)}, true},
		{"-6m exceeds bound", stubServerClock{now: now.Add(-6 * time.Minute)}, true},
		{"clock error fails closed", stubServerClock{err: errors.New("timeout")}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gate, err := NewU2PolicyGate(U2PolicyGateConfig{
				RunningVersion: "1.4.0",
				ServerClock:    tc.clock,
			})
			if err != nil {
				t.Fatal(err)
			}
			d := gate.Evaluate(ctx, UpdatePolicyAuto, manifest, digest, first, now)
			if d.ClockSkewed != tc.wantSkewed {
				t.Fatalf("ClockSkewed = %v, want %v (decision=%+v)", d.ClockSkewed, tc.wantSkewed, d)
			}
			if tc.wantSkewed {
				if d.Satisfied() || !slices.Equal(d.WaitingFor, []string{WaitReasonClockSkew}) {
					t.Fatalf("expected clock_skew refusal: %+v", d)
				}
			} else if !d.Satisfied() {
				t.Fatalf("expected promotion when clock within skew: %+v", d)
			}
		})
	}

	t.Run("zero firstVerifiedAt waits for soak unless skipSoak and aligned", func(t *testing.T) {
		t.Parallel()
		gateSkewed, err := NewU2PolicyGate(U2PolicyGateConfig{
			RunningVersion: "1.4.0",
			ServerClock:    stubServerClock{now: now.Add(10 * time.Minute)},
		})
		if err != nil {
			t.Fatal(err)
		}
		dZero := gateSkewed.Evaluate(ctx, UpdatePolicyAuto, manifest, digest, time.Time{}, now)
		if dZero.Satisfied() || dZero.SoakSatisfied || !dZero.ClockSkewed || !dZero.SoakEndsAt.IsZero() {
			t.Fatalf("zero firstVerifiedAt while skewed: %+v", dZero)
		}
		if !slices.Equal(dZero.WaitingFor, []string{WaitReasonSoak, WaitReasonClockSkew}) {
			t.Fatalf("WaitingFor = %v, want [soak clock_skew]", dZero.WaitingFor)
		}

		gateZeroSkip, err := NewU2PolicyGate(U2PolicyGateConfig{
			RunningVersion: "1.4.0",
			ServerClock:    stubServerClock{now: now.Add(10 * time.Minute)},
			Approvals: stubApprovalReader{items: []ReleaseApproval{{
				Metadata: ObjectMeta{Name: "approval-skip"},
				Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest), SkipSoak: true},
			}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		dZeroSkip := gateZeroSkip.Evaluate(ctx, UpdatePolicyApprove, manifest, digest, time.Time{}, now)
		if dZeroSkip.Satisfied() || !dZeroSkip.SkipSoak || !dZeroSkip.ClockSkewed {
			t.Fatalf("zero firstVerifiedAt with skipSoak while skewed must still refuse: %+v", dZeroSkip)
		}

		zeroSoak := time.Duration(0)
		gateAlignedZero, err := NewU2PolicyGate(U2PolicyGateConfig{
			RunningVersion: "1.4.0",
			SecuritySoak:   &zeroSoak,
			ServerClock:    stubServerClock{now: now.Add(2 * time.Second)},
		})
		if err != nil {
			t.Fatal(err)
		}
		dAlignedZero := gateAlignedZero.Evaluate(ctx, UpdatePolicySecurityAuto, manifest, digest, now.Add(2*time.Second), now)
		if !dAlignedZero.Satisfied() || dAlignedZero.ClockSkewed {
			t.Fatalf("aligned zero soak using server clock should promote: %+v", dAlignedZero)
		}
	})
}

func TestU2PolicyGateIgnoresApprovalsUnderAnotherPinnedRoot(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	digest := release.Digest(testDigest("b"))
	manifest := testPolicyManifest("1.4.1", 10, release.KindSecurity)
	for approvedUnder, want := range map[string]bool{testDigest("d"): false, "": false, testDigest("e"): true} {
		gate, err := NewU2PolicyGate(U2PolicyGateConfig{
			PinnedRootFingerprint: testDigest("e"),
			RunningVersion:        "1.4.0",
			Approvals: stubApprovalReader{items: []ReleaseApproval{{
				Metadata: ObjectMeta{Name: "approval-1.4.1"},
				Spec:     ReleaseApprovalSpec{Version: "1.4.1", Digest: string(digest), SkipSoak: true, PinnedRootFingerprint: approvedUnder},
			}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		d := gate.Evaluate(context.Background(), UpdatePolicyApprove, manifest, digest, now, now)
		if d.Approved != want || d.SkipSoak != want || d.Satisfied() != want {
			t.Errorf("approved under %q: decision = %+v, want %v", approvedUnder, d, want)
		}
	}
}
