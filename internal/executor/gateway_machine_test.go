package executor

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"
)

// machineJWK is a fresh public P-256 key with kid, valid under the
// contract's JWK.Validate.
func machineJWK(t *testing.T, kid string) clusterspec.JWK {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point := priv.PublicKey().Bytes() // 0x04 || X || Y
	enc := base64.RawURLEncoding
	return clusterspec.JWK{Kty: "EC", Crv: "P-256", X: enc.EncodeToString(point[1:33]), Y: enc.EncodeToString(point[33:]), Kid: kid, Use: "sig", Alg: "ES256"}
}

// machineBody is a gateway pod's answer with keys (no member when nil) and
// last uses.
func machineBody(t *testing.T, keys []clusterspec.JWK, uses ...clusterspec.ServiceAccountStatus) string {
	t.Helper()
	answer := map[string]any{"serviceAccounts": uses}
	if keys != nil {
		answer["keys"] = clusterspec.JWKS{Keys: keys}
	}
	b, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func use(id string, at time.Time, ip string) clusterspec.ServiceAccountStatus {
	return clusterspec.ServiceAccountStatus{ClientID: id, LastUsedAt: at, LastUsedIP: ip}
}

// twoGateways lists two ready gateway pods answering body1 and body2.
func (f *activityFixture) twoGateways(t *testing.T, body1, body2 string) (*activityServer, *activityServer) {
	t.Helper()
	gw1, gw2 := newActivityServer(t, body1), newActivityServer(t, body2)
	f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1"}, activityPodJSON{name: "gw-2", ip: "10.1.0.2"})
	f.serve("10.1.0.1", activityGatewayPort, gw1)
	f.serve("10.1.0.2", activityGatewayPort, gw2)
	return gw1, gw2
}

// Keys are merged once per kid and sorted by it; each account's latest use
// across pods wins with its own IP, and the accounts are sorted by client ID.
func TestGatewayMachineStatus_MergesPods(t *testing.T) {
	f := newActivityFixture(t)
	k1, k2 := machineJWK(t, "k1"), machineJWK(t, "k2")
	t1, t2, t3 := activityNow.Add(-time.Hour), activityNow.Add(-30*time.Minute), activityNow.Add(-time.Minute)
	f.twoGateways(t,
		machineBody(t, []clusterspec.JWK{k2, k1}, use("svc-b", t2, "10.9.0.2"), use("svc-a", t3, "2001:db8::1")),
		machineBody(t, []clusterspec.JWK{k1}, use("svc-a", t1, "10.9.0.1")),
	)

	got, err := f.e.GatewayMachineStatus(context.Background())
	if err != nil {
		t.Fatalf("GatewayMachineStatus: %v", err)
	}
	if want := (&clusterspec.JWKS{Keys: []clusterspec.JWK{k1, k2}}); !reflect.DeepEqual(got.Keys, want) {
		t.Errorf("keys = %+v, want %+v", got.Keys, want)
	}
	wantUse := []clusterspec.ServiceAccountStatus{use("svc-a", t3, "2001:db8::1"), use("svc-b", t2, "10.9.0.2")}
	if !equalUse(got.ServiceAccounts, wantUse) {
		t.Errorf("service accounts = %+v, want %+v", got.ServiceAccounts, wantUse)
	}
}

func equalUse(got, want []clusterspec.ServiceAccountStatus) bool {
	return slices.EqualFunc(got, want, func(g, w clusterspec.ServiceAccountStatus) bool {
		return g.ClientID == w.ClientID && g.LastUsedAt.Equal(w.LastUsedAt) && g.LastUsedIP == w.LastUsedIP
	})
}

// A private key member the gateway put in its answer by mistake is dropped
// on decode, so it can never reach the status the control plane reads.
func TestGatewayMachineStatus_DropsPrivateKeyMember(t *testing.T) {
	f := newActivityFixture(t)
	k := machineJWK(t, "k1")
	f.oneGateway(t, fmt.Sprintf(`{"keys":{"keys":[{"kty":"EC","crv":"P-256","x":%q,"y":%q,"kid":"k1","d":"c2VjcmV0"}]},"serviceAccounts":[]}`, k.X, k.Y))

	got, err := f.e.GatewayMachineStatus(context.Background())
	if err != nil {
		t.Fatalf("GatewayMachineStatus: %v", err)
	}
	out, err := json.Marshal(got.Keys)
	if err != nil {
		t.Fatal(err)
	}
	if got.Keys == nil || strings.Contains(string(out), `"d"`) || strings.Contains(string(out), "c2VjcmV0") {
		t.Errorf("keys = %s, want k1 without its private member", out)
	}
}

// More keys than the contract allows keep the first MaxGatewayKeys by kid; a
// set that fails Validate is dropped whole, without losing the last uses.
func TestGatewayMachineStatus_KeySetLimits(t *testing.T) {
	ka, kb, kc := machineJWK(t, "a"), machineJWK(t, "b"), machineJWK(t, "c")
	notOnCurve := machineJWK(t, "bad")
	notOnCurve.Y = notOnCurve.X
	cases := []struct {
		name string
		keys []clusterspec.JWK
		want *clusterspec.JWKS
	}{
		{name: "too many keys", keys: []clusterspec.JWK{kc, ka, kb}, want: &clusterspec.JWKS{Keys: []clusterspec.JWK{ka, kb}}},
		{name: "a point not on the curve", keys: []clusterspec.JWK{ka, notOnCurve}},
		{name: "a key that is not EC", keys: []clusterspec.JWK{{Kty: "RSA", Kid: "r"}}},
		{name: "an empty set", keys: []clusterspec.JWK{}},
		{name: "no keys member"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newActivityFixture(t)
			f.oneGateway(t, machineBody(t, tc.keys, use("svc-a", activityNow, "10.9.0.1")))
			got, err := f.e.GatewayMachineStatus(context.Background())
			if err != nil {
				t.Fatalf("GatewayMachineStatus: %v", err)
			}
			if !reflect.DeepEqual(got.Keys, tc.want) {
				t.Errorf("keys = %+v, want %+v", got.Keys, tc.want)
			}
			if len(got.ServiceAccounts) != 1 {
				t.Errorf("service accounts = %+v, want svc-a's use kept", got.ServiceAccounts)
			}
		})
	}
}

// A last use the control plane would refuse is skipped, and the rest kept.
func TestGatewayMachineStatus_SkipsInvalidUse(t *testing.T) {
	f := newActivityFixture(t)
	f.oneGateway(t, machineBody(t, nil,
		use("not-a-service-account", activityNow, "10.9.0.1"),
		use("svc-port", activityNow, "10.9.0.1:443"),
		use("svc-zone", activityNow, "fe80::1%eth0"),
		use("svc-ok", activityNow, ""),
	))
	got, err := f.e.GatewayMachineStatus(context.Background())
	if err != nil {
		t.Fatalf("GatewayMachineStatus: %v", err)
	}
	if want := []clusterspec.ServiceAccountStatus{use("svc-ok", activityNow, "")}; !equalUse(got.ServiceAccounts, want) {
		t.Errorf("service accounts = %+v, want %+v", got.ServiceAccounts, want)
	}
}

// Every pod's keys are those of one Secret and last use is best effort, so a
// pod that fails to answer is passed over rather than failing the reading.
func TestGatewayMachineStatus_OnePodFails(t *testing.T) {
	k := machineJWK(t, "k1")
	good := machineBody(t, []clusterspec.JWK{k}, use("svc-a", activityNow, "10.9.0.1"))
	cases := []struct {
		name string
		bad  func(*activityServer)
	}{
		{name: "an error status", bad: func(s *activityServer) { s.status = http.StatusServiceUnavailable }},
		{name: "not JSON", bad: func(s *activityServer) { s.body = "<html>" }},
		{name: "null", bad: func(s *activityServer) { s.body = "null" }},
		{name: "over the size cap", bad: func(s *activityServer) { s.body = good + strings.Repeat(" ", maxGatewayMachineStatusBytes) }},
		{name: "a time that is not RFC 3339", bad: func(s *activityServer) { s.body = `{"serviceAccounts":[{"clientId":"svc-a","lastUsedAt":"now"}]}` }},
		{name: "a second value after it", bad: func(s *activityServer) { s.body = good + good }},
		{name: "nothing listening", bad: func(s *activityServer) { s.Close() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newActivityFixture(t)
			bad, _ := f.twoGateways(t, good, good)
			tc.bad(bad)
			got, err := f.e.GatewayMachineStatus(context.Background())
			if err != nil {
				t.Fatalf("GatewayMachineStatus: %v", err)
			}
			if got.Keys == nil || len(got.ServiceAccounts) != 1 {
				t.Errorf("status = %+v, want the other pod's reading", got)
			}
		})
	}
}

// With no pod's answer there is no reading at all, which is an error.
func TestGatewayMachineStatus_Failures(t *testing.T) {
	ok := `{"serviceAccounts":[]}`
	cases := []struct {
		name    string
		setup   func(t *testing.T, f *activityFixture)
		wantErr string
	}{
		{name: "the gateway pods cannot be listed", wantErr: "list gateway pods: boom",
			setup: func(_ *testing.T, f *activityFixture) {
				f.k8s.getByPath[activityGatewayPodsPath] = fakeGetResp{err: errors.New("boom")}
			}},
		{name: "no ready gateway pod", wantErr: errNoGatewayMachineStatus.Error(),
			setup: func(_ *testing.T, f *activityFixture) {
				f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1", unready: true}, activityPodJSON{name: "gw-2"})
			}},
		{name: "every pod fails", wantErr: errNoGatewayMachineStatus.Error(),
			setup: func(t *testing.T, f *activityFixture) {
				gw1, gw2 := f.twoGateways(t, ok, ok)
				gw1.status, gw2.status = http.StatusInternalServerError, http.StatusNotFound
			}},
		{name: "a redirect, not followed", wantErr: errNoGatewayMachineStatus.Error(),
			setup: func(t *testing.T, f *activityFixture) {
				gw, elsewhere := f.oneGateway(t, ok), newActivityServer(t, ok)
				gw.status, gw.header = http.StatusTemporaryRedirect, http.Header{"Location": {elsewhere.URL + gatewayMachineStatusPath}}
				t.Cleanup(func() {
					if elsewhere.hits.Load() != 0 {
						t.Error("the redirect was followed")
					}
				})
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newActivityFixture(t)
			tc.setup(t, f)
			got, err := f.e.GatewayMachineStatus(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("GatewayMachineStatus = %+v, %v; want an error containing %q", got, err, tc.wantErr)
			}
		})
	}
}

// A data plane without the gateway has no machine path: it reads no pod and
// reports nothing, without an error to log on every pass.
func TestGatewayMachineStatus_NoGateway(t *testing.T) {
	f := newActivityFixture(t)
	gw := f.oneGateway(t, `{"keys":{"keys":[]},"serviceAccounts":[]}`)
	f.e.cfg.GatewayActivityPort = 0
	got, err := f.e.GatewayMachineStatus(context.Background())
	if err != nil || got.Keys != nil || got.ServiceAccounts != nil {
		t.Fatalf("GatewayMachineStatus = %+v, %v; want nothing and no error", got, err)
	}
	if n := gw.hits.Load(); n != 0 {
		t.Errorf("the gateway was asked %d times, want none", n)
	}
}

// The reading asks each pod at the machine status path on its activity port.
func TestGatewayMachineStatus_Path(t *testing.T) {
	f := newActivityFixture(t)
	var path string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(gw.Close)
	f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1"})
	f.addrs[fmt.Sprintf("10.1.0.1:%d", activityGatewayPort)] = gw.Listener.Addr().String()
	got, err := f.e.GatewayMachineStatus(context.Background())
	if err != nil {
		t.Fatalf("GatewayMachineStatus: %v", err)
	}
	if path != gatewayMachineStatusPath || got.Keys != nil || len(got.ServiceAccounts) != 0 {
		t.Errorf("asked %q and got %+v, want %q and an empty reading", path, got, gatewayMachineStatusPath)
	}
}
