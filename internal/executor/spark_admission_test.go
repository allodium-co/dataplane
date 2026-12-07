package executor

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// newAdmissionFixture is an executor that could start a Spark cluster but for
// the gateway's admission, whose activity client reaches each fake gateway
// pod address through the server standing in for it.
func newAdmissionFixture(t *testing.T) *activityFixture {
	t.Helper()
	f := newActivityFixture(t)
	cfg := testCfg()
	cfg.Namespace = f.e.cfg.Namespace
	cfg.GatewayPodSelector = activityGatewaySelector
	cfg.GatewayActivityPort = activityGatewayPort
	f.e.cfg = cfg
	return f
}

// requireSparkUnavailable fails unless err refuses with exactly the message
// the control plane gets for every Spark refusal.
func requireSparkUnavailable(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("the start was admitted, want it refused")
	}
	if err.Error() != domain.SparkUnavailableMessage {
		t.Fatalf("err = %q, want exactly domain.SparkUnavailableMessage", err)
	}
}

// TestSparkClusterRefusedWhileSparkOff pins that with Spark switched off no
// Spark cluster starts, and the stale check refuses a running one so the
// reconciler stops it: both as domain.ErrSparkUnavailable, never as an
// invalid spec, before the spec is even looked at and before any k8s call.
func TestSparkClusterRefusedWhileSparkOff(t *testing.T) {
	cases := map[string]func(e *Executor) error{
		"start": func(e *Executor) error {
			return e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
		},
		"start of a spec that is itself invalid": func(e *Executor) error {
			return e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{})
		},
		"stale check of a running cluster": func(e *Executor) error {
			_, err := e.SparkClusterConfigStale(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
			return err
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := testCfg()
			cfg.SparkEnabled = false
			fake := &recordingK8s{}
			err := run(admitted(newWithClient(cfg, fake)))
			requireSparkUnavailable(t, err)
			if !errors.Is(err, domain.ErrSparkUnavailable) {
				t.Errorf("err = %v, want it to match domain.ErrSparkUnavailable", err)
			}
			if errors.Is(err, domain.ErrInvalidSpec) {
				t.Errorf("err = %v matches domain.ErrInvalidSpec, which is for the spec's own values", err)
			}
			if len(fake.gets)+len(fake.posts)+len(fake.deletes)+len(fake.patches) != 0 {
				t.Errorf("Spark switched off made k8s calls: %+v", fake)
			}
		})
	}
}

// TestEnsureSparkClusterRunning_AsksGatewayAdmission pins that a start goes
// ahead only on a ready gateway pod's 200 {"allowed":true}, asking the next
// ready pod when one cannot answer, and that anything else refuses it with
// the one Spark message, never as domain.ErrSparkUnavailable, which would
// stop running clusters, and with nothing created.
func TestEnsureSparkClusterRunning_AsksGatewayAdmission(t *testing.T) {
	const allowed, refused = `{"allowed":true}`, `{"allowed":false}`
	gateway := func(body string, status int) func(t *testing.T, f *activityFixture) {
		return func(t *testing.T, f *activityFixture) {
			gw := newActivityServer(t, body)
			gw.status = status
			f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1"})
			f.serve("10.1.0.1", activityGatewayPort, gw)
		}
	}
	twoGateways := func(first, second *activityServer) func(t *testing.T, f *activityFixture) {
		return func(_ *testing.T, f *activityFixture) {
			f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1"}, activityPodJSON{name: "gw-2", ip: "10.1.0.2"})
			f.serve("10.1.0.1", activityGatewayPort, first)
			f.serve("10.1.0.2", activityGatewayPort, second)
		}
	}
	answering := func(t *testing.T, status int, body string) *activityServer {
		s := newActivityServer(t, body)
		s.status = status
		return s
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, f *activityFixture)
		admit bool
	}{
		{name: "allowed", setup: gateway(allowed, http.StatusOK), admit: true},
		{name: "allowed, spaced out", setup: gateway(" { \"allowed\" : true }\n", http.StatusOK), admit: true},
		{name: "not allowed", setup: gateway(refused, http.StatusOK)},
		{name: "allowed with another status", setup: gateway(allowed, http.StatusAccepted)},
		{name: "a redirect", setup: gateway(allowed, http.StatusFound)},
		{name: "unavailable", setup: gateway("", http.StatusServiceUnavailable)},
		{name: "an unknown field", setup: gateway(`{"allowed":true,"reason":"x"}`, http.StatusOK)},
		{name: "no allowed field", setup: gateway(`{}`, http.StatusOK)},
		{name: "allowed not a boolean", setup: gateway(`{"allowed":"true"}`, http.StatusOK)},
		{name: "null", setup: gateway(`null`, http.StatusOK)},
		{name: "not JSON", setup: gateway(`allowed`, http.StatusOK)},
		{name: "a second value after the answer", setup: gateway(allowed+allowed, http.StatusOK)},
		{name: "an answer past the cap", setup: gateway(allowed+strings.Repeat(" ", maxSparkAdmissionBytes), http.StatusOK)},
		{name: "no gateway pod", setup: func(_ *testing.T, f *activityFixture) { f.gatewayPods() }},
		{name: "only an unready gateway pod", setup: func(t *testing.T, f *activityFixture) {
			f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1", unready: true})
			f.serve("10.1.0.1", activityGatewayPort, answering(t, http.StatusOK, allowed))
		}},
		{name: "only a terminating gateway pod", setup: func(t *testing.T, f *activityFixture) {
			f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1", terminating: true})
			f.serve("10.1.0.1", activityGatewayPort, answering(t, http.StatusOK, allowed))
		}},
		{name: "a gateway pod with no IP", setup: func(_ *testing.T, f *activityFixture) {
			f.gatewayPods(activityPodJSON{name: "gw-1"})
		}},
		{name: "the gateway pods cannot be listed", setup: func(_ *testing.T, f *activityFixture) {
			f.k8s.getByPath[activityGatewayPodsPath] = fakeGetResp{status: http.StatusForbidden}
		}},
		{name: "the gateway is unreachable", setup: func(t *testing.T, f *activityFixture) {
			gone := answering(t, http.StatusOK, allowed)
			gone.Close()
			f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1"})
			f.serve("10.1.0.1", activityGatewayPort, gone)
		}},
		{name: "no activity port configured", setup: func(t *testing.T, f *activityFixture) {
			gateway(allowed, http.StatusOK)(t, f)
			f.e.cfg.GatewayActivityPort = 0
		}},
		{name: "one replica cannot answer, the next allows", admit: true, setup: func(t *testing.T, f *activityFixture) {
			twoGateways(answering(t, http.StatusServiceUnavailable, ""), answering(t, http.StatusOK, allowed))(t, f)
		}},
		{name: "one replica unready, the next allows", admit: true, setup: func(t *testing.T, f *activityFixture) {
			f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1", unready: true}, activityPodJSON{name: "gw-2", ip: "10.1.0.2"})
			f.serve("10.1.0.2", activityGatewayPort, answering(t, http.StatusOK, allowed))
		}},
		{name: "the first answer stands", setup: func(t *testing.T, f *activityFixture) {
			twoGateways(answering(t, http.StatusOK, refused), answering(t, http.StatusOK, allowed))(t, f)
		}},
		{name: "no replica can answer", setup: func(t *testing.T, f *activityFixture) {
			twoGateways(answering(t, http.StatusServiceUnavailable, ""), answering(t, http.StatusOK, `{}`))(t, f)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdmissionFixture(t)
			tc.setup(t, f)
			err := f.e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
			if tc.admit {
				if err != nil {
					t.Fatalf("the start was refused: %v", err)
				}
				if len(f.k8s.posts) == 0 {
					t.Error("an admitted start created nothing")
				}
				return
			}
			requireSparkUnavailable(t, err)
			if errors.Is(err, domain.ErrSparkUnavailable) {
				t.Errorf("err matches domain.ErrSparkUnavailable, which stops running clusters; an admission answer must never")
			}
			if len(f.k8s.posts)+len(f.k8s.deletes)+len(f.k8s.patches) != 0 {
				t.Errorf("a refused start wrote to k8s: posts=%v deletes=%v patches=%v", f.k8s.posts, f.k8s.deletes, f.k8s.patches)
			}
		})
	}
}

// TestSparkAdmission_AsksTheAdmissionEndpoint pins the request: a GET of
// /v1/spark-admission on the gateway pod's activity port.
func TestSparkAdmission_AsksTheAdmissionEndpoint(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		_, _ = w.Write([]byte(`{"allowed":true}`))
	}))
	t.Cleanup(srv.Close)
	f := newAdmissionFixture(t)
	f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1"})
	f.addrs["10.1.0.1:9195"] = srv.Listener.Addr().String()

	if err := f.e.sparkAdmission(context.Background()); err != nil {
		t.Fatalf("sparkAdmission: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != "GET /v1/spark-admission" {
		t.Errorf("requests = %v, want exactly [GET /v1/spark-admission]", got)
	}
}

// TestSparkAdmission_RefusalLogsNoAnswer pins that a refusal is logged with
// its reason, and that nothing the gateway answered is in the log.
func TestSparkAdmission_RefusalLogsNoAnswer(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	const planted = "PLANTED-gateway-wrote-this"
	for _, body := range []string{`{"allowed":"` + planted + `"}`, `{"allowed":false,"` + planted + `":1}`} {
		f := newAdmissionFixture(t)
		f.oneGateway(t, body)
		requireSparkUnavailable(t, f.e.sparkAdmission(context.Background()))
	}
	f := newAdmissionFixture(t)
	f.oneGateway(t, `{"allowed":false}`)
	requireSparkUnavailable(t, f.e.sparkAdmission(context.Background()))

	log := buf.String()
	if strings.Contains(log, planted) {
		t.Errorf("the log carries what the gateway answered: %s", log)
	}
	if !strings.Contains(log, "cannot ask the gateway for admission") || !strings.Contains(log, "does not admit Spark") {
		t.Errorf("the log does not say why each start was refused: %s", log)
	}
}

// TestDecodeSparkAdmission pins the answer's one accepted shape.
func TestDecodeSparkAdmission(t *testing.T) {
	cases := []struct {
		raw     string
		want    bool
		wantErr bool
	}{
		{raw: `{"allowed":true}`, want: true},
		{raw: `{"allowed":false}`, want: false},
		{raw: `{"allowed":true} 1`, wantErr: true},
		{raw: `{"allowed":true,"x":1}`, wantErr: true},
		{raw: `{"allowed":1}`, wantErr: true},
		{raw: `{}`, wantErr: true},
		{raw: `[]`, wantErr: true},
		{raw: ``, wantErr: true},
	}
	for _, tc := range cases {
		got, err := decodeSparkAdmission([]byte(tc.raw))
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("decodeSparkAdmission(%q) = %v, %v; want %v, error %v", tc.raw, got, err, tc.want, tc.wantErr)
		}
	}
}

// TestSparkAdmissionRefusalHidesTheSpec pins that a refused admission is
// reported before anything about the spec: a spec the agent would refuse
// for its own values, or one its executor quota could never admit, still
// gets only the one Spark message while the gateway refuses, so the
// control plane cannot tell a refused admission from Spark switched off by
// sending a bad spec.
func TestSparkAdmissionRefusalHidesTheSpec(t *testing.T) {
	refuse := func(context.Context) error { return errSparkNotAdmitted }
	specs := map[string]domain.SparkClusterSpec{
		"invalid spec":       {},
		"bad package":        {ID: "sc-1", Packages: []string{"a:b:1;id"}},
		"executor too large": {ID: "sc-1", ExecutorInstances: 1, ExecutorCores: 1000, ExecutorMemory: "1000g"},
	}
	for name, spec := range specs {
		t.Run(name, func(t *testing.T) {
			e := newWithClient(testCfg(), &recordingK8s{})
			e.admitSpark = refuse
			requireSparkUnavailable(t, e.EnsureSparkClusterRunning(context.Background(), spec))
		})
	}
}
