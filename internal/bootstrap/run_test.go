package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestMain_ConfigInvalid(t *testing.T) {
	prevLogger := slog.Default()
	defer slog.SetDefault(prevLogger)

	// Guarantee the very first required var LoadConfig checks is missing,
	// regardless of what's ambient in the test process's environment.
	t.Setenv("CONTROL_PLANE_URL", "")

	if got := Main(); got != 1 {
		t.Errorf("Main() = %d, want 1", got)
	}
}

func TestWireUsage_OpenFails(t *testing.T) {
	// A path inside a directory that doesn't exist fails bbolt's Open —
	// exec is unused on this branch, so nil is safe to pass here.
	cfg := Config{UsageBufferPath: filepath.Join(t.TempDir(), "missing-dir", "usage.db")}

	drainer, closer := wireUsage(context.Background(), cfg, nil)
	if drainer != nil {
		t.Errorf("drainer = %v, want nil", drainer)
	}
	if err := closer.Close(); err != nil {
		t.Errorf("closer.Close() = %v, want nil (nopCloser)", err)
	}
}

func TestWireSpecStore_Unconfigured(t *testing.T) {
	if got := wireSpecStore(Config{}, nil); got != nil {
		t.Errorf("wireSpecStore(unconfigured) = %v, want nil", got)
	}
}

func TestWireDesiredState_NoSpecStore(t *testing.T) {
	applier, reporter := wireDesiredState(context.Background(), Config{}, nil, nil)
	if applier != nil {
		t.Errorf("applier = %v, want nil", applier)
	}
	if reporter != nil {
		t.Errorf("reporter = %v, want nil", reporter)
	}
}

// fakeHealthChecker is a healthChecker double so healthzHandler can be
// tested without a real *connector.Connector.
type fakeHealthChecker struct {
	connected bool
}

func (f fakeHealthChecker) IsConnected() bool { return f.connected }

func TestHealthzHandler(t *testing.T) {
	tests := []struct {
		name       string
		connected  bool
		wantStatus int
	}{
		{name: "connected reports OK", connected: true, wantStatus: http.StatusOK},
		{name: "disconnected reports unavailable", connected: false, wantStatus: http.StatusServiceUnavailable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := healthzHandler(fakeHealthChecker{connected: tt.connected})

			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
			rec := httptest.NewRecorder()
			handler(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}

func TestNewHealthMux(t *testing.T) {
	mux := newHealthMux(fakeHealthChecker{connected: true})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestLogHealthServerError(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantLogged bool
	}{
		{name: "nil is not logged", err: nil, wantLogged: false},
		{name: "ErrServerClosed is not logged", err: http.ErrServerClosed, wantLogged: false},
		{name: "other error is logged", err: errors.New("bind: address already in use"), wantLogged: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			prevLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			defer slog.SetDefault(prevLogger)

			logHealthServerError(tt.err)

			gotLogged := buf.Len() > 0
			if gotLogged != tt.wantLogged {
				t.Errorf("logged = %v (output %q), want %v", gotLogged, buf.String(), tt.wantLogged)
			}
		})
	}
}
