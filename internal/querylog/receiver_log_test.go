package querylog

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// secretQuery stands for query text, which is customer data: SQL literals
// carry values.
const secretQuery = "SELECT 'card 4111-1111-1111-1111'"

// quotingInserter fails the way a database driver can: with an error whose
// message quotes the values it was inserting.
type quotingInserter struct{ fail bool }

func (q quotingInserter) Insert(_ context.Context, rows []Row) error {
	if !q.fail {
		return nil
	}
	var text string
	for _, r := range rows {
		if s, ok := r["query_text"].(string); ok {
			text = s
		}
	}
	return errors.New(`insert failed near "` + text + `"`)
}

// The service's own log is operations telemetry, which a cluster log agent
// typically ships off to an operations platform; query text must never
// reach it, on success or on any refusal, even at debug level.
func TestReceiverNeverLogsQueryText(t *testing.T) {
	for name, tc := range map[string]struct {
		fail bool
		body func(t *testing.T) []byte
		want int
	}{
		"stored": {
			body: func(t *testing.T) []byte { return protoGzip.body(t, requestWithQueryText(secretQuery)) },
			want: http.StatusOK,
		},
		"database refuses": {
			fail: true,
			body: func(t *testing.T) []byte { return protoGzip.body(t, requestWithQueryText(secretQuery)) },
			want: http.StatusServiceUnavailable,
		},
		"undecodable body": {
			body: func(*testing.T) []byte { return gzipped(t, []byte("not protobuf "+secretQuery)) },
			want: http.StatusBadRequest,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var logged bytes.Buffer
			log := slog.New(slog.NewJSONHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
			srv := httptest.NewServer(NewHandler(quotingInserter{fail: tc.fail}, log))
			t.Cleanup(srv.Close)

			r := post(t, http.MethodPost, srv.URL+"/v1/logs",
				map[string]string{"Content-Type": protoGzip.contentType, "Content-Encoding": "gzip"}, tc.body(t))
			if r.status != tc.want {
				t.Fatalf("status = %d, want %d", r.status, tc.want)
			}
			if logged.Len() == 0 {
				t.Fatal("the handler logged nothing; the check below would pass vacuously")
			}
			if strings.Contains(logged.String(), "4111-1111") {
				t.Errorf("the service's log carries query text:\n%s", logged.String())
			}
		})
	}
}
