package k8sclient

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testToken = "test-token-abc"

// newTestClient wires a Client at srv via NewWithBaseURL, the same seam
// ALL-163's reconciler tests use.
func newTestClient(srv *httptest.Server) *Client {
	// A dedicated Transport per client: tests run with t.Parallel(), and
	// httptest.Server.Close() calls http.DefaultTransport.CloseIdleConnections()
	// — sharing the default transport let one test's server teardown sever
	// another test's in-flight connection.
	return NewWithBaseURL(srv.URL, testToken, &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}})
}

func TestNewFromFiles(t *testing.T) {
	t.Parallel()

	t.Run("missing token file", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		caPath := filepath.Join(dir, "ca.crt")
		if err := os.WriteFile(caPath, []byte("ca"), 0o600); err != nil {
			t.Fatalf("write ca: %v", err)
		}
		_, err := newFromFiles("https://example.com", filepath.Join(dir, "missing-token"), caPath)
		if err == nil {
			t.Fatal("expected error for missing token file, got nil")
		}
	})

	t.Run("missing CA file", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "token")
		if err := os.WriteFile(tokenPath, []byte(testToken), 0o600); err != nil {
			t.Fatalf("write token: %v", err)
		}
		_, err := newFromFiles("https://example.com", tokenPath, filepath.Join(dir, "missing-ca"))
		if err == nil {
			t.Fatal("expected error for missing CA file, got nil")
		}
	})

	t.Run("token whitespace trimmed", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "token")
		caPath := filepath.Join(dir, "ca.crt")
		if err := os.WriteFile(tokenPath, []byte("  "+testToken+"\n"), 0o600); err != nil {
			t.Fatalf("write token: %v", err)
		}
		if err := os.WriteFile(caPath, []byte("ca"), 0o600); err != nil {
			t.Fatalf("write ca: %v", err)
		}
		c, err := newFromFiles("https://example.com", tokenPath, caPath)
		if err != nil {
			t.Fatalf("newFromFiles: %v", err)
		}
		if c.token != testToken {
			t.Errorf("token = %q, want %q", c.token, testToken)
		}
	})

	t.Run("happy path against a TLS server using the server's own cert as CA", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		dir := t.TempDir()
		tokenPath := filepath.Join(dir, "token")
		caPath := filepath.Join(dir, "ca.crt")
		if err := os.WriteFile(tokenPath, []byte(testToken), 0o600); err != nil {
			t.Fatalf("write token: %v", err)
		}
		caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
			t.Fatalf("write ca: %v", err)
		}

		c, err := NewFromFiles(srv.URL, tokenPath, caPath)
		if err != nil {
			t.Fatalf("NewFromFiles: %v", err)
		}
		if tr, ok := c.httpClient.Transport.(*http.Transport); !ok || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("TLS MinVersion = %v, want TLS 1.2", c.httpClient.Transport)
		}
		if c.httpClient.Timeout != 15*time.Second {
			t.Errorf("httpClient.Timeout = %v, want 15s", c.httpClient.Timeout)
		}
		if c.watchClient.Timeout != 0 {
			t.Errorf("watchClient.Timeout = %v, want 0", c.watchClient.Timeout)
		}

		_, status, err := c.Get(context.Background(), "/healthz")
		if err != nil {
			t.Fatalf("Get: %v (CA pool not wired into transport)", err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200", status)
		}
	})
}

func TestNewWithBaseURL(t *testing.T) {
	t.Parallel()

	httpClient := &http.Client{Timeout: 3 * time.Second}
	c := NewWithBaseURL("https://example.com", testToken, httpClient)

	if c.httpClient != httpClient {
		t.Error("httpClient should be the passed client")
	}
	if c.watchClient.Timeout != 0 {
		t.Errorf("watchClient.Timeout = %v, want 0 even though the passed client had a timeout", c.watchClient.Timeout)
	}
	if c.watchClient.Transport != httpClient.Transport {
		t.Error("watchClient should share the passed client's Transport")
	}
}

func TestClient_Get(t *testing.T) {
	t.Parallel()

	t.Run("success", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("method = %s, want GET", r.Method)
			}
			if r.URL.Path != "/api/v1/pods" {
				t.Errorf("path = %s, want /api/v1/pods", r.URL.Path)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
				t.Errorf("Authorization = %q, want %q", got, "Bearer "+testToken)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		c := newTestClient(srv)
		body, status, err := c.Get(context.Background(), "/api/v1/pods")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if status != http.StatusOK {
			t.Errorf("status = %d, want 200", status)
		}
		if string(body) != `{"ok":true}` {
			t.Errorf("body = %q, want %q", body, `{"ok":true}`)
		}
	})

	t.Run("transport error on closed server", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		c := newTestClient(srv)
		_, _, err := c.Get(context.Background(), "/anything")
		if err == nil {
			t.Fatal("expected a transport error against a closed server, got nil")
		}
	})

	t.Run("request construction error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		c := newTestClient(srv)
		_, _, err := c.Get(context.Background(), "/\x7f")
		if err == nil {
			t.Fatal("expected a request-construction error for a control character in the path, got nil")
		}
	})
}

func TestClient_Post(t *testing.T) {
	t.Parallel()

	t.Run("success", func(t *testing.T) {
		t.Parallel()
		const reqBody = `{"spec":"warehouse"}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("method = %s, want POST", r.Method)
			}
			if r.URL.Path != "/api/v1/namespaces/dp/pods" {
				t.Errorf("path = %s, want /api/v1/namespaces/dp/pods", r.URL.Path)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
				t.Errorf("Authorization = %q, want %q", got, "Bearer "+testToken)
			}
			if got := r.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q, want application/json", got)
			}
			got, _ := io.ReadAll(r.Body)
			if string(got) != reqBody {
				t.Errorf("body = %q, want %q", got, reqBody)
			}
			w.WriteHeader(http.StatusCreated)
		}))
		defer srv.Close()

		c := newTestClient(srv)
		status, err := c.Post(context.Background(), "/api/v1/namespaces/dp/pods", []byte(reqBody))
		if err != nil {
			t.Fatalf("Post: %v", err)
		}
		if status != http.StatusCreated {
			t.Errorf("status = %d, want 201", status)
		}
	})

	t.Run("transport error on closed server", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		c := newTestClient(srv)
		_, err := c.Post(context.Background(), "/anything", nil)
		if err == nil {
			t.Fatal("expected a transport error against a closed server, got nil")
		}
	})

	t.Run("request construction error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		c := newTestClient(srv)
		_, err := c.Post(context.Background(), "/\x7f", nil)
		if err == nil {
			t.Fatal("expected a request-construction error for a control character in the path, got nil")
		}
	})
}

func TestClient_Delete(t *testing.T) {
	t.Parallel()

	t.Run("status codes", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			status  int
			wantErr bool
		}{
			{http.StatusOK, false},
			{http.StatusAccepted, false},
			{http.StatusNoContent, false},
			{http.StatusNotFound, false},
			{http.StatusForbidden, true},
			{http.StatusInternalServerError, true},
		}
		for _, tc := range cases {
			t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodDelete {
						t.Errorf("method = %s, want DELETE", r.Method)
					}
					if r.URL.Path != "/api/v1/pods/foo" {
						t.Errorf("path = %s, want /api/v1/pods/foo", r.URL.Path)
					}
					if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
						t.Errorf("Authorization = %q, want %q", got, "Bearer "+testToken)
					}
					w.WriteHeader(tc.status)
				}))
				defer srv.Close()

				c := newTestClient(srv)
				err := c.Delete(context.Background(), "/api/v1/pods/foo")
				if tc.wantErr && err == nil {
					t.Errorf("status %d: expected error, got nil", tc.status)
				}
				if !tc.wantErr && err != nil {
					t.Errorf("status %d: expected nil, got %v", tc.status, err)
				}
			})
		}
	})

	t.Run("transport error on closed server", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		c := newTestClient(srv)
		if err := c.Delete(context.Background(), "/anything"); err == nil {
			t.Fatal("expected a transport error against a closed server, got nil")
		}
	})

	t.Run("request construction error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		c := newTestClient(srv)
		if err := c.Delete(context.Background(), "/\x7f"); err == nil {
			t.Fatal("expected a request-construction error for a control character in the path, got nil")
		}
	})
}

func TestClient_Patch(t *testing.T) {
	t.Parallel()

	t.Run("status codes", func(t *testing.T) {
		t.Parallel()
		const reqBody = `{"spec":{"replicas":2}}`
		cases := []struct {
			status  int
			wantErr bool
		}{
			{http.StatusOK, false},
			{http.StatusCreated, false},
			{http.StatusNoContent, false},
			{http.StatusBadRequest, true},
			{http.StatusInternalServerError, true},
		}
		for _, tc := range cases {
			t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodPatch {
						t.Errorf("method = %s, want PATCH", r.Method)
					}
					if r.URL.Path != "/api/v1/pods/foo" {
						t.Errorf("path = %s, want /api/v1/pods/foo", r.URL.Path)
					}
					if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
						t.Errorf("Authorization = %q, want %q", got, "Bearer "+testToken)
					}
					if got := r.Header.Get("Content-Type"); got != "application/merge-patch+json" {
						t.Errorf("Content-Type = %q, want application/merge-patch+json", got)
					}
					got, _ := io.ReadAll(r.Body)
					if string(got) != reqBody {
						t.Errorf("body = %q, want %q", got, reqBody)
					}
					w.WriteHeader(tc.status)
				}))
				defer srv.Close()

				c := newTestClient(srv)
				err := c.Patch(context.Background(), "/api/v1/pods/foo", []byte(reqBody))
				if tc.wantErr && err == nil {
					t.Errorf("status %d: expected error, got nil", tc.status)
				}
				if !tc.wantErr && err != nil {
					t.Errorf("status %d: expected nil, got %v", tc.status, err)
				}
			})
		}
	})

	t.Run("transport error on closed server", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		c := newTestClient(srv)
		if err := c.Patch(context.Background(), "/anything", nil); err == nil {
			t.Fatal("expected a transport error against a closed server, got nil")
		}
	})

	t.Run("request construction error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		c := newTestClient(srv)
		if err := c.Patch(context.Background(), "/\x7f", nil); err == nil {
			t.Fatal("expected a request-construction error for a control character in the path, got nil")
		}
	})
}

func TestWatchURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		base string
		path string
		want string
	}{
		{"no existing query", "https://example.com", "/api/v1/pods", "https://example.com/api/v1/pods?watch=1"},
		{"existing query", "https://example.com", "/api/v1/pods?labelSelector=app%3Dtrino", "https://example.com/api/v1/pods?labelSelector=app%3Dtrino&watch=1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := watchURL(tc.base, tc.path); got != tc.want {
				t.Errorf("watchURL(%q, %q) = %q, want %q", tc.base, tc.path, got, tc.want)
			}
		})
	}
}

func TestClient_Watch(t *testing.T) {
	t.Parallel()

	t.Run("query building and headers", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name      string
			path      string
			wantQuery string
		}{
			{"no existing query", "/api/v1/pods", "watch=1"},
			{"existing query", "/api/v1/pods?labelSelector=app%3Dtrino", "labelSelector=app%3Dtrino&watch=1"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var gotRawQuery, gotAccept string
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gotRawQuery = r.URL.RawQuery
					gotAccept = r.Header.Get("Accept")
					w.WriteHeader(http.StatusOK)
				}))
				defer srv.Close()

				c := newTestClient(srv)
				err := c.Watch(context.Background(), tc.path, func(WatchEvent) error { return nil })
				if !errors.Is(err, io.EOF) {
					t.Fatalf("Watch: %v, want io.EOF", err)
				}
				if gotRawQuery != tc.wantQuery {
					t.Errorf("raw query = %q, want %q", gotRawQuery, tc.wantQuery)
				}
				if gotAccept != "application/json" {
					t.Errorf("Accept = %q, want application/json", gotAccept)
				}
			})
		}
	})

	t.Run("non-200 returns status and trimmed body", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("  not authorized  \n"))
		}))
		defer srv.Close()

		c := newTestClient(srv)
		err := c.Watch(context.Background(), "/api/v1/pods", func(WatchEvent) error { return nil })
		if err == nil {
			t.Fatal("expected an error for a non-200 response, got nil")
		}
		if !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "not authorized") {
			t.Errorf("error = %q, want it to contain 403 and the trimmed body", err.Error())
		}
	})

	t.Run("streams events in order", func(t *testing.T) {
		t.Parallel()
		const stream = `{"type":"ADDED","object":{"a":1}}` + "\n" +
			`{"type":"MODIFIED","object":{"a":2}}` + "\n"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(stream))
		}))
		defer srv.Close()

		c := newTestClient(srv)
		var got []string
		err := c.Watch(context.Background(), "/api/v1/pods", func(evt WatchEvent) error {
			got = append(got, evt.Type)
			return nil
		})
		if !errors.Is(err, io.EOF) {
			t.Fatalf("Watch: %v, want io.EOF", err)
		}
		if strings.Join(got, ",") != "ADDED,MODIFIED" {
			t.Errorf("events = %v, want [ADDED MODIFIED]", got)
		}
	})

	t.Run("handler error stops the stream and is returned", func(t *testing.T) {
		t.Parallel()
		const stream = `{"type":"ADDED","object":{"a":1}}` + "\n" +
			`{"type":"MODIFIED","object":{"a":2}}` + "\n"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(stream))
		}))
		defer srv.Close()

		wantErr := errors.New("handler stop")
		c := newTestClient(srv)
		calls := 0
		err := c.Watch(context.Background(), "/api/v1/pods", func(_ WatchEvent) error {
			calls++
			return wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("Watch: %v, want %v", err, wantErr)
		}
		if calls != 1 {
			t.Errorf("handler called %d times, want 1 (stops on first error)", calls)
		}
	})

	t.Run("ctx cancel terminates a blocking stream", func(t *testing.T) {
		t.Parallel()
		firstEventSent := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher, ok := w.(http.Flusher)
			if !ok {
				t.Error("ResponseWriter does not support flushing")
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"ADDED","object":{"a":1}}` + "\n"))
			flusher.Flush()
			close(firstEventSent)
			<-r.Context().Done() // block until the client cancels
		}))
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		c := newTestClient(srv)

		done := make(chan error, 1)
		go func() {
			done <- c.Watch(ctx, "/api/v1/pods", func(WatchEvent) error { return nil })
		}()

		<-firstEventSent
		cancel()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected an error from the cancelled stream, got nil")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Watch did not return after ctx cancel")
		}
	})

	t.Run("transport error on closed server", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		c := newTestClient(srv)
		err := c.Watch(context.Background(), "/anything", func(WatchEvent) error { return nil })
		if err == nil {
			t.Fatal("expected a transport error against a closed server, got nil")
		}
	})

	t.Run("request construction error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		c := newTestClient(srv)
		err := c.Watch(context.Background(), "/\x7f", func(WatchEvent) error { return nil })
		if err == nil {
			t.Fatal("expected a request-construction error for a control character in the path, got nil")
		}
	})
}

func TestPut(t *testing.T) {
	t.Parallel()

	t.Run("sends PUT with bearer token and json content type", func(t *testing.T) {
		t.Parallel()
		var gotMethod, gotAuth, gotCT, gotBody string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotAuth = r.Header.Get("Authorization")
			gotCT = r.Header.Get("Content-Type")
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := newTestClient(srv)
		st, err := c.Put(context.Background(), "/apis/test/v1/items/a/status", []byte(`{"status":{"ok":true}}`))
		if err != nil {
			t.Fatalf("Put: %v", err)
		}
		if st != http.StatusOK || gotMethod != http.MethodPut || gotAuth != "Bearer "+testToken || gotCT != "application/json" || gotBody != `{"status":{"ok":true}}` {
			t.Fatalf("unexpected PUT: st=%d method=%s auth=%s ct=%s body=%s", st, gotMethod, gotAuth, gotCT, gotBody)
		}
	})

	t.Run("transport and request construction errors", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()
		c := newTestClient(srv)
		if _, err := c.Put(context.Background(), "/x", []byte(`{}`)); err == nil {
			t.Fatal("expected transport error")
		}
		if _, err := c.Put(context.Background(), "/\x7f", []byte(`{}`)); err == nil {
			t.Fatal("expected request construction error")
		}
	})
}

type authInjectingRoundTripper struct {
	base  http.RoundTripper
	value string
}

func (rt *authInjectingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") != "" {
		return rt.base.RoundTrip(req)
	}
	cloned := req.Clone(req.Context())
	cloned.Header.Set("Authorization", rt.value)
	return rt.base.RoundTrip(cloned)
}

func invokeAllMethods(t *testing.T, c *Client) {
	t.Helper()
	ctx := context.Background()
	if _, _, err := c.Get(ctx, "/get"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if _, err := c.Post(ctx, "/post", []byte(`{}`)); err != nil {
		t.Fatalf("Post: %v", err)
	}
	if _, err := c.Put(ctx, "/put", []byte(`{}`)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := c.Patch(ctx, "/patch", []byte(`{}`)); err != nil {
		t.Fatalf("Patch: %v", err)
	}
	if err := c.Delete(ctx, "/delete"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := c.Watch(ctx, "/watch", func(WatchEvent) error { return nil }); !errors.Is(err, io.EOF) {
		t.Fatalf("Watch: %v, want io.EOF", err)
	}
}

func TestClient_EmptyTokenAuthorization(t *testing.T) {
	t.Parallel()

	t.Run("omits Authorization header when token is empty", func(t *testing.T) {
		t.Parallel()
		var seenPaths []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
			if vals := r.Header.Values("Authorization"); len(vals) != 0 {
				t.Errorf("%s %s: Authorization = %v, want absent", r.Method, r.URL.Path, vals)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := NewWithBaseURL(srv.URL, "", &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}})
		invokeAllMethods(t, c)
		if len(seenPaths) != 6 {
			t.Fatalf("expected 6 requests, got %d (%v)", len(seenPaths), seenPaths)
		}
	})

	t.Run("preserves transport-injected Authorization when token is empty", func(t *testing.T) {
		t.Parallel()
		const wantAuth = "Bearer transport-supplied-token"
		var seenPaths []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
			if got := r.Header.Get("Authorization"); got != wantAuth {
				t.Errorf("%s %s: Authorization = %q, want %q", r.Method, r.URL.Path, got, wantAuth)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		rt := &authInjectingRoundTripper{
			base:  &http.Transport{},
			value: wantAuth,
		}
		c := NewWithBaseURL(srv.URL, "", &http.Client{Timeout: 5 * time.Second, Transport: rt})
		invokeAllMethods(t, c)
		if len(seenPaths) != 6 {
			t.Fatalf("expected 6 requests, got %d (%v)", len(seenPaths), seenPaths)
		}
	})
}

func TestClient_GetResponseDate(t *testing.T) {
	t.Parallel()

	t.Run("valid Date header and auth sent", func(t *testing.T) {
		t.Parallel()
		want := time.Date(2026, 12, 14, 20, 30, 0, 0, time.UTC)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("method = %s, want GET", r.Method)
			}
			if r.URL.Path != "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/compute/releases" {
				t.Errorf("path = %s", r.URL.Path)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
				t.Errorf("Authorization = %q, want %q", got, "Bearer "+testToken)
			}
			w.Header().Set("Date", want.Format(http.TimeFormat))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"items":[]}`))
		}))
		defer srv.Close()

		c := newTestClient(srv)
		got, err := c.GetResponseDate(context.Background(), "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/compute/releases")
		if err != nil {
			t.Fatalf("GetResponseDate: %v", err)
		}
		if !got.Equal(want) || got.Location() != time.UTC {
			t.Fatalf("got = %v (%s), want %v (UTC)", got, got.Location(), want)
		}
	})

	t.Run("missing Date header", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header()["Date"] = nil
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := newTestClient(srv)
		_, err := c.GetResponseDate(context.Background(), "/healthz")
		if err == nil || !strings.Contains(err.Error(), "response missing Date header") {
			t.Fatalf("err = %v, want missing Date header error", err)
		}
	})

	t.Run("invalid Date header", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Date", "not-a-valid-date")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := newTestClient(srv)
		_, err := c.GetResponseDate(context.Background(), "/healthz")
		if err == nil {
			t.Fatal("expected error for invalid Date header")
		}
	})

	t.Run("non-2xx status", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusMovedPermanently, http.StatusForbidden, http.StatusInternalServerError} {
			t.Run(strconv.Itoa(status), func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(status)
				}))
				defer srv.Close()

				c := newTestClient(srv)
				_, err := c.GetResponseDate(context.Background(), "/healthz")
				if err == nil || !strings.Contains(err.Error(), strconv.Itoa(status)) {
					t.Fatalf("status %d: err = %v, want status error", status, err)
				}
			})
		}
	})

	t.Run("transport error on closed server", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		c := newTestClient(srv)
		if _, err := c.GetResponseDate(context.Background(), "/healthz"); err == nil {
			t.Fatal("expected transport error against closed server")
		}
	})

	t.Run("request construction error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		c := newTestClient(srv)
		if _, err := c.GetResponseDate(context.Background(), "/\x7f"); err == nil {
			t.Fatal("expected request construction error")
		}
	})
}
