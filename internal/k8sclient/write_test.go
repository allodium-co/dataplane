package k8sclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWritesReturnStatusAndBody(t *testing.T) {
	t.Parallel()
	payload := []byte(`{"a":1}`)
	cases := []struct {
		name  string
		write func(ctx context.Context, c *Client, path string) ([]byte, int, error)
		want  string
	}{
		{"post", func(ctx context.Context, c *Client, path string) ([]byte, int, error) {
			return c.PostWithResponse(ctx, path, payload)
		}, `POST /x application/json {"a":1}`},
		{"put", func(ctx context.Context, c *Client, path string) ([]byte, int, error) {
			return c.PutWithResponse(ctx, path, payload)
		}, `PUT /x application/json {"a":1}`},
		{"forced apply", func(ctx context.Context, c *Client, path string) ([]byte, int, error) {
			return c.ServerSideApply(ctx, path, payload, ApplyOptions{FieldManager: "me", Force: true})
		}, `PATCH /x?fieldManager=me&force=true application/apply-patch+yaml {"a":1}`},
		{"unforced apply", func(ctx context.Context, c *Client, path string) ([]byte, int, error) {
			return c.ServerSideApply(ctx, path, payload, ApplyOptions{FieldManager: "me"})
		}, `PATCH /x?fieldManager=me&force=false application/apply-patch+yaml {"a":1}`},
		{"JSON patch", func(ctx context.Context, c *Client, path string) ([]byte, int, error) {
			return c.JSONPatch(ctx, path, payload, "me")
		}, `PATCH /x?fieldManager=me application/json-patch+json {"a":1}`},
		{"dry-run JSON patch", func(ctx context.Context, c *Client, path string) ([]byte, int, error) {
			return c.JSONPatchDryRun(ctx, path, payload, "me")
		}, `PATCH /x?dryRun=All&fieldManager=me application/json-patch+json {"a":1}`},
		{"delete", func(ctx context.Context, c *Client, path string) ([]byte, int, error) {
			return c.DeleteWithOptions(ctx, path, DeleteOptions{PropagationPolicy: "Background", UID: "u"})
		}, `DELETE /x application/json {"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":"u"},"propagationPolicy":"Background"}`},
		{"plain delete", func(ctx context.Context, c *Client, path string) ([]byte, int, error) {
			return c.DeleteWithOptions(ctx, path, DeleteOptions{})
		}, `DELETE /x application/json {"apiVersion":"v1","kind":"DeleteOptions"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				got = r.Method + " " + r.URL.RequestURI() + " " + r.Header.Get("Content-Type") + " " + string(body)
				if r.Header.Get("Authorization") != "Bearer "+testToken {
					t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
				}
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte("refused"))
			}))
			client := newTestClient(srv)
			body, status, err := tc.write(t.Context(), client, "/x")
			if err != nil || status != http.StatusConflict || string(body) != "refused" {
				t.Errorf("response = %q, %d, %v", body, status, err)
			}
			if got != tc.want {
				t.Errorf("request = %s, want %s", got, tc.want)
			}
			if _, _, err := tc.write(t.Context(), client, "/\x7f"); err == nil {
				t.Error("an invalid path was accepted")
			}
			srv.Close()
			if _, _, err := tc.write(t.Context(), client, "/x"); err == nil {
				t.Error("an unreachable server was not reported")
			}
		})
	}
}
