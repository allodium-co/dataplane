package specwatch

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"
)

const (
	testNS       = "allodium-compute"
	testName     = "default"
	testTokenOne = "replica-token-one-7f3a" //nolint:gosec // a test fixture, not a credential
	testTokenTwo = "replica-token-two-91c4" //nolint:gosec // a test fixture, not a credential

	objPath  = "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + testNS + "/clusterspecs/" + testName
	collPath = "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + testNS + "/clusterspecs"

	// wait bounds every wait for something the Watcher should do promptly.
	wait = 5 * time.Second
)

// fakeAPI is a Kubernetes API server holding one ClusterSpec. Each watch
// request becomes a watchStream the test drives event by event. Error
// answers echo the caller's Authorization header, so a test can prove a
// response body never reaches the log.
type fakeAPI struct {
	srv     *httptest.Server
	streams chan *watchStream

	mu         sync.Mutex
	obj        map[string]any // nil answers 404
	getCodes   []int          // answers for the next GETs, in order, before obj is served
	watchCodes []int          // the same for watches
	gets       int
	bearers    []string
	unexpected []string
}

type watchStream struct {
	query  url.Values
	bearer string
	events chan []byte
	end    chan struct{}
}

func newFakeAPI(t *testing.T, obj map[string]any) *fakeAPI {
	t.Helper()
	f := &fakeAPI{obj: obj, streams: make(chan *watchStream, 64)}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	// The untrusted-certificate test fails handshakes on purpose.
	f.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.srv.StartTLS()
	t.Cleanup(func() {
		f.srv.CloseClientConnections()
		f.srv.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.unexpected) > 0 {
			t.Errorf("unexpected requests: %v", f.unexpected)
		}
	})
	return f
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == objPath && len(q) == 0:
		f.serveGet(w, r)
	case r.Method == http.MethodGet && r.URL.Path == collPath && q.Get("watch") == "1":
		f.serveWatch(w, r)
	default:
		f.mu.Lock()
		f.unexpected = append(f.unexpected, r.Method+" "+r.URL.String())
		f.mu.Unlock()
		http.Error(w, "unexpected request", http.StatusBadRequest)
	}
}

// popCode returns the next scripted status from codes, or 0.
func popCode(codes *[]int) int {
	if len(*codes) == 0 {
		return 0
	}
	c := (*codes)[0]
	*codes = (*codes)[1:]
	return c
}

func (f *fakeAPI) serveGet(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	f.bearers = append(f.bearers, r.Header.Get("Authorization"))
	if code := popCode(&f.getCodes); code != 0 {
		http.Error(w, "refused: "+r.Header.Get("Authorization"), code)
		return
	}
	if f.obj == nil {
		http.Error(w, `{"kind":"Status","code":404}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(f.obj)
}

func (f *fakeAPI) serveWatch(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.bearers = append(f.bearers, r.Header.Get("Authorization"))
	code := popCode(&f.watchCodes)
	f.mu.Unlock()
	if code != 0 {
		http.Error(w, "refused: "+r.Header.Get("Authorization"), code)
		return
	}
	s := &watchStream{query: r.URL.Query(), bearer: r.Header.Get("Authorization"), events: make(chan []byte), end: make(chan struct{})}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	f.streams <- s
	for {
		select {
		case b := <-s.events:
			_, _ = w.Write(b)
			w.(http.Flusher).Flush()
		case <-s.end:
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (f *fakeAPI) setObj(obj map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.obj = obj
}

func (f *fakeAPI) getCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets
}

func (f *fakeAPI) lastBearer() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bearers[len(f.bearers)-1]
}

// nextWatch waits for the Watcher's next watch request.
func (f *fakeAPI) nextWatch(t *testing.T) *watchStream {
	t.Helper()
	select {
	case s := <-f.streams:
		return s
	case <-time.After(wait):
		t.Fatal("no watch request")
		return nil
	}
}

// noWatch asserts no watch request arrives within d.
func (f *fakeAPI) noWatch(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case s := <-f.streams:
		t.Fatalf("unexpected watch request: %v", s.query)
	case <-time.After(d):
	}
}

func (s *watchStream) send(t *testing.T, typ string, obj any) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"type": typ, "object": obj})
	if err != nil {
		t.Fatal(err)
	}
	s.raw(t, append(b, '\n'))
}

func (s *watchStream) raw(t *testing.T, b []byte) {
	t.Helper()
	select {
	case s.events <- b:
	case <-time.After(wait):
		t.Fatal("the watch stream is not being read")
	}
}

func (s *watchStream) close() { close(s.end) }

func (f *fakeAPI) caFile(t *testing.T) string {
	t.Helper()
	return writeFile(t, "ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw})))
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func clusterSpec(rv string, accounts ...clusterspec.ServiceAccountSpec) map[string]any {
	return map[string]any{
		"apiVersion": "lakehouse.allodium.dev/v1alpha1",
		"kind":       "ClusterSpec",
		"metadata":   map[string]any{"name": testName, "namespace": testNS, "resourceVersion": rv},
		"spec":       map[string]any{"warehouses": []any{}, "serviceAccounts": accounts},
	}
}

func account(id string, enabled bool) clusterspec.ServiceAccountSpec {
	return clusterspec.ServiceAccountSpec{
		ClientID:    id,
		DisplayName: id,
		Enabled:     enabled,
		Secrets: []clusterspec.ServiceAccountSecret{{
			Alg:          clusterspec.SecretHashHMACSHA256,
			Salt:         bytes.Repeat([]byte{1}, 16),
			Hash:         bytes.Repeat([]byte{2}, 32),
			NeverExpires: true,
		}},
	}
}

// recorder collects what Run hands its consumer.
type recorder struct {
	applies  chan []clusterspec.ServiceAccountSpec
	confirms chan struct{}
}

func newRecorder() *recorder {
	return &recorder{applies: make(chan []clusterspec.ServiceAccountSpec, 256), confirms: make(chan struct{}, 256)}
}

func (r *recorder) apply(a []clusterspec.ServiceAccountSpec) { r.applies <- a }
func (r *recorder) confirm()                                 { r.confirms <- struct{}{} }

func (r *recorder) nextApply(t *testing.T) []clusterspec.ServiceAccountSpec {
	t.Helper()
	select {
	case a := <-r.applies:
		return a
	case <-time.After(wait):
		t.Fatal("apply was not called")
		return nil
	}
}

func (r *recorder) noApply(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case a := <-r.applies:
		t.Fatalf("unexpected apply(%v)", a)
	case <-time.After(d):
	}
}

func (r *recorder) nextConfirm(t *testing.T) {
	t.Helper()
	select {
	case <-r.confirms:
	case <-time.After(wait):
		t.Fatal("confirm was not called")
	}
}

func (r *recorder) noConfirm(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case <-r.confirms:
		t.Fatal("unexpected confirm")
	case <-time.After(d):
	}
}

// syncBuffer is a log sink safe for the Watcher's goroutine and the test.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type harness struct {
	api       *fakeAPI
	rec       *recorder
	tokenFile string
	logs      *syncBuffer
	cancel    context.CancelFunc
	done      chan struct{}
}

// run starts a Watcher against api with test-sized intervals, adjusted by
// tweak, and stops it when the test ends.
func run(t *testing.T, api *fakeAPI, tweak func(*Watcher)) *harness {
	t.Helper()
	h := &harness{api: api, rec: newRecorder(), logs: &syncBuffer{}, done: make(chan struct{})}
	h.tokenFile = writeFile(t, "token", testTokenOne+"\n")
	w, err := New(Config{
		APIServer: api.srv.URL + "/",
		CAFile:    api.caFile(t),
		TokenFile: h.tokenFile,
		Namespace: testNS,
		Name:      testName,
		Logger:    slog.New(slog.NewTextHandler(h.logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	w.confirmEvery = time.Hour
	w.backoff = backoff{min: 5 * time.Millisecond, max: 20 * time.Millisecond, healthy: time.Hour}
	if tweak != nil {
		tweak(w)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() {
		defer close(h.done)
		w.Run(ctx, h.rec.apply, h.rec.confirm)
	}()
	t.Cleanup(func() { h.stop(t) })
	return h
}

// stop cancels Run and requires it to return promptly.
func (h *harness) stop(t *testing.T) {
	t.Helper()
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after its context was cancelled")
	}
}

func (h *harness) rotateToken(t *testing.T, token string) {
	t.Helper()
	if err := os.WriteFile(h.tokenFile, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
}

func clientIDs(a []clusterspec.ServiceAccountSpec) []string {
	ids := make([]string, 0, len(a))
	for _, s := range a {
		ids = append(ids, s.ClientID)
	}
	return ids
}

func requireIDs(t *testing.T, got []clusterspec.ServiceAccountSpec, want ...string) {
	t.Helper()
	if g := strings.Join(clientIDs(got), ","); g != strings.Join(want, ",") {
		t.Fatalf("apply got accounts [%s], want [%s]", g, strings.Join(want, ","))
	}
}

func TestInitialGetAppliesAndWatchesFromItsVersion(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true), account("svc-bi", false)))
	h := run(t, api, nil)

	got := h.rec.nextApply(t)
	requireIDs(t, got, "svc-etl", "svc-bi")
	if !got[0].Enabled || got[1].Enabled || len(got[0].Secrets) != 1 || got[0].Secrets[0].Salt[0] != 1 {
		t.Fatalf("accounts not decoded as written: %+v", got)
	}

	s := api.nextWatch(t)
	want := map[string]string{
		"watch":               "1",
		"fieldSelector":       "metadata.name=" + testName,
		"resourceVersion":     "5",
		"allowWatchBookmarks": "true",
		"timeoutSeconds":      "300",
	}
	for k, v := range want {
		if s.query.Get(k) != v {
			t.Errorf("watch query %s = %q, want %q (query %v)", k, s.query.Get(k), v, s.query)
		}
	}
	if s.bearer != "Bearer "+testTokenOne {
		t.Errorf("watch Authorization = %q", s.bearer)
	}
}

func TestMissingResourceAppliesNilAndWatchesFromNow(t *testing.T) {
	api := newFakeAPI(t, nil)
	h := run(t, api, nil)

	if got := h.rec.nextApply(t); got != nil {
		t.Fatalf("apply(%v) for an absent ClusterSpec, want apply(nil)", got)
	}
	s := api.nextWatch(t)
	if _, ok := s.query["resourceVersion"]; ok {
		t.Errorf("watch of an absent ClusterSpec carries resourceVersion %q; it should start from now", s.query.Get("resourceVersion"))
	}

	// Created after the list: the watch's ADDED is applied.
	s.send(t, "ADDED", clusterSpec("8", account("svc-etl", true)))
	requireIDs(t, h.rec.nextApply(t), "svc-etl")
}

func TestModifiedEventAppliesTheNewList(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	h := run(t, api, nil)
	h.rec.nextApply(t)
	s := api.nextWatch(t)

	s.send(t, "MODIFIED", clusterSpec("6", account("svc-etl", false)))
	got := h.rec.nextApply(t)
	requireIDs(t, got, "svc-etl")
	if got[0].Enabled {
		t.Fatal("the disable was not applied")
	}
}

func TestDeletedEventAppliesNil(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	h := run(t, api, nil)
	h.rec.nextApply(t)
	s := api.nextWatch(t)

	s.send(t, "DELETED", clusterSpec("6", account("svc-etl", true)))
	if got := h.rec.nextApply(t); got != nil {
		t.Fatalf("apply(%v) after DELETED, want apply(nil)", got)
	}
}

func TestBookmarkConfirms(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	h := run(t, api, nil)
	h.rec.nextApply(t)
	s := api.nextWatch(t)
	h.rec.noConfirm(t, 50*time.Millisecond)

	s.send(t, "BOOKMARK", map[string]any{"kind": "ClusterSpec", "metadata": map[string]any{"resourceVersion": "12"}})
	h.rec.nextConfirm(t)
	h.rec.noApply(t, 50*time.Millisecond)
}

func TestGoneErrorEventRelists(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	h := run(t, api, nil)
	h.rec.nextApply(t)
	s := api.nextWatch(t)

	api.setObj(clusterSpec("40", account("svc-etl", true), account("svc-new", true)))
	s.send(t, "ERROR", map[string]any{"kind": "Status", "code": 410, "reason": "Expired"})

	requireIDs(t, h.rec.nextApply(t), "svc-etl", "svc-new")
	if rv := api.nextWatch(t).query.Get("resourceVersion"); rv != "40" {
		t.Fatalf("the watch after a re-list starts at %q, want 40", rv)
	}
	if strings.Contains(h.logs.String(), "level=WARN") {
		t.Errorf("410 Gone is routine but was logged as a warning:\n%s", h.logs)
	}
}

func TestOtherErrorEventRelistsWithWarning(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	h := run(t, api, nil)
	h.rec.nextApply(t)
	api.nextWatch(t).send(t, "ERROR", map[string]any{"kind": "Status", "code": 500, "reason": "InternalError"})

	h.rec.nextApply(t)
	api.nextWatch(t)
	if !strings.Contains(h.logs.String(), "500 InternalError") {
		t.Errorf("the error event is not in the log:\n%s", h.logs)
	}
}

func TestStreamEndRelistsWithTheLatestVersion(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	h := run(t, api, nil)
	h.rec.nextApply(t)
	s := api.nextWatch(t)

	api.setObj(clusterSpec("9", account("svc-bi", true)))
	s.close()

	requireIDs(t, h.rec.nextApply(t), "svc-bi")
	if rv := api.nextWatch(t).query.Get("resourceVersion"); rv != "9" {
		t.Fatalf("the watch after a stream end starts at %q, want 9", rv)
	}
}

func TestTokenFileIsReadForEveryRequest(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5"))
	h := run(t, api, nil)
	h.rec.nextApply(t)
	s := api.nextWatch(t)
	if s.bearer != "Bearer "+testTokenOne {
		t.Fatalf("first watch Authorization = %q", s.bearer)
	}

	h.rotateToken(t, testTokenTwo)
	s.close()
	h.rec.nextApply(t)
	if b := api.lastBearer(); b != "Bearer "+testTokenTwo {
		t.Fatalf("the list after rotation sent %q, want the rotated token", b)
	}
	if b := api.nextWatch(t).bearer; b != "Bearer "+testTokenTwo {
		t.Fatalf("the watch after rotation sent %q, want the rotated token", b)
	}
}

func TestFailedListIsRetriedWithoutApplying(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	api.getCodes = []int{http.StatusInternalServerError, http.StatusForbidden}
	h := run(t, api, nil)

	requireIDs(t, h.rec.nextApply(t), "svc-etl")
	if n := api.getCount(); n != 3 {
		t.Fatalf("%d GETs, want 2 failed then 1 good", n)
	}
	h.rec.noApply(t, 50*time.Millisecond)
	if !strings.Contains(h.logs.String(), "answered 500") || !strings.Contains(h.logs.String(), "answered 403") {
		t.Errorf("the failed reads are not logged:\n%s", h.logs)
	}
}

func TestFailedWatchIsRetriedWithoutApplyingNil(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	api.watchCodes = []int{http.StatusForbidden}
	h := run(t, api, nil)

	// The refused watch costs a re-list, which applies the same state
	// again; it never applies an empty one.
	requireIDs(t, h.rec.nextApply(t), "svc-etl")
	requireIDs(t, h.rec.nextApply(t), "svc-etl")
	api.nextWatch(t)
	if !strings.Contains(h.logs.String(), "watch the ClusterSpec: the API server answered 403") {
		t.Errorf("the refused watch is not logged:\n%s", h.logs)
	}
}

func TestPeriodicRecheckConfirmsAnUnchangedState(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	h := run(t, api, func(w *Watcher) { w.confirmEvery = 20 * time.Millisecond })
	h.rec.nextApply(t)
	api.nextWatch(t)

	h.rec.nextConfirm(t)
	h.rec.nextConfirm(t)
	if n := api.getCount(); n < 3 {
		t.Fatalf("%d GETs; each confirmation should re-read the ClusterSpec", n)
	}
	h.rec.noApply(t, 50*time.Millisecond)
}

func TestPeriodicRecheckCatchesAChangeTheWatchMissed(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	h := run(t, api, func(w *Watcher) { w.confirmEvery = 20 * time.Millisecond })
	h.rec.nextApply(t)
	api.nextWatch(t)

	// The watch never reports this change.
	api.setObj(clusterSpec("6", account("svc-etl", false)))
	got := h.rec.nextApply(t)
	if got[0].Enabled {
		t.Fatal("the missed disable was not applied")
	}
	if rv := api.nextWatch(t).query.Get("resourceVersion"); rv != "6" {
		t.Fatalf("the watch restarted at %q, want 6", rv)
	}
}

func TestFailedRecheckDoesNotConfirm(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	// The list succeeds; the first re-read is refused.
	api.getCodes = []int{0, http.StatusServiceUnavailable}
	h := run(t, api, func(w *Watcher) {
		w.confirmEvery = 20 * time.Millisecond
		w.backoff = backoff{min: time.Hour, max: time.Hour, healthy: time.Hour}
	})
	h.rec.nextApply(t)
	api.nextWatch(t)

	h.rec.noConfirm(t, 200*time.Millisecond)
	h.rec.noApply(t, 0)
	if !strings.Contains(h.logs.String(), "answered 503") {
		t.Errorf("the failed re-read is not logged:\n%s", h.logs)
	}
}

func TestRecheckOfAnAbsentResourceConfirms(t *testing.T) {
	api := newFakeAPI(t, nil)
	h := run(t, api, func(w *Watcher) { w.confirmEvery = 20 * time.Millisecond })
	if got := h.rec.nextApply(t); got != nil {
		t.Fatalf("apply(%v), want nil", got)
	}
	api.nextWatch(t)

	h.rec.nextConfirm(t)
	h.rec.noApply(t, 50*time.Millisecond)
	api.noWatch(t, 0)
}

func TestUnusableEventsRelistWithoutApplying(t *testing.T) {
	cases := map[string]func(*testing.T, *watchStream){
		"malformed JSON":   func(t *testing.T, s *watchStream) { s.raw(t, []byte("{\"type\":\n")); s.close() },
		"unknown type":     func(t *testing.T, s *watchStream) { s.send(t, "SURPRISE", map[string]any{}) },
		"other resource":   func(t *testing.T, s *watchStream) { s.send(t, "MODIFIED", renamed("other")) },
		"bad accounts":     func(t *testing.T, s *watchStream) { s.send(t, "MODIFIED", badAccounts()) },
		"bad error status": func(t *testing.T, s *watchStream) { s.send(t, "ERROR", "not a status") },
		"oversized event": func(t *testing.T, s *watchStream) {
			s.send(t, "MODIFIED", clusterSpec("6", account("svc-"+strings.Repeat("a", 4096), true)))
		},
	}
	for name, breakStream := range cases {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
			h := run(t, api, func(w *Watcher) { w.maxEventBytes = 2048 })
			h.rec.nextApply(t)
			breakStream(t, api.nextWatch(t))

			// The only apply is the re-list's, with the state as listed.
			requireIDs(t, h.rec.nextApply(t), "svc-etl")
			api.nextWatch(t)
			if !strings.Contains(h.logs.String(), "level=WARN") {
				t.Errorf("the unusable event is not logged:\n%s", h.logs)
			}
		})
	}
}

func renamed(name string) map[string]any {
	o := clusterSpec("6")
	o["metadata"].(map[string]any)["name"] = name
	return o
}

func badAccounts() map[string]any {
	o := clusterSpec("6")
	o["spec"] = map[string]any{"serviceAccounts": []any{map[string]any{"clientId": "svc-x", "secrets": []any{map[string]any{"salt": "!!not base64"}}}}}
	return o
}

func TestOversizedObjectIsNotApplied(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	h := run(t, api, func(w *Watcher) { w.maxObjectBytes = 64 })

	h.rec.noApply(t, 100*time.Millisecond)
	api.noWatch(t, 0)
	if !strings.Contains(h.logs.String(), "unreadable ClusterSpec") {
		t.Errorf("the oversized object is not logged:\n%s", h.logs)
	}
}

func TestUntrustedServerCertificateIsRefused(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	w, err := New(Config{APIServer: api.srv.URL, CAFile: unrelatedCA(t), TokenFile: writeFile(t, "token", testTokenOne), Namespace: testNS, Name: testName, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.get(t.Context()); err == nil {
		t.Fatal("a server whose certificate is not from CAFile was trusted")
	}
	if api.getCount() != 0 {
		t.Fatal("a request reached the untrusted server")
	}
}

// unrelatedCA writes a self-signed CA that did not sign the fake's
// certificate. Every httptest TLS server shares one built-in certificate, so
// a second server's would not do.
func unrelatedCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "unrelated CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, "unrelated.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

func TestMissingTokenOrCAFileFailsTheRead(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5"))
	dir := t.TempDir()
	for name, cfg := range map[string]Config{
		"no token file": {TokenFile: filepath.Join(dir, "absent"), CAFile: api.caFile(t)},
		"empty token":   {TokenFile: writeFile(t, "token", " \n"), CAFile: api.caFile(t)},
		"no CA file":    {TokenFile: writeFile(t, "token", testTokenOne), CAFile: filepath.Join(dir, "absent")},
		"CA not PEM":    {TokenFile: writeFile(t, "token", testTokenOne), CAFile: writeFile(t, "ca", "nope")},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.APIServer, cfg.Namespace, cfg.Name = api.srv.URL, testNS, testName
			w, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.get(t.Context()); err == nil {
				t.Fatal("the read succeeded")
			}
		})
	}
	if api.getCount() != 0 {
		t.Fatal("a request was sent without a token or a verified server")
	}
}

func TestTokenAndResponseBodiesNeverReachTheLog(t *testing.T) {
	api := newFakeAPI(t, clusterSpec("5", account("svc-etl", true)))
	api.getCodes = []int{http.StatusUnauthorized, http.StatusInternalServerError}
	api.watchCodes = []int{http.StatusForbidden}
	h := run(t, api, nil)

	h.rec.nextApply(t) // after two refused lists
	h.rec.nextApply(t) // the re-list after the refused watch
	api.nextWatch(t).send(t, "ERROR", map[string]any{"code": 500, "reason": "InternalError", "message": "boom " + testTokenOne})
	h.rec.nextApply(t)
	h.stop(t)

	logs := h.logs.String()
	if strings.Count(logs, "level=WARN") < 4 {
		t.Fatalf("want a warning per failed read:\n%s", logs)
	}
	for _, leak := range []string{testTokenOne, "refused:", "boom"} {
		if strings.Contains(logs, leak) {
			t.Errorf("the log carries %q:\n%s", leak, logs)
		}
	}
}

func TestCancelStopsRunPromptly(t *testing.T) {
	t.Run("while watching", func(t *testing.T) {
		api := newFakeAPI(t, clusterSpec("5"))
		h := run(t, api, nil)
		h.rec.nextApply(t)
		api.nextWatch(t)
		h.stop(t)
	})
	t.Run("while backing off", func(t *testing.T) {
		api := newFakeAPI(t, nil)
		api.getCodes = []int{http.StatusInternalServerError}
		h := run(t, api, func(w *Watcher) { w.backoff = backoff{min: time.Hour, max: time.Hour, healthy: time.Hour} })
		deadline := time.Now().Add(wait)
		for api.getCount() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		h.stop(t)
	})
}

func TestNewValidatesConfig(t *testing.T) {
	good := Config{APIServer: "https://10.0.0.1:443", CAFile: "/ca", TokenFile: "/token", Namespace: testNS, Name: testName}
	cases := map[string]func(*Config){
		"plain http":    func(c *Config) { c.APIServer = "http://10.0.0.1" },
		"no host":       func(c *Config) { c.APIServer = "https://" },
		"unparseable":   func(c *Config) { c.APIServer = "https://[::1" },
		"no token file": func(c *Config) { c.TokenFile = "" },
		"no namespace":  func(c *Config) { c.Namespace = "" },
		"no name":       func(c *Config) { c.Name = "" },
		"no CA":         func(c *Config) { c.CAFile = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := good
			mutate(&c)
			if _, err := New(c); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, err := New(good); err != nil {
		t.Fatalf("a good config was refused: %v", err)
	}
	withClient := good
	withClient.CAFile, withClient.HTTPClient = "", http.DefaultClient
	w, err := New(withClient)
	if err != nil || w.client != http.DefaultClient || w.log != slog.Default() {
		t.Fatalf("an HTTPClient should stand in for CAFile: %v", err)
	}
}

func TestBackoff(t *testing.T) {
	failed := errors.New("failed")
	b := backoff{min: time.Second, max: 4 * time.Second, healthy: 10 * time.Second}
	steps := []struct {
		err    error
		lasted time.Duration
		want   time.Duration
	}{
		{failed, 0, time.Second},
		{failed, 0, 2 * time.Second},
		{nil, time.Millisecond, 4 * time.Second}, // a stream that ended at once is not healthy
		{failed, 0, 4 * time.Second},
		{nil, time.Minute, 0},            // a long clean cycle restarts at once
		{failed, 0, time.Second},         // and resets the delay
		{failed, time.Hour, time.Second}, // a failure after a long run waits the minimum
		{failed, 0, 2 * time.Second},
	}
	for i, s := range steps {
		if got := b.after(s.err, s.lasted); got != s.want {
			t.Fatalf("step %d: after(%v, %v) = %v, want %v", i, s.err, s.lasted, got, s.want)
		}
	}
}
