package sparkgate

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
	"github.com/allodium-co/dataplane/internal/authz/polaris"
)

// The verifier's Polaris client is the gate's principal checker.
var _ PrincipalChecker = (*polaris.Client)(nil)

const (
	testBucket    = "lakehouse"
	testRegion    = "eu-central-1"
	testAccessKey = "AKIARETIREDSPARKKEY1"
	testSecretKey = "retired-spark-secret-never-logged"
	testPrincipal = "spark"
)

// fakePrincipals answers PrincipalExists with exists or err.
type fakePrincipals struct {
	exists bool
	err    error

	mu    sync.Mutex
	asked []string
}

func (f *fakePrincipals) PrincipalExists(_ context.Context, name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, name)
	return f.exists, f.err
}

// fakeS3 answers every request with status and body, and records the
// access key ID each request was signed with, after checking the
// signature the way S3 does: from the Host header it received.
type fakeS3 struct {
	t      *testing.T
	srv    *httptest.Server
	status int
	body   string
	hang   bool

	mu   sync.Mutex
	keys []string
}

func newFakeS3(t *testing.T, status int, body string) *fakeS3 {
	t.Helper()
	f := &fakeS3{t: t, status: status, body: body}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeS3) serve(w http.ResponseWriter, r *http.Request) {
	f.checkRequest(r)
	if f.hang {
		<-r.Context().Done()
		return
	}
	w.WriteHeader(f.status)
	_, _ = io.WriteString(w, f.body)
}

func (f *fakeS3) checkRequest(r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/"+testBucket || r.URL.RawQuery != probeQuery {
		f.t.Errorf("request = %s %s?%s, want GET /%s?%s", r.Method, r.URL.Path, r.URL.RawQuery, testBucket, probeQuery)
	}
	at, err := time.Parse(amzDateFormat, r.Header.Get("X-Amz-Date"))
	if err != nil {
		f.t.Errorf("x-amz-date: %v", err)
	}
	auth := r.Header.Get("Authorization")
	key, _, _ := strings.Cut(strings.TrimPrefix(auth, sigV4Algorithm+" Credential="), "/")
	f.mu.Lock()
	f.keys = append(f.keys, key)
	f.mu.Unlock()
	// Re-sign what arrived, with the secret S3 would look up for the key.
	again := &http.Request{
		Method: r.Method,
		URL:    &url.URL{Scheme: "http", Host: r.Host, Path: r.URL.Path, RawQuery: r.URL.RawQuery},
		Header: http.Header{},
	}
	signV4(again, credentials{accessKey: key, secretKey: secretFor(key)}, testRegion, at)
	if got := again.Header.Get("Authorization"); got != auth {
		f.t.Errorf("signature does not verify:\n got %s\nwant %s", auth, got)
	}
}

// secretFor is the secret of each key the tests write.
func secretFor(key string) string {
	if key == testAccessKey {
		return testSecretKey
	}
	return "rotated-secret"
}

func (f *fakeS3) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.keys...)
}

func s3Error(code string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><Error><Code>` + code + `</Code><Message>m</Message><RequestId>r</RequestId></Error>`
}

// keyDir writes the key as the Secret's mount holds it, with the trailing
// newline a hand-made Secret has.
func keyDir(t *testing.T, access, secret string) string {
	t.Helper()
	dir := t.TempDir()
	writeKey(t, dir, access, secret)
	return dir
}

func writeKey(t *testing.T, dir, access, secret string) {
	t.Helper()
	for name, v := range map[string]string{accessKeyFile: access, secretKeyFile: secret} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// setup is a gate over fakes, with a log the test can read.
type setup struct {
	principals *fakePrincipals
	s3         *fakeS3
	log        *bytes.Buffer
	cfg        Config
}

func newSetup(t *testing.T, s3Status int, s3Body string) *setup {
	t.Helper()
	s := &setup{principals: &fakePrincipals{}, s3: newFakeS3(t, s3Status, s3Body), log: &bytes.Buffer{}}
	s.cfg = Config{
		Principal:  testPrincipal,
		Principals: s.principals,
		RetiredKey: &RetiredKey{Endpoint: s.s3.srv.URL, Region: testRegion, Bucket: testBucket, Dir: keyDir(t, testAccessKey, testSecretKey)},
		Logger:     slog.New(slog.NewTextHandler(s.log, nil)),
	}
	return s
}

func (s *setup) gate(t *testing.T) *Gate {
	t.Helper()
	g, err := New(s.cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return g
}

// requireCode checks that err is the gate open (code "") or closed with
// code, and that nothing it returned or logged names the key.
func (s *setup) requireCode(t *testing.T, err error, code string) {
	t.Helper()
	var closed *ruleapp.UnavailableError
	switch {
	case code == "" && err != nil:
		t.Fatalf("err = %v, want the gate open", err)
	case code != "" && (!errors.As(err, &closed) || closed.Code != code || closed.Detail == ""):
		t.Fatalf("err = %#v, want an *UnavailableError with code %s", err, code)
	}
	text := s.log.String()
	if closed != nil {
		text += closed.Error() + closed.Detail
	}
	for _, secret := range []string{testAccessKey, testSecretKey} {
		if strings.Contains(text, secret) {
			t.Fatalf("the key reached the error or the log: %s", text)
		}
	}
}

// The checks run in order, and the first that fails decides; a later one
// is never made.
func TestRulesAllowed(t *testing.T) {
	tests := []struct {
		name       string
		edit       func(*setup)
		s3Status   int
		s3Body     string
		code       string
		principals bool // the principal was asked about
		probed     bool // the object store was asked
		logged     bool // a failed check was logged
	}{
		{name: "spark on", edit: func(s *setup) { s.cfg.SparkEnabled = true }, s3Status: 403, s3Body: s3Error("InvalidAccessKeyId"), code: ruleapp.CodeSparkEnabled},
		{name: "principal present", edit: func(s *setup) { s.principals.exists = true }, s3Status: 403, s3Body: s3Error("InvalidAccessKeyId"), code: ruleapp.CodeSparkPrincipalPresent, principals: true},
		{name: "principal unknown", edit: func(s *setup) { s.principals.err = errors.New("polaris: read principal: HTTP 503") }, s3Status: 403, s3Body: s3Error("InvalidAccessKeyId"), code: ruleapp.CodeSparkCheckFailed, principals: true, logged: true},
		{name: "no retired key", edit: func(s *setup) { s.cfg.RetiredKey = nil }, s3Status: 200, principals: true},
		{name: "key unknown to the store", s3Status: 403, s3Body: s3Error("InvalidAccessKeyId"), principals: true, probed: true},
		{name: "key secret rotated", s3Status: 403, s3Body: s3Error("SignatureDoesNotMatch"), principals: true, probed: true},
		{name: "key lists the bucket", s3Status: 200, s3Body: `<ListBucketResult><KeyCount>0</KeyCount></ListBucketResult>`, code: ruleapp.CodeSparkKeyLive, principals: true, probed: true},
		{name: "key authenticates, may not list", s3Status: 403, s3Body: s3Error("AccessDenied"), code: ruleapp.CodeSparkKeyLive, principals: true, probed: true},
		{name: "403 of another code", s3Status: 403, s3Body: s3Error("AllAccessDisabled"), code: ruleapp.CodeSparkCheckFailed, principals: true, probed: true, logged: true},
		{name: "403 without a document", s3Status: 403, s3Body: "Forbidden", code: ruleapp.CodeSparkCheckFailed, principals: true, probed: true, logged: true},
		{name: "403 cut off", s3Status: 403, s3Body: `<Error><Code>InvalidAccessKeyId`, code: ruleapp.CodeSparkCheckFailed, principals: true, probed: true, logged: true},
		{name: "403 past the read cap", s3Status: 403, s3Body: `<Error><Message>` + strings.Repeat("x", maxResponseBytes) + `</Message><Code>InvalidAccessKeyId</Code></Error>`, code: ruleapp.CodeSparkCheckFailed, principals: true, probed: true, logged: true},
		{name: "store error", s3Status: 500, s3Body: s3Error("InternalError"), code: ruleapp.CodeSparkCheckFailed, principals: true, probed: true, logged: true},
		{name: "store unavailable", s3Status: 503, s3Body: s3Error("SlowDown"), code: ruleapp.CodeSparkCheckFailed, principals: true, probed: true, logged: true},
		{name: "bucket missing", s3Status: 404, s3Body: s3Error("NoSuchBucket"), code: ruleapp.CodeSparkCheckFailed, principals: true, probed: true, logged: true},
		{name: "wrong region", s3Status: 400, s3Body: s3Error("AuthorizationHeaderMalformed"), code: ruleapp.CodeSparkCheckFailed, principals: true, probed: true, logged: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newSetup(t, tc.s3Status, tc.s3Body)
			if tc.edit != nil {
				tc.edit(s)
			}
			err := s.gate(t).RulesAllowed(t.Context())
			s.requireCode(t, err, tc.code)
			if asked := len(s.principals.asked) > 0; asked != tc.principals || asked && s.principals.asked[0] != testPrincipal {
				t.Errorf("principals asked %v, want asked=%v about %s", s.principals.asked, tc.principals, testPrincipal)
			}
			if probed := len(s.s3.seen()) > 0; probed != tc.probed {
				t.Errorf("object store asked %v, want %v", s.s3.seen(), tc.probed)
			}
			if logged := s.log.Len() > 0; logged != tc.logged {
				t.Errorf("log = %q, want logged=%v", s.log.String(), tc.logged)
			}
		})
	}
}

// The probe signs with the key in the directory now, so a rotated Secret
// is used without a restart.
func TestProbeReadsTheKeyOnEveryCheck(t *testing.T) {
	s := newSetup(t, 403, s3Error("InvalidAccessKeyId"))
	g := s.gate(t)
	s.requireCode(t, g.RulesAllowed(t.Context()), "")
	writeKey(t, s.cfg.RetiredKey.Dir, "AKIAROTATEDSPARKKEY2", "rotated-secret")
	s.requireCode(t, g.RulesAllowed(t.Context()), "")
	if got := strings.Join(s.s3.seen(), ","); got != testAccessKey+",AKIAROTATEDSPARKKEY2" {
		t.Fatalf("signed with %s", got)
	}
}

// A key that is not there to try keeps the gate closed without a request.
func TestProbeWithoutAKey(t *testing.T) {
	tests := map[string]func(t *testing.T, dir string){
		"no access key": func(t *testing.T, dir string) { mustRemove(t, filepath.Join(dir, accessKeyFile)) },
		"no secret key": func(t *testing.T, dir string) { mustRemove(t, filepath.Join(dir, secretKeyFile)) },
		"empty access":  func(t *testing.T, dir string) { writeKey(t, dir, " ", testSecretKey) },
		"empty secret":  func(t *testing.T, dir string) { writeKey(t, dir, testAccessKey, "") },
	}
	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t, 403, s3Error("InvalidAccessKeyId"))
			edit(t, s.cfg.RetiredKey.Dir)
			s.requireCode(t, s.gate(t).RulesAllowed(t.Context()), ruleapp.CodeSparkCheckFailed)
			if seen := s.s3.seen(); len(seen) != 0 {
				t.Fatalf("object store asked %v", seen)
			}
		})
	}
}

func mustRemove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func TestProbeNetworkFailures(t *testing.T) {
	t.Run("unreachable", func(t *testing.T) {
		s := newSetup(t, 403, s3Error("InvalidAccessKeyId"))
		s.s3.srv.Close()
		s.requireCode(t, s.gate(t).RulesAllowed(t.Context()), ruleapp.CodeSparkCheckFailed)
		if strings.Contains(s.log.String(), testBucket) {
			t.Fatalf("log names the request: %s", s.log.String())
		}
	})
	t.Run("response cut off", func(t *testing.T) {
		s := newSetup(t, 0, "")
		s.s3.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `<Error><Code>InvalidAccessKeyId</Code></Error>`)
		})
		s.requireCode(t, s.gate(t).RulesAllowed(t.Context()), ruleapp.CodeSparkCheckFailed)
	})
	t.Run("times out", func(t *testing.T) {
		s := newSetup(t, 403, s3Error("InvalidAccessKeyId"))
		s.s3.hang = true
		g := s.gate(t)
		g.key.client.Timeout = 50 * time.Millisecond
		s.requireCode(t, g.RulesAllowed(t.Context()), ruleapp.CodeSparkCheckFailed)
	})
}

// A redirect is the object store's answer, not somewhere to send the
// signed request.
func TestProbeFollowsNoRedirect(t *testing.T) {
	elsewhere := newFakeS3(t, 403, s3Error("InvalidAccessKeyId"))
	s := newSetup(t, 0, "")
	s.s3.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.srv.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect) //nolint:gosec // G710: one test server redirecting to another
	})
	s.requireCode(t, s.gate(t).RulesAllowed(t.Context()), ruleapp.CodeSparkCheckFailed)
	if seen := elsewhere.seen(); len(seen) != 0 {
		t.Fatalf("the redirect was followed: %v", seen)
	}
}

func TestProbeClientUsesNoProxy(t *testing.T) {
	c := newProbeClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil || c.Timeout != probeTimeout || c.CheckRedirect == nil {
		t.Fatalf("probe client = %+v, transport %+v", c, tr)
	}
}

func TestNew(t *testing.T) {
	if g, err := New(Config{SparkEnabled: true}); err != nil || g.RulesAllowed(t.Context()) == nil {
		t.Fatalf("New(spark on) = %v, %v; want a gate that is always closed", g, err)
	}
	broken := map[string]func(*Config){
		"no principal":         func(c *Config) { c.Principal = "" },
		"no principal checker": func(c *Config) { c.Principals = nil },
		"no region":            func(c *Config) { c.RetiredKey.Region = "" },
		"no key dir":           func(c *Config) { c.RetiredKey.Dir = "" },
		"no endpoint":          func(c *Config) { c.RetiredKey.Endpoint = "" },
		"endpoint not a URL":   func(c *Config) { c.RetiredKey.Endpoint = "http://[::1" },
		"endpoint no scheme":   func(c *Config) { c.RetiredKey.Endpoint = "minio:9000" },
		"endpoint ftp":         func(c *Config) { c.RetiredKey.Endpoint = "ftp://minio:9000" },
		"endpoint no host":     func(c *Config) { c.RetiredKey.Endpoint = "http:///x" },
		"endpoint user info":   func(c *Config) { c.RetiredKey.Endpoint = "http://u:p@minio:9000" },
		"endpoint path":        func(c *Config) { c.RetiredKey.Endpoint = "http://minio:9000/bucket" },
		"endpoint query":       func(c *Config) { c.RetiredKey.Endpoint = "http://minio:9000?x=1" },
		"endpoint fragment":    func(c *Config) { c.RetiredKey.Endpoint = "http://minio:9000#x" },
		"no bucket":            func(c *Config) { c.RetiredKey.Bucket = "" },
		"bucket with a slash":  func(c *Config) { c.RetiredKey.Bucket = "lake/house" },
		"bucket uppercase":     func(c *Config) { c.RetiredKey.Bucket = "Lakehouse" },
		"bucket as s3 URL":     func(c *Config) { c.RetiredKey.Bucket = "s3://lakehouse" },
	}
	for name, edit := range broken {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t, 200, "")
			edit(&s.cfg)
			_, err := New(s.cfg)
			if err == nil {
				t.Fatal("New accepted it")
			}
			if strings.Contains(err.Error(), "u:p") {
				t.Fatalf("err = %v echoes the endpoint", err)
			}
		})
	}
	s := newSetup(t, 200, "")
	s.cfg.RetiredKey.Endpoint = "https://s3.eu-central-1.amazonaws.com/"
	g := s.gate(t)
	if got := g.key.target.String(); got != "https://s3.eu-central-1.amazonaws.com/lakehouse?list-type=2&max-keys=0" {
		t.Fatalf("probe URL = %s", got)
	}
}
