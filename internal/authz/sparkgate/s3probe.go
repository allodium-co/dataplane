package sparkgate

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// The files of the retired key's directory, as the Secret's data keys
	// name them.
	accessKeyFile = "access-key"
	secretKeyFile = "secret-key"

	// probeTimeout bounds one probe, connection included: the probe runs
	// inside a rule write, which must fail fast rather than hang on an
	// object store that does not answer.
	probeTimeout = 5 * time.Second
	// maxResponseBytes caps the response read. An S3 error document is a
	// few hundred bytes, and a listing of zero keys not much more.
	maxResponseBytes = 64 << 10

	// probeQuery lists at most zero keys: the answer says whether the key
	// authenticates without returning any object's name.
	probeQuery = "list-type=2&max-keys=0"
)

// bucketName is an S3 bucket name, which keeps the bucket a single path
// segment that needs no escaping.
var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// keyProbe tries the retired key against the object store.
type keyProbe struct {
	target *url.URL
	region string
	dir    string
	client *http.Client
	now    func() time.Time
}

func newKeyProbe(k RetiredKey) (*keyProbe, error) {
	target, err := probeURL(k.Endpoint, k.Bucket)
	if err != nil {
		return nil, err
	}
	if k.Region == "" || k.Dir == "" {
		return nil, errors.New("sparkgate: a retired key needs a region and a key directory")
	}
	return &keyProbe{target: target, region: k.Region, dir: k.Dir, client: newProbeClient(), now: time.Now}, nil
}

// probeURL is the path-style bucket listing on endpoint. The endpoint is
// not echoed in an error, in case it carries user info.
func probeURL(endpoint, bucket string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || !isHTTPHost(u) || hasMoreThanAHost(u) {
		return nil, errors.New("sparkgate: the object store endpoint must be an http or https URL with a host and nothing after it")
	}
	if !bucketName.MatchString(bucket) {
		return nil, errors.New("sparkgate: the bucket is not an S3 bucket name")
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/" + bucket, RawQuery: probeQuery}, nil
}

func isHTTPHost(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func hasMoreThanAHost(u *url.URL) bool {
	return u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != ""
}

// newProbeClient reaches the object store directly: no proxy from the
// environment, which would see the signed request, and no redirect, which
// would send it somewhere else; a redirect surfaces as its 3xx status.
func newProbeClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	return &http.Client{
		Timeout:       probeTimeout,
		Transport:     t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// live reports whether the object store accepts the retired key. An error
// means the answer does not say.
func (p *keyProbe) live(ctx context.Context) (bool, error) {
	cred, err := p.readKey()
	if err != nil {
		return false, err
	}
	status, code, err := p.send(ctx, cred)
	if err != nil {
		return false, err
	}
	return keyAccepted(status, code)
}

// keyAccepted reads the object store's answer. A 403 for a key it does not
// know, or whose secret no longer matches, is the key dead. A listing, or a
// 403 for a key that authenticated but may not list, is the key live.
// Anything else says neither.
func keyAccepted(status int, code string) (bool, error) {
	switch {
	case status == http.StatusOK:
		return true, nil
	case status != http.StatusForbidden:
		return false, fmt.Errorf("sparkgate: probe the retired key: HTTP %d", status)
	case code == "InvalidAccessKeyId" || code == "SignatureDoesNotMatch":
		return false, nil
	case code == "AccessDenied":
		return true, nil
	}
	return false, fmt.Errorf("sparkgate: probe the retired key: HTTP 403 with error code %.64q", code)
}

// send makes the signed listing request and returns its status and S3
// error code, "" when the body is not an S3 error document.
func (p *keyProbe) send(ctx context.Context, cred credentials) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.target.String(), nil)
	if err != nil {
		return 0, "", errors.New("sparkgate: probe the retired key: cannot build the request")
	}
	signV4(req, cred, p.region, p.now())
	resp, err := p.client.Do(req) //nolint:gosec // the URL is the deployment's own object store, never request input
	if err != nil {
		return 0, "", fmt.Errorf("sparkgate: probe the retired key: %w", withoutURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return 0, "", fmt.Errorf("sparkgate: probe the retired key: read the response: %w", withoutURL(err))
	}
	return resp.StatusCode, errorCode(body), nil
}

// errorCode is the Code of an S3 error document, or "" for any other body.
func errorCode(body []byte) string {
	var doc struct {
		Code string `xml:"Code"`
	}
	if xml.Unmarshal(body, &doc) != nil {
		return ""
	}
	return doc.Code
}

// withoutURL strips the *url.Error the HTTP client wraps its failures in,
// so a log line carries the network error, not the request.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// readKey reads the key afresh. A missing or empty file fails the probe,
// so the gate stays closed until the key is there to be tried.
func (p *keyProbe) readKey() (credentials, error) {
	id, err := readKeyFile(p.dir, accessKeyFile)
	if err != nil {
		return credentials{}, err
	}
	secret, err := readKeyFile(p.dir, secretKeyFile)
	if err != nil {
		return credentials{}, err
	}
	return credentials{accessKey: id, secretKey: secret}, nil
}

// readKeyFile returns the file's contents without surrounding whitespace,
// since a hand-made Secret often ends in a newline and a key never holds
// whitespace. The contents never reach an error.
func readKeyFile(dir, name string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the path is the deployment's own mount, not request input
	if err != nil {
		return "", fmt.Errorf("sparkgate: read the retired key's %s: %w", name, err)
	}
	v := strings.TrimSpace(string(data))
	if v == "" {
		return "", fmt.Errorf("sparkgate: the retired key's %s is empty", name)
	}
	return v, nil
}
