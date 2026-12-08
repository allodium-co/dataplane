// Package specwatch keeps a gateway replica's view of the service accounts in
// the data plane's desired state current. It watches the one ClusterSpec
// custom resource the agent writes desired state into, through the Kubernetes
// API, and hands the resource's spec.serviceAccounts to its consumer whenever
// they change.
//
// Every replica watches for itself, with its own ServiceAccount token,
// instead of being told by the agent or by a peer replica. A disable, delete
// or secret rotation then reaches every replica as soon as the API server
// has it, and no replica depends on another being up to hear of it. A
// replica that cannot prove its view is still current stops confirming it,
// so its consumer can fail closed instead of serving revoked credentials.
package specwatch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/allodium-co/contract/clusterspec"
)

// ConfirmInterval is the longest a Watcher goes without proving its view is
// current while nothing changes. Its consumer fails closed when it has not
// been confirmed for much longer than this, so a broken watch must stop
// confirming rather than look healthy.
const ConfirmInterval = 30 * time.Second

const (
	crdGroup    = "lakehouse.allodium.dev"
	crdVersion  = "v1alpha1"
	crdResource = "clusterspecs"

	// The resource is written by the agent from what the control plane
	// sends, so it is read as data with a size bound: a whole ClusterSpec,
	// and one watch event carrying one, never more than this.
	maxObjectBytes = 4 << 20
	maxEventBytes  = 4 << 20

	// defaultWatchTimeout is how long the API server keeps one watch open
	// before ending it cleanly; the Watcher then lists afresh. watchSlack is
	// how much longer the Watcher waits before cutting a stream the server
	// failed to end, since a hung connection would otherwise never notice.
	defaultWatchTimeout = 5 * time.Minute
	watchSlack          = 30 * time.Second
	// defaultRequestTimeout bounds one GET of the resource.
	defaultRequestTimeout = 10 * time.Second

	// A failed read is retried after minBackoff, doubling to maxBackoff. A
	// cycle that ran at least healthyRun resets the delay, so one failure
	// after hours of a good watch does not wait as long as a crash loop.
	minBackoff = time.Second
	maxBackoff = 30 * time.Second
	healthyRun = 10 * time.Second

	evAdded    = "ADDED"
	evModified = "MODIFIED"
	evDeleted  = "DELETED"
	evBookmark = "BOOKMARK"
	evError    = "ERROR"
)

// errEventTooLarge ends a watch stream whose event exceeds maxEventBytes.
var errEventTooLarge = errors.New("specwatch: a watch event exceeds the size limit")

// Config configures a Watcher.
type Config struct {
	// APIServer is the Kubernetes API's base URL, https://host:port.
	APIServer string
	// CAFile is the PEM bundle the API server's certificate is verified
	// against, and nothing else; it is read for every new connection, so a
	// rotated CA needs no restart.
	CAFile string
	// TokenFile is the replica's own ServiceAccount token. It is a
	// projected token the kubelet rotates in place, so it is read for every
	// request, never once for the life of the process.
	TokenFile string
	// Namespace and Name locate the ClusterSpec the agent writes.
	Namespace string
	Name      string
	// HTTPClient replaces the client built from CAFile; tests set it.
	HTTPClient *http.Client
	// Logger receives the warnings about failed reads; nil means
	// slog.Default().
	Logger *slog.Logger
}

// Watcher follows one ClusterSpec's service accounts. Build it with New.
type Watcher struct {
	cfg    Config
	client *http.Client
	log    *slog.Logger

	// The fields below default from the constants above; tests shorten
	// them.
	confirmEvery   time.Duration
	watchTimeout   time.Duration
	requestTimeout time.Duration
	maxObjectBytes int64
	maxEventBytes  int64
	backoff        backoff
}

// New returns a Watcher for cfg. It reads no file and dials nothing until
// Run.
func New(cfg Config) (*Watcher, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	cfg.APIServer = strings.TrimSuffix(cfg.APIServer, "/")
	w := &Watcher{
		cfg:            cfg,
		client:         cfg.HTTPClient,
		log:            cfg.Logger,
		confirmEvery:   ConfirmInterval,
		watchTimeout:   defaultWatchTimeout,
		requestTimeout: defaultRequestTimeout,
		maxObjectBytes: maxObjectBytes,
		maxEventBytes:  maxEventBytes,
		backoff:        backoff{min: minBackoff, max: maxBackoff, healthy: healthyRun},
	}
	if w.client == nil {
		w.client = newClient(cfg.CAFile)
	}
	if w.log == nil {
		w.log = slog.Default()
	}
	return w, nil
}

func (c Config) validate() error {
	required := []struct{ name, value string }{
		{"TokenFile", c.TokenFile}, {"Namespace", c.Namespace}, {"Name", c.Name},
	}
	for _, f := range required {
		if f.value == "" {
			return fmt.Errorf("specwatch: %s is required", f.name)
		}
	}
	if c.CAFile == "" && c.HTTPClient == nil {
		return errors.New("specwatch: CAFile is required")
	}
	return validateAPIServer(c.APIServer)
}

// validateAPIServer refuses anything but an https base URL: the replica's
// token goes in every request.
func validateAPIServer(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("specwatch: APIServer %q is not an https base URL", s)
	}
	return nil
}

// newClient talks only to an API server whose certificate chains to the CA
// in caFile, and never follows a redirect, which could carry the token
// elsewhere. It has no overall timeout: each request carries its own
// deadline, and a watch is long by design.
func newClient(caFile string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialTLSContext:  dialVerified(caFile),
			MaxIdleConns:    2,
			IdleConnTimeout: 90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// dialVerified dials TLS verifying the server against only the certificates
// in caFile, read afresh for each connection.
func dialVerified(caFile string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		roots, err := loadRoots(caFile)
		if err != nil {
			return nil, err
		}
		d := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}}
		return d.DialContext(ctx, network, addr)
	}
}

func loadRoots(caFile string) (*x509.CertPool, error) {
	b, err := os.ReadFile(caFile) //nolint:gosec // the path is the pod's own mount, not request input
	if err != nil {
		return nil, fmt.Errorf("specwatch: read the API server's CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("specwatch: the API server's CA file holds no PEM certificate")
	}
	return pool, nil
}

// readToken reads the replica's own token without surrounding whitespace.
func readToken(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the path is the pod's own mount, not request input
	if pe := (*fs.PathError)(nil); errors.As(err, &pe) {
		return "", fmt.Errorf("specwatch: read the service account token: %w", pe.Err)
	}
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", errors.New("specwatch: the service account token file is empty")
	}
	return t, nil
}

// Run follows the ClusterSpec until ctx is done.
//
// apply receives the resource's service accounts, exactly as decoded, each
// time they may have changed: on every list, and on every change the watch
// reports. A resource that does not exist, or was deleted, is a confirmed
// empty state: apply(nil). Every call to apply is also a confirmation that
// what it passes is current.
//
// confirm says the last state applied is still current, at least every
// ConfirmInterval while the watch is healthy and nothing changes.
//
// A failed read calls neither: it is logged, retried with backoff, and the
// consumer keeps its last state until a read succeeds or the missing
// confirmations make it fail closed.
func (w *Watcher) Run(ctx context.Context, apply func([]clusterspec.ServiceAccountSpec), confirm func()) {
	b := w.backoff
	for ctx.Err() == nil {
		started := time.Now()
		err := w.cycle(ctx, apply, confirm)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			w.log.Warn("specwatch: cannot read the ClusterSpec's service accounts; keeping the last state", "err", err)
		}
		sleep(ctx, b.after(err, time.Since(started)))
	}
}

// cycle lists the resource, applies what it holds, then follows the watch
// from there. A nil error means "list again now"; any other means the read
// failed.
func (w *Watcher) cycle(ctx context.Context, apply func([]clusterspec.ServiceAccountSpec), confirm func()) error {
	st, err := w.get(ctx)
	if err != nil {
		return err
	}
	apply(st.accounts)
	return w.follow(ctx, st.rv, apply, confirm)
}

// follow applies the watch's events from resourceVersion seen, and re-reads
// the resource every confirmEvery: the same resourceVersion proves the
// state current, a different one means the watch fell behind, so it ends
// for a fresh list. Only this goroutine calls apply and confirm, so a
// re-read can never overtake an event.
func (w *Watcher) follow(ctx context.Context, seen string, apply func([]clusterspec.ServiceAccountSpec), confirm func()) error {
	wctx, cancel := context.WithCancel(ctx)
	events := w.stream(wctx, seen)
	defer func() {
		cancel()
		for range events { //nolint:revive // drained so the reader goroutine exits before the next list
		}
	}()
	tick := time.NewTicker(w.confirmEvery)
	defer tick.Stop()
	for {
		var done bool
		var err error
		select {
		case <-ctx.Done():
			return nil
		case it, ok := <-events:
			if !ok {
				return nil
			}
			done, err = handle(it, &seen, apply, confirm)
		case <-tick.C:
			done, err = w.recheck(ctx, seen, confirm)
		}
		if done {
			return err
		}
	}
}

// recheck re-reads the resource and confirms when it is still at seen, the
// resourceVersion of the state last applied ("" when absent). Equality is
// the only comparison resourceVersions allow.
func (w *Watcher) recheck(ctx context.Context, seen string, confirm func()) (bool, error) {
	st, err := w.get(ctx)
	if err != nil {
		return true, err
	}
	if st.rv != seen {
		return true, nil
	}
	confirm()
	return false, nil
}

// handle applies one watch event to the consumer, and says whether the
// watch must end, and with what error.
func handle(it item, seen *string, apply func([]clusterspec.ServiceAccountSpec), confirm func()) (bool, error) {
	switch it.typ {
	case evAdded, evModified:
		*seen = it.obj.Metadata.ResourceVersion
		apply(it.obj.Spec.ServiceAccounts)
	case evDeleted:
		*seen = ""
		apply(nil)
	case evBookmark:
		// The server has sent every change up to the bookmark, and each has
		// been applied, so the state is current.
		confirm()
	case evError:
		return true, errorEvent(it)
	default:
		return true, it.err
	}
	return false, nil
}

// errorEvent turns a watch's ERROR event into the cycle's result. 410 Gone
// means the resourceVersion is too old to resume from, which a fresh list
// cures, so it is not a failure.
func errorEvent(it item) error {
	if it.code == http.StatusGone {
		return nil
	}
	return fmt.Errorf("specwatch: the watch ended with an error: %d %.64s", it.code, it.reason)
}

// object is the part of a ClusterSpec read: what names its version, and the
// service accounts.
type object struct {
	Metadata struct {
		Name            string `json:"name"`
		ResourceVersion string `json:"resourceVersion"`
	} `json:"metadata"`
	Spec struct {
		ServiceAccounts []clusterspec.ServiceAccountSpec `json:"serviceAccounts"`
	} `json:"spec"`
}

// state is one read of the resource; an absent resource has no accounts and
// an empty resourceVersion.
type state struct {
	accounts []clusterspec.ServiceAccountSpec
	rv       string
}

// get reads the resource. 404 is the confirmed absence of any account, not
// an error.
func (w *Watcher) get(ctx context.Context) (state, error) {
	ctx, cancel := context.WithTimeout(ctx, w.requestTimeout)
	defer cancel()
	resp, err := w.do(ctx, w.objectURL())
	if err != nil {
		return state{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
		return decodeObject(resp.Body, w.maxObjectBytes)
	case http.StatusNotFound:
		return state{}, nil
	}
	return state{}, fmt.Errorf("specwatch: get the ClusterSpec: the API server answered %d", resp.StatusCode)
}

func decodeObject(r io.Reader, limit int64) (state, error) {
	var o object
	if err := json.NewDecoder(io.LimitReader(r, limit)).Decode(&o); err != nil {
		return state{}, fmt.Errorf("specwatch: unreadable ClusterSpec: %w", err)
	}
	return state{accounts: o.Spec.ServiceAccounts, rv: o.Metadata.ResourceVersion}, nil
}

// do sends a GET authenticated with the replica's token as it is on disk
// now.
func (w *Watcher) do(ctx context.Context, u string) (*http.Response, error) {
	token, err := readToken(w.cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("specwatch: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := w.client.Do(req) //nolint:gosec // the URL is the API server the kubelet names, never request input
	if err != nil {
		return nil, fmt.Errorf("specwatch: %w", err)
	}
	return resp, nil
}

func (w *Watcher) collectionURL() string {
	return w.cfg.APIServer + "/apis/" + crdGroup + "/" + crdVersion + "/namespaces/" +
		url.PathEscape(w.cfg.Namespace) + "/" + crdResource
}

func (w *Watcher) objectURL() string {
	return w.collectionURL() + "/" + url.PathEscape(w.cfg.Name)
}

// watchURL watches the collection narrowed to the one resource by name: a
// Role limited by resourceNames authorizes a watch only with that field
// selector. An empty rv starts from the current state, which the server
// sends as a synthetic ADDED when the resource exists.
func (w *Watcher) watchURL(rv string) string {
	q := url.Values{}
	q.Set("watch", "1")
	q.Set("fieldSelector", "metadata.name="+w.cfg.Name)
	q.Set("allowWatchBookmarks", "true")
	q.Set("timeoutSeconds", strconv.Itoa(max(1, int(w.watchTimeout/time.Second))))
	if rv != "" {
		q.Set("resourceVersion", rv)
	}
	return w.collectionURL() + "?" + q.Encode()
}
