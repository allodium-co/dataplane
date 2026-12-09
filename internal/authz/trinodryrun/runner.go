// Package trinodryrun is the rules API's dry runner (ruleapp.DryRunner): it
// types a Trino-evaluated rule's expression on a running warehouse's
// coordinator, as the caller, without reading a row.
//
// It prepares SELECT (<expression>) FROM <table> WHERE false and runs
// DESCRIBE OUTPUT on it, which analyses the prepared statement, resolving
// its tables, columns and functions as the caller and with the caller's
// catalog grants, and returns its output columns without planning or
// running it. WHERE false is a second guard, should it ever run.
//
// The caller's token goes to the coordinator and nowhere else: the host
// comes from a fixed template and a validated warehouse ID, the client
// follows no redirects and uses no proxy, and a nextUri is only ever
// followed on that same host. No error but an *ruleapp.ExpressionRejectedError
// carries Trino's message, and none carries the token, the host or the SQL:
// the use case logs them.
package trinodryrun

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
	"github.com/allodium-co/dataplane/internal/authz/rules"
	"github.com/allodium-co/dataplane/internal/domain"
)

var _ ruleapp.DryRunner = (*Runner)(nil)

const (
	// DefaultTimeout bounds one dry run, every page of it included. It is
	// well under the use case's import deadline, so one slow warehouse fails
	// its rule rather than the whole import.
	DefaultTimeout = 15 * time.Second

	// cancelTimeout bounds the DELETE that cancels a dry run given up on.
	// It is best effort: a coordinator that does not answer in time ends the
	// query on its own once no client polls it.
	cancelTimeout = 2 * time.Second
	// maxPageBytes caps each response read. A DESCRIBE OUTPUT page holds a
	// row or two and the query's stats, a few KiB.
	maxPageBytes = 1 << 20
	// maxMessageBytes caps the Trino message an ExpressionRejectedError
	// returns to the caller. Trino's analysis errors are a line; the cap
	// keeps one that quotes a long expression back from bloating a response.
	maxMessageBytes = 1 << 10

	statementPath = "/v1/statement"
	// statementName is the prepared statement's name, and source the query
	// source the coordinator's query log records the dry run under.
	statementName = "allodium_rule_check"
	source        = "allodium-rule-check"
)

// The gateway hands Trino the caller's token as the extra credential
// "token" on every warehouse request, and the warehouse's Iceberg REST
// catalog, in a user session, presents that credential to Polaris as the
// query's bearer token. The dry run must set it the same way, or the
// catalog would load the table without the caller's grants and fail. The
// names are the gateway's (internal/authz/domain), which keeps them
// unexported; these must match them.
const (
	extraCredentialHeader = "X-Trino-Extra-Credential" //nolint:gosec // G101: a header name, not a credential value
	tokenCredential       = "token"
)

var (
	// warehouseIDPattern is a DNS label: the only shape of ID that can name a
	// Service, and one that cannot carry a dot, port or path into the host.
	warehouseIDPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	// trinoCatalogPattern is a Trino catalog name as a catalog file can
	// spell it, which is also safe unquoted in a header.
	trinoCatalogPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// Config configures a Runner.
type Config struct {
	// Namespace is the warehouses' Kubernetes namespace. Required.
	Namespace string
	// Port is the coordinator Service's port; 0 means
	// domain.WarehouseTrinoPort.
	Port int
	// Catalog is the one Polaris catalog the warehouses serve. A dry run for
	// any other is ruleapp.ErrCatalogNotQueryable. Required.
	Catalog string
	// TrinoCatalog is the Trino catalog the warehouses mount Catalog as; ""
	// means domain.WarehouseTrinoCatalog.
	TrinoCatalog string
	// Timeout bounds one dry run; 0 means DefaultTimeout.
	Timeout time.Duration
	// HTTPClient supplies the transport, for tests that point the template
	// host at a test server. nil means a client that uses no proxy. Its
	// redirect policy is always replaced by one that follows none, and its
	// timeout by Timeout.
	HTTPClient *http.Client
}

// Runner is the dry runner. Build one with New; it is safe for concurrent
// use.
type Runner struct {
	namespace    string
	port         string
	catalog      string
	trinoCatalog string
	timeout      time.Duration
	http         *http.Client
}

// New returns a Runner for cfg.
func New(cfg Config) (*Runner, error) {
	cfg.Port = cmp.Or(cfg.Port, domain.WarehouseTrinoPort)
	cfg.TrinoCatalog = cmp.Or(cfg.TrinoCatalog, domain.WarehouseTrinoCatalog)
	cfg.Timeout = cmp.Or(cfg.Timeout, DefaultTimeout)
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &Runner{
		namespace: cfg.Namespace, port: strconv.Itoa(cfg.Port), catalog: cfg.Catalog,
		trinoCatalog: cfg.TrinoCatalog, timeout: cfg.Timeout, http: newHTTPClient(cfg.HTTPClient),
	}, nil
}

func (cfg Config) validate() error {
	switch {
	case !warehouseIDPattern.MatchString(cfg.Namespace):
		return errors.New("trinodryrun: the namespace must be a DNS label")
	case cfg.Catalog == "":
		return errors.New("trinodryrun: the catalog is required")
	case cfg.Port < 1 || cfg.Port > 65535:
		return errors.New("trinodryrun: the port must be between 1 and 65535")
	case !trinoCatalogPattern.MatchString(cfg.TrinoCatalog):
		return errors.New("trinodryrun: the Trino catalog must be a lower-case identifier")
	case cfg.Timeout < 0:
		return errors.New("trinodryrun: the timeout must not be negative")
	}
	return nil
}

// newHTTPClient follows no redirect, so the caller's token is sent to the
// coordinator and nowhere else; a redirect surfaces as its 3xx status. The
// default transport uses no proxy for the same reason: a proxy from the
// environment would see the token.
func newHTTPClient(base *http.Client) *http.Client {
	var c http.Client
	if base != nil {
		c = *base
	} else {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		c.Transport = t
	}
	c.Timeout = 0 // the per-call context bounds every request
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// DryRun types req's expression over req's table on req.Warehouse's
// coordinator as req.Bearer's user, and returns the expression's Trino type.
//
// An invalid warehouse ID is ruleapp.ErrWarehouseUnavailable, a catalog
// other than the configured one ruleapp.ErrCatalogNotQueryable, and an
// expression that does not lex an *ruleapp.ExpressionRejectedError, all
// without a call. Otherwise:
//
//   - The coordinator unreachable (refused, no such host, timed out),
//     answering 502, 503 or 504, or refusing the token with 401 is
//     ErrWarehouseUnavailable. The gateway verified the token before the
//     use case called here, so a 401 means the warehouse does not accept
//     the gateway's tokens: a warehouse problem, not the caller's.
//   - A 400 to the statement's POST is an *ruleapp.ExpressionRejectedError
//     (see headerRejection).
//   - A query error is classified by queryError.
//   - Anything else (another status, a redirect, a malformed response, a
//     nextUri off the coordinator's host, other than one row of output) is
//     a plain error.
func (r *Runner) DryRun(ctx context.Context, req ruleapp.DryRunRequest) (string, error) {
	if err := r.admit(req); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	q := &query{http: r.http, origin: r.origin(req.Warehouse), bearer: req.Bearer}
	first, err := r.statement(ctx, req)
	if err != nil {
		return "", err
	}
	trinoType, err := q.run(ctx, first)
	if err != nil {
		q.cancel(ctx)
		return "", err
	}
	return trinoType, nil
}

// admit refuses, without a call, what must not reach a coordinator.
func (r *Runner) admit(req ruleapp.DryRunRequest) error {
	if !warehouseIDPattern.MatchString(req.Warehouse) {
		return ruleapp.ErrWarehouseUnavailable
	}
	if req.Catalog != r.catalog {
		return ruleapp.ErrCatalogNotQueryable
	}
	// The use case lexed the expression already. Lexing again here keeps
	// the guarantee the wrapper statement depends on, that the expression
	// cannot close its parenthesis, next to the code that wraps it.
	if err := rules.Lex(req.Expression); err != nil {
		return &ruleapp.ExpressionRejectedError{Message: err.Error()}
	}
	return checkTarget(req)
}

// checkTarget refuses names and a token that would not go into a header
// as they are. The rule model refuses control characters in names already.
// A comma in the token would add an extra credential of the caller's
// choosing to the one the gateway's scheme allows.
func checkTarget(req ruleapp.DryRunRequest) error {
	names := append([]string{req.Table}, req.Namespace...)
	if len(req.Namespace) == 0 || slices.ContainsFunc(names, unusableName) {
		return errors.New("trinodryrun: the table name is not usable")
	}
	if req.Bearer == "" || strings.ContainsFunc(req.Bearer, notTokenChar) {
		return errors.New("trinodryrun: the bearer token is not usable")
	}
	return nil
}

func unusableName(n string) bool {
	return n == "" || strings.ContainsFunc(n, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// notTokenChar is anything but the visible ASCII a JWT is written in, or a
// comma.
func notTokenChar(r rune) bool { return r <= ' ' || r > '~' || r == ',' }

// origin is the coordinator's Service, from the template alone: the
// warehouse ID has passed warehouseIDPattern.
func (r *Runner) origin(warehouse string) *url.URL {
	return &url.URL{
		Scheme: "http",
		Host:   domain.WarehouseServiceName(warehouse) + "." + r.namespace + ".svc.cluster.local:" + r.port,
	}
}

// statement is the dry run's first request: DESCRIBE OUTPUT of the wrapped
// expression, prepared in a header.
//
// X-Trino-Schema is the table's schema, so unqualified names in the
// expression, such as an entitlements table in a subquery, resolve as they
// do when Trino applies the rule to that table. X-Forwarded-Proto is https
// because the coordinator accepts a bearer token only over what it believes
// is TLS, and trusts that header for it (http-server.process-forwarded).
// X-Trino-User is never sent: Trino takes the user from the token.
func (r *Runner) statement(ctx context.Context, req ruleapp.DryRunRequest) (*http.Request, error) {
	sql := "SELECT (" + req.Expression + ") FROM " + quoteIdent(r.trinoCatalog) + "." +
		quoteIdent(strings.Join(req.Namespace, ".")) + "." + quoteIdent(req.Table) + " WHERE false"
	hr, err := newRequest(ctx, http.MethodPost, r.origin(req.Warehouse).String()+statementPath,
		strings.NewReader("DESCRIBE OUTPUT "+statementName), req.Bearer)
	if err != nil {
		return nil, err
	}
	h := hr.Header
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set(extraCredentialHeader, tokenCredential+"="+req.Bearer)
	h.Set("X-Trino-Catalog", r.trinoCatalog)
	h.Set("X-Trino-Schema", strings.Join(req.Namespace, "."))
	h.Set("X-Trino-Source", source)
	h.Set("X-Trino-Prepared-Statement", statementName+"="+url.QueryEscape(sql))
	return hr, nil
}

// quoteIdent double-quotes a Trino identifier, doubling any quote in it.
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// newRequest builds a request carrying the headers every request of a dry
// run has. A URL that does not parse is not kept in the error: it names the
// host.
func newRequest(ctx context.Context, method, target string, body io.Reader, bearer string) (*http.Request, error) {
	hr, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, errors.New("trinodryrun: cannot build the request")
	}
	hr.Header.Set("Authorization", "Bearer "+bearer)
	hr.Header.Set("X-Forwarded-Proto", "https")
	return hr, nil
}

// query is one dry run's exchange with a coordinator.
type query struct {
	http   *http.Client
	origin *url.URL
	bearer string
	// last is the last nextUri accepted, as a URL on origin: the one a
	// cancel is sent to.
	last    string
	columns []column
	rows    [][]json.RawMessage
}

type column struct {
	Name string `json:"name"`
}

// results is the part of a Trino QueryResults page the dry run reads.
type results struct {
	NextURI string              `json:"nextUri"`
	Columns []column            `json:"columns"`
	Data    [][]json.RawMessage `json:"data"`
	Error   *queryErrorDoc      `json:"error"`
}

type queryErrorDoc struct {
	Message   string `json:"message"`
	ErrorName string `json:"errorName"`
	ErrorType string `json:"errorType"`
}

// run sends first and follows nextUri until the query ends, then returns
// the Type of its one row of output.
func (q *query) run(ctx context.Context, first *http.Request) (string, error) {
	req := first
	for {
		page, err := q.send(req, req == first)
		if err != nil {
			return "", err
		}
		if err := q.absorb(page); err != nil {
			return "", err
		}
		if page.NextURI == "" {
			return q.result()
		}
		if req, err = q.next(ctx, page.NextURI); err != nil {
			return "", err
		}
	}
}

// send makes one request and decodes its page. first marks the statement's
// own POST, whose 400 is the expression's fault: see headerRejection.
func (q *query) send(req *http.Request, first bool) (results, error) {
	resp, err := q.http.Do(req)
	if err != nil {
		return results{}, transportError(req.Context())
	}
	defer func() { _ = resp.Body.Close() }()
	if first && resp.StatusCode == http.StatusBadRequest {
		return results{}, q.headerRejection(resp.Body)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxPageBytes))
		return results{}, statusError(resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
	if err != nil {
		return results{}, transportError(req.Context())
	}
	var page results
	if len(data) > maxPageBytes || json.Unmarshal(data, &page) != nil {
		return results{}, errors.New("trinodryrun: malformed response from the coordinator")
	}
	return page, nil
}

// transportError is a request that got no response. Neither the request's
// URL nor the network error is kept: both name the host.
func transportError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ruleapp.ErrWarehouseUnavailable, err)
	}
	return fmt.Errorf("%w: the coordinator cannot be reached", ruleapp.ErrWarehouseUnavailable)
}

// headerRejection is the coordinator's 400 to the statement's POST. Trino
// parses the X-Trino-Prepared-Statement header before it accepts the
// statement, so an expression that does not parse, such as "region = ",
// is refused there with a plain-text 400 instead of a query error. Its text
// is Trino's parse error, returned to the caller like a query's USER_ERROR
// message, unless it quotes the caller's token, which no parse error does.
func (q *query) headerRejection(body io.Reader) error {
	data, _ := io.ReadAll(io.LimitReader(body, 4*maxMessageBytes))
	msg := truncate(strings.TrimSpace(string(data)), maxMessageBytes)
	if msg == "" || strings.Contains(string(data), q.bearer) {
		msg = "Trino could not parse the expression"
	}
	return &ruleapp.ExpressionRejectedError{Message: msg}
}

func statusError(code int) error {
	switch {
	case code == http.StatusUnauthorized:
		return fmt.Errorf("%w: the coordinator refused the gateway-verified token (HTTP 401)", ruleapp.ErrWarehouseUnavailable)
	case code == http.StatusBadGateway, code == http.StatusServiceUnavailable, code == http.StatusGatewayTimeout:
		return fmt.Errorf("%w: HTTP %d", ruleapp.ErrWarehouseUnavailable, code)
	case code >= 300 && code < 400:
		return fmt.Errorf("trinodryrun: the coordinator redirected (HTTP %d), which is not followed", code)
	}
	return fmt.Errorf("trinodryrun: HTTP %d from the coordinator", code)
}

// absorb takes a page's columns and rows, and turns its error into the
// dry run's.
func (q *query) absorb(page results) error {
	if page.Error != nil {
		return queryError(page.Error)
	}
	if q.columns == nil {
		q.columns = page.Columns
	}
	q.rows = append(q.rows, page.Data...)
	if len(q.rows) > 1 {
		return errors.New("trinodryrun: DESCRIBE OUTPUT returned more than one row")
	}
	return nil
}

// catalogRefusal matches the text of the Iceberg client's exceptions for a
// catalog refusing its token, which Trino wraps in a catalog error.
var catalogRefusal = regexp.MustCompile(`(?i)forbidden|not ?authorized`)

// queryError classifies a failed query:
//
//   - PERMISSION_DENIED (Trino's access control) and ICEBERG_CATALOG_ERROR
//     (the Iceberg connector failing a catalog call, which is how a Polaris
//     403 on a table the expression reads arrives) are
//     ruleapp.ErrDryRunRefused. A catalog error is never blamed on the
//     expression, so one from a catalog that is down is reported as refused
//     too. So is any other non-user error whose message reads as a refusal.
//   - Any other USER_ERROR (a syntax error, a column or table that does not
//     resolve, a type mismatch, an unknown function) is an
//     *ruleapp.ExpressionRejectedError with Trino's message, bounded.
//   - INTERNAL_ERROR, INSUFFICIENT_RESOURCES, EXTERNAL and anything else is
//     ruleapp.ErrWarehouseUnavailable.
//
// A user error's message is never matched for a refusal: it may quote the
// expression, which is the caller's to write.
func queryError(e *queryErrorDoc) error {
	switch {
	case e.ErrorName == "PERMISSION_DENIED", e.ErrorName == "ICEBERG_CATALOG_ERROR":
		return ruleapp.ErrDryRunRefused
	case e.ErrorType == "USER_ERROR":
		return &ruleapp.ExpressionRejectedError{Message: truncate(strings.TrimSpace(e.Message), maxMessageBytes)}
	case catalogRefusal.MatchString(e.Message):
		return ruleapp.ErrDryRunRefused
	}
	return fmt.Errorf("%w: the query failed (%s)", ruleapp.ErrWarehouseUnavailable, errorTypeName(e.ErrorType))
}

// errorTypeName is one of Trino's error types, or "unknown": the field is
// the coordinator's and goes into a logged error.
func errorTypeName(t string) string {
	switch t {
	case "INTERNAL_ERROR", "INSUFFICIENT_RESOURCES", "EXTERNAL":
		return t
	}
	return "unknown"
}

// truncate cuts s to at most n bytes without splitting a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// result is the Type column of the one row of output, found by its name.
func (q *query) result() (string, error) {
	i := -1
	for j, c := range q.columns {
		if c.Name == "Type" {
			i = j
		}
	}
	if i < 0 || len(q.rows) != 1 || len(q.rows[0]) <= i {
		return "", errors.New("trinodryrun: DESCRIBE OUTPUT did not return one row with a Type")
	}
	var t string
	if json.Unmarshal(q.rows[0][i], &t) != nil || t == "" {
		return "", errors.New("trinodryrun: DESCRIBE OUTPUT returned a Type that is not a type name")
	}
	return t, nil
}

// next is the GET that polls nextUri.
func (q *query) next(ctx context.Context, nextURI string) (*http.Request, error) {
	target, err := q.follow(nextURI)
	if err != nil {
		return nil, err
	}
	return newRequest(ctx, http.MethodGet, target, http.NoBody, q.bearer)
}

// follow turns a nextUri into the URL to poll, on the coordinator's own
// origin, or refuses it.
//
// A nextUri must name the coordinator's host, on its port or none, and a
// clean path under /v1/statement/; otherwise the dry run stops, and the
// token is not sent. Its scheme may be http or https: the coordinator
// builds nextUri from X-Forwarded-Proto, which the dry run sets to https,
// while it listens on plain HTTP. Only its path and query are used, on the
// origin the template gave, so whatever the coordinator writes, the token
// goes to that origin and no other.
func (q *query) follow(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || !q.sameHost(u) || !isStatementPath(u.Path) {
		return "", errors.New("trinodryrun: the coordinator sent a nextUri off its own host")
	}
	target := *q.origin
	target.Path, target.RawPath, target.RawQuery = u.Path, u.RawPath, u.RawQuery
	q.last = target.String()
	return q.last, nil
}

func (q *query) sameHost(u *url.URL) bool {
	if u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return u.Hostname() == q.origin.Hostname() && (u.Port() == q.origin.Port() || u.Port() == "")
}

func isStatementPath(p string) bool {
	return strings.HasPrefix(p, statementPath+"/") && path.Clean(p) == p
}

// cancel asks the coordinator to drop a query given up on, by DELETE on
// its last nextUri, under its own short deadline: ctx may be the one that
// ran out. Nothing is sent for a query that never got a nextUri.
func (q *query) cancel(ctx context.Context) {
	if q.last == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cancelTimeout)
	defer cancel()
	req, err := newRequest(ctx, http.MethodDelete, q.last, http.NoBody, q.bearer)
	if err != nil {
		return
	}
	resp, err := q.http.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxPageBytes))
	_ = resp.Body.Close()
}
