package catalogapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
	"github.com/allodium-co/dataplane/internal/authz/rules"
)

// The rules endpoints. They must equal the routes the agent renders onto
// the catalog virtual host, whose verifier routes match exact paths, so
// every identifier travels in the query string, never in the path.
const (
	RulesPath        = "/api/allodium/v1/rules"
	RulesExportPath  = RulesPath + "/export"
	RulesImportPath  = RulesPath + "/import"
	RulesHistoryPath = RulesPath + "/history"
	// RulesStatusPath says whether rules may be written on the data plane,
	// and whether Spark is on, so the workspace can say so before a write
	// is refused.
	RulesStatusPath = RulesPath + "/status"
)

// Body caps: one rule holds at most two expressions of
// rules.MaxExpressionBytes and a few names; an import at most the service's
// rule cap of such rules, in practice far smaller ones.
const (
	maxRuleBodyBytes   = 64 << 10
	maxImportBodyBytes = 4 << 20
)

// namespaceSeparator joins a multi-level namespace in a query parameter,
// as the Iceberg REST API does.
const namespaceSeparator = "\x1f"

// RuleService is the rules use case the endpoints serve. *ruleapp.RuleService
// satisfies it.
type RuleService interface {
	List(ctx context.Context, bearer, catalog string, t ruleapp.TableRef) ([]rules.Rule, error)
	Create(ctx context.Context, bearer, warehouse string, r rules.Rule) (rules.Rule, error)
	Update(ctx context.Context, bearer, warehouse, id string, expectedVersion int64, r rules.Rule) (rules.Rule, error)
	Delete(ctx context.Context, bearer, catalog, id string, expectedVersion int64) error
	Export(ctx context.Context, bearer, catalog string, f rules.Format) ([]byte, error)
	Import(ctx context.Context, bearer, catalog, warehouse string, data []byte, f rules.Format) (ruleapp.ReplaceResult, error)
	History(ctx context.Context, bearer, catalog string, q ruleapp.HistoryQuery) (ruleapp.HistoryPage, error)
	Status(ctx context.Context, bearer, catalog string) (ruleapp.RulesStatus, error)
}

// TokenIdentity returns a token's subject and user name, or an error
// wrapping ErrInvalidToken when the token does not verify. *Verifier
// satisfies it.
type TokenIdentity interface {
	Identity(ctx context.Context, bearer string) (subject, username string, err error)
}

// RuleIdentity is v as the rules use case's identity port: a token v
// refuses as ErrInvalidToken is ruleapp.ErrInvalidToken.
func RuleIdentity(v TokenIdentity) ruleapp.Identity {
	return ruleIdentity{v: v}
}

type ruleIdentity struct {
	v TokenIdentity
}

func (r ruleIdentity) Identity(ctx context.Context, bearer string) (string, string, error) {
	sub, name, err := r.v.Identity(ctx, bearer)
	if errors.Is(err, ErrInvalidToken) {
		return "", "", fmt.Errorf("%w: %w", ruleapp.ErrInvalidToken, err)
	}
	return sub, name, err
}

// NewRulesHandler serves the rules endpoints from svc. Any other method on
// one of their paths gets 405 and any other path 404.
func NewRulesHandler(svc RuleService, log *slog.Logger) http.Handler {
	h := &rulesHandler{svc: svc, log: log}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+RulesPath, h.list)
	mux.HandleFunc("POST "+RulesPath, h.create)
	mux.HandleFunc("PUT "+RulesPath, h.update)
	mux.HandleFunc("DELETE "+RulesPath, h.delete)
	mux.HandleFunc("GET "+RulesExportPath, h.export)
	mux.HandleFunc("POST "+RulesImportPath, h.importRules)
	mux.HandleFunc("GET "+RulesHistoryPath, h.history)
	mux.HandleFunc("GET "+RulesStatusPath, h.status)
	return mux
}

type rulesHandler struct {
	svc RuleService
	log *slog.Logger
}

type ruleErrorJSON struct {
	Error  string `json:"error"`
	Detail string `json:"detail,omitempty"`
}

type rulesJSON struct {
	Rules []rules.Rule `json:"rules"`
}

type importJSON struct {
	Created   int          `json:"created"`
	Updated   int          `json:"updated"`
	Deleted   int          `json:"deleted"`
	Unchanged int          `json:"unchanged"`
	Rules     []rules.Rule `json:"rules"`
}

type actorJSON struct {
	Subject string `json:"subject"`
	Name    string `json:"name"`
}

type changeJSON struct {
	Seq       int64       `json:"seq"`
	RuleID    string      `json:"rule_id"`
	Namespace []string    `json:"namespace"`
	Table     string      `json:"table"`
	Action    string      `json:"action"`
	Actor     actorJSON   `json:"actor"`
	At        time.Time   `json:"at"`
	Previous  *rules.Rule `json:"previous"`
	New       *rules.Rule `json:"new"`
}

type historyJSON struct {
	Changes    []changeJSON `json:"changes"`
	NextBefore *int64       `json:"next_before"`
}

// statusJSON is the status answer. Reason is always present, empty when
// rules may be written.
type statusJSON struct {
	Spark        string `json:"spark"`
	RulesAllowed bool   `json:"rulesAllowed"`
	Reason       string `json:"reason"`
}

// request is a rules request whose token and query have been read.
type request struct {
	token string
	query map[string]string
}

// begin reads the bearer token and the query, which may hold the required
// parameters, each non-empty, and the optional ones, each at most once and
// nothing else. It writes the refusal and reports false when either is
// wrong.
func begin(w http.ResponseWriter, r *http.Request, required, optional []string) (request, bool) {
	token, ok := bearerToken(r.Header.Values("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, ruleErrorJSON{Error: "unauthorized"})
		return request{}, false
	}
	q, ok := readQuery(r.URL.RawQuery, required, optional)
	if !ok {
		writeJSON(w, http.StatusBadRequest, ruleErrorJSON{Error: "invalid_query"})
		return request{}, false
	}
	return request{token: token, query: q}, true
}

func readQuery(raw string, required, optional []string) (map[string]string, bool) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return nil, false
	}
	q := make(map[string]string, len(values))
	for k, v := range values {
		if len(v) != 1 || v[0] == "" || !slices.Contains(required, k) && !slices.Contains(optional, k) {
			return nil, false
		}
		q[k] = v[0]
	}
	return q, hasAll(q, required)
}

func hasAll(q map[string]string, keys []string) bool {
	for _, k := range keys {
		if _, ok := q[k]; !ok {
			return false
		}
	}
	return true
}

// list answers 200 with one table's rules.
func (h *rulesHandler) list(w http.ResponseWriter, r *http.Request) {
	req, ok := begin(w, r, []string{"catalog", "namespace", "table"}, nil)
	if !ok {
		return
	}
	t, ok := tableRef(req.query)
	if !ok {
		writeJSON(w, http.StatusBadRequest, ruleErrorJSON{Error: "invalid_query"})
		return
	}
	rs, err := h.svc.List(r.Context(), req.token, req.query["catalog"], *t)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rulesJSON{Rules: nonNil(rs)})
}

// create answers 201 with the rule as stored.
func (h *rulesHandler) create(w http.ResponseWriter, r *http.Request) {
	req, ok := begin(w, r, []string{"catalog"}, []string{"warehouse"})
	if !ok {
		return
	}
	rule, _, ok := h.readRule(w, r, req.query["catalog"], false)
	if !ok {
		return
	}
	out, err := h.svc.Create(r.Context(), req.token, req.query["warehouse"], rule)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// update answers 200 with the rule as stored. The body's version is the
// version the caller read and expects to replace.
func (h *rulesHandler) update(w http.ResponseWriter, r *http.Request) {
	req, ok := begin(w, r, []string{"catalog", "id"}, []string{"warehouse"})
	if !ok {
		return
	}
	rule, version, ok := h.readRule(w, r, req.query["catalog"], true)
	if !ok {
		return
	}
	out, err := h.svc.Update(r.Context(), req.token, req.query["warehouse"], req.query["id"], version, rule)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// delete answers 204.
func (h *rulesHandler) delete(w http.ResponseWriter, r *http.Request) {
	req, ok := begin(w, r, []string{"catalog", "id", "version"}, nil)
	if !ok {
		return
	}
	version, ok := positive(req.query["version"])
	if !ok {
		writeJSON(w, http.StatusBadRequest, ruleErrorJSON{Error: "invalid_query"})
		return
	}
	if err := h.svc.Delete(r.Context(), req.token, req.query["catalog"], req.query["id"], version); err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// exportTypes are the media types an export is served as.
var exportTypes = map[rules.Format]string{rules.FormatJSON: "application/json", rules.FormatYAML: "application/yaml"}

// export answers 200 with the catalog's document, as a download.
func (h *rulesHandler) export(w http.ResponseWriter, r *http.Request) {
	req, ok := begin(w, r, []string{"catalog"}, []string{"format"})
	if !ok {
		return
	}
	f := rules.Format(req.query["format"])
	if f == "" {
		f = rules.FormatJSON
	}
	contentType, ok := exportTypes[f]
	if !ok {
		writeJSON(w, http.StatusBadRequest, ruleErrorJSON{Error: "invalid_query"})
		return
	}
	data, err := h.svc.Export(r.Context(), req.token, req.query["catalog"], f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", attachment(req.query["catalog"]+"-rules."+string(f)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// importFormats are the media types an import may be sent as.
var importFormats = map[string]rules.Format{
	"application/json":   rules.FormatJSON,
	"application/yaml":   rules.FormatYAML,
	"application/x-yaml": rules.FormatYAML,
	"text/yaml":          rules.FormatYAML,
}

// importRules answers 200 with what the import changed and the catalog's
// rules after it.
func (h *rulesHandler) importRules(w http.ResponseWriter, r *http.Request) {
	req, ok := begin(w, r, []string{"catalog"}, []string{"warehouse"})
	if !ok {
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	f, ok := importFormats[mediaType]
	if err != nil || !ok {
		writeJSON(w, http.StatusUnsupportedMediaType, ruleErrorJSON{Error: "unsupported_media_type"})
		return
	}
	data, ok := readBody(w, r, maxImportBodyBytes)
	if !ok {
		return
	}
	res, err := h.svc.Import(r.Context(), req.token, req.query["catalog"], req.query["warehouse"], data, f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, importJSON{Created: res.Created, Updated: res.Updated, Deleted: res.Deleted, Unchanged: res.Unchanged, Rules: nonNil(res.Rules)})
}

// history answers 200 with a page of the catalog's changes, newest first.
func (h *rulesHandler) history(w http.ResponseWriter, r *http.Request) {
	req, ok := begin(w, r, []string{"catalog"}, []string{"namespace", "table", "rule_id", "before", "limit"})
	if !ok {
		return
	}
	q, ok := historyQuery(req.query)
	if !ok {
		writeJSON(w, http.StatusBadRequest, ruleErrorJSON{Error: "invalid_query"})
		return
	}
	page, err := h.svc.History(r.Context(), req.token, req.query["catalog"], q)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, historyOf(page))
}

// status answers 200 with whether Spark is on and whether a rule write
// would be let through now, and if not, the code it would be refused with.
func (h *rulesHandler) status(w http.ResponseWriter, r *http.Request) {
	req, ok := begin(w, r, []string{"catalog"}, nil)
	if !ok {
		return
	}
	s, err := h.svc.Status(r.Context(), req.token, req.query["catalog"])
	if err != nil {
		h.fail(w, r, err)
		return
	}
	spark := "off"
	if s.SparkEnabled {
		spark = "on"
	}
	writeJSON(w, http.StatusOK, statusJSON{Spark: spark, RulesAllowed: s.RulesAllowed, Reason: s.Reason})
}

// historyQuery reads the optional table, rule and page parameters. A table
// takes both namespace and table.
func historyQuery(q map[string]string) (ruleapp.HistoryQuery, bool) {
	out := ruleapp.HistoryQuery{RuleID: q["rule_id"]}
	_, hasNS := q["namespace"]
	_, hasTable := q["table"]
	if hasNS != hasTable {
		return out, false
	}
	var ok bool
	if out.Table, ok = tableRef(q); hasTable && !ok {
		return out, false
	}
	return pageParams(q, out)
}

func pageParams(q map[string]string, out ruleapp.HistoryQuery) (ruleapp.HistoryQuery, bool) {
	if v, set := q["before"]; set {
		before, ok := positive(v)
		if !ok {
			return out, false
		}
		out.Before = before
	}
	if v, set := q["limit"]; set {
		limit, ok := positive(v)
		if !ok || limit > ruleapp.MaxHistoryLimit {
			return out, false
		}
		out.Limit = int(limit)
	}
	return out, true
}

func historyOf(page ruleapp.HistoryPage) historyJSON {
	out := historyJSON{Changes: make([]changeJSON, len(page.Changes))}
	for i, c := range page.Changes {
		out.Changes[i] = changeJSON{
			Seq: c.Seq, RuleID: c.RuleID, Namespace: c.Namespace, Table: c.Table, Action: c.Action,
			Actor: actorJSON{Subject: c.Actor.Subject, Name: c.Actor.Name}, At: c.At,
			Previous: c.Previous, New: c.New,
		}
	}
	if page.NextBefore > 0 {
		out.NextBefore = &page.NextBefore
	}
	return out
}

// tableRef reads the namespace and table parameters, or nil and false when
// either is absent or the namespace has an empty level.
func tableRef(q map[string]string) (*ruleapp.TableRef, bool) {
	ns, table := q["namespace"], q["table"]
	if ns == "" || table == "" {
		return nil, false
	}
	levels := strings.Split(ns, namespaceSeparator)
	if slices.Contains(levels, "") {
		return nil, false
	}
	return &ruleapp.TableRef{Namespace: levels, Table: table}, true
}

func positive(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n > 0
}

// readRule reads one rule of catalog from the body and, when withVersion,
// the version it must have. It writes the refusal and reports false when
// the body is not one.
func (h *rulesHandler) readRule(w http.ResponseWriter, r *http.Request, catalog string, withVersion bool) (rules.Rule, int64, bool) {
	body, ok := readBody(w, r, maxRuleBodyBytes)
	if !ok {
		return rules.Rule{}, 0, false
	}
	if !json.Valid(body) {
		writeJSON(w, http.StatusBadRequest, ruleErrorJSON{Error: "invalid_body"})
		return rules.Rule{}, 0, false
	}
	rule, err := rules.ParseRule(catalog, body)
	if err != nil {
		h.fail(w, r, err)
		return rules.Rule{}, 0, false
	}
	version, ok := bodyVersion(body)
	if withVersion && !ok {
		writeJSON(w, http.StatusBadRequest, ruleErrorJSON{Error: "invalid_body"})
		return rules.Rule{}, 0, false
	}
	return rule, version, true
}

// bodyVersion reads a rule body's version, which must be a positive
// integer. ParseRule has already refused a body that repeats it.
func bodyVersion(body []byte) (int64, bool) {
	var v struct {
		Version *int64 `json:"version"`
	}
	if json.Unmarshal(body, &v) != nil || v.Version == nil || *v.Version <= 0 {
		return 0, false
	}
	return *v.Version, true
}

// readBody reads at most limit bytes of the body. It answers 413 for a
// larger one and 400 for one it cannot read.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		writeJSON(w, http.StatusRequestEntityTooLarge, ruleErrorJSON{Error: "body_too_large"})
	case err != nil:
		writeJSON(w, http.StatusBadRequest, ruleErrorJSON{Error: "invalid_body"})
	default:
		return data, true
	}
	return nil, false
}

func nonNil(rs []rules.Rule) []rules.Rule {
	if rs == nil {
		return []rules.Rule{}
	}
	return rs
}

// errorStatuses map the use case's errors to a status and code, first
// match wins.
var errorStatuses = []struct {
	err    error
	status int
	code   string
}{
	{ruleapp.ErrInvalidToken, http.StatusUnauthorized, "unauthorized"},
	{ruleapp.ErrForbidden, http.StatusForbidden, "forbidden"},
	{ruleapp.ErrRuleNotFound, http.StatusNotFound, "rule_not_found"},
	{ruleapp.ErrVersionConflict, http.StatusConflict, "version_conflict"},
	{ruleapp.ErrDuplicateMask, http.StatusConflict, "duplicate_mask"},
	{ruleapp.ErrCatalogMismatch, http.StatusBadRequest, "catalog_mismatch"},
	{ruleapp.ErrTooManyRules, http.StatusBadRequest, "too_many_rules"},
	{ruleapp.ErrTableNotFound, http.StatusUnprocessableEntity, "table_not_found"},
	{ruleapp.ErrTableForbidden, http.StatusUnprocessableEntity, "table_forbidden"},
	{ruleapp.ErrTypeMismatch, http.StatusUnprocessableEntity, "type_mismatch"},
	{ruleapp.ErrUnknownGroup, http.StatusUnprocessableEntity, "unknown_group"},
	{ruleapp.ErrWarehouseRequired, http.StatusUnprocessableEntity, "warehouse_required"},
	{ruleapp.ErrWarehouseUnavailable, http.StatusUnprocessableEntity, "warehouse_unavailable"},
	{ruleapp.ErrCatalogNotQueryable, http.StatusUnprocessableEntity, "catalog_not_queryable"},
	{ruleapp.ErrDryRunRefused, http.StatusUnprocessableEntity, "dry_run_refused"},
	{ruleapp.ErrExpressionRejected, http.StatusUnprocessableEntity, "expression_rejected"},
	// Its own code, so a client can tell an import too slow to check in
	// time (fewer rules, or a faster warehouse) from the store being down.
	{ruleapp.ErrImportTimeout, http.StatusGatewayTimeout, "import_timeout"},
	// A conflict with the cluster's state rather than with the request:
	// the same create succeeds unchanged once the cluster enforces
	// NetworkPolicy, and no retry before then will.
	{ruleapp.ErrNetworkPolicyNotEnforced, http.StatusConflict, "network_policy_not_enforced"},
}

// networkPolicyNotEnforcedDetail tells a catalog admin why a create was
// refused and who can change that. It is fixed text: what the canary
// found is the operator's to read in the verifier's log.
const networkPolicyNotEnforcedDetail = "This cluster does not enforce the network policies that access rules depend on, " +
	"so rules cannot be created until it does. An operator must install a network plugin that enforces NetworkPolicy."

// ruleCodeStatuses are the statuses of the rule model's own error codes.
var ruleCodeStatuses = map[rules.Code]int{
	rules.CodeInvalidRule:       http.StatusBadRequest,
	rules.CodeInvalidExpression: http.StatusBadRequest,
	rules.CodeUnknownMask:       http.StatusBadRequest,
	rules.CodeUnsafeSubquery:    http.StatusBadRequest,
	rules.CodeDuplicateMask:     http.StatusConflict,
	rules.CodeUnknownColumn:     http.StatusUnprocessableEntity,
	rules.CodeTypeMismatch:      http.StatusUnprocessableEntity,
}

// fail answers err. One the caller can act on gets its code and, where it
// has one, a detail; anything else is a 503 and is logged. Logged errors
// carry no token, rule text or name: the ports promise as much.
func (h *rulesHandler) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, code := errorStatus(err)
	if status == http.StatusServiceUnavailable {
		h.log.ErrorContext(r.Context(), "authz: rules request failed", "err", err)
		writeJSON(w, status, ruleErrorJSON{Error: code})
		return
	}
	writeJSON(w, status, ruleErrorJSON{Error: code, Detail: errorDetail(err)})
}

func errorStatus(err error) (int, string) {
	// A closed write gate is a conflict with how the data plane is set up,
	// which an admin resolves; its code says which check closed it.
	var closed *ruleapp.UnavailableError
	if errors.As(err, &closed) {
		return http.StatusConflict, closed.Code
	}
	for _, e := range errorStatuses {
		if errors.Is(err, e.err) {
			return e.status, e.code
		}
	}
	code := rules.CodeOf(err)
	if status, ok := ruleCodeStatuses[code]; ok {
		return status, string(code)
	}
	if code != "" {
		return http.StatusBadRequest, string(code)
	}
	return http.StatusServiceUnavailable, "rules_unavailable"
}

// errorDetail is what a refusal may tell the caller beyond its code: the
// index of an imported rule that failed, then Trino's message for an
// expression it rejected, the two types of a mismatch, which group field
// and index named an unknown group, the fixed explanation of a cluster
// that does not enforce NetworkPolicy, or what an admin must do to open a
// closed write gate. Nothing else from the request.
func errorDetail(err error) string {
	var parts []string
	d := causeDetail(err)
	var ie *ruleapp.IndexError
	if errors.As(err, &ie) {
		index := fmt.Sprintf("rules[%d]", ie.Index)
		parts = append(parts, index)
		// A document's rule errors already name their index.
		d = strings.TrimPrefix(d, index+": ")
	}
	if d != "" {
		parts = append(parts, d)
	}
	return strings.Join(parts, ": ")
}

func causeDetail(err error) string {
	var rejected *ruleapp.ExpressionRejectedError
	var mismatch *ruleapp.TypeMismatchError
	var group *ruleapp.UnknownGroupError
	var closed *ruleapp.UnavailableError
	switch {
	case errors.As(err, &closed):
		// Fixed text that names no credential: the gate promises as much.
		return closed.Detail
	case errors.As(err, &rejected):
		return rejected.Message
	case errors.As(err, &mismatch):
		return fmt.Sprintf("expected %s, got %s", mismatch.Expected, mismatch.Actual)
	case errors.As(err, &group):
		return fmt.Sprintf("%s[%d]", group.Field, group.Index)
	case errors.Is(err, ruleapp.ErrNetworkPolicyNotEnforced):
		return networkPolicyNotEnforcedDetail
	case rules.CodeOf(err) == rules.CodeUnsafeSubquery:
		// Fixed text and an offset, never the expression: it says how to
		// rewrite the filter, which the caller needs to save it at all.
		return ruleDetail(err)
	}
	return ""
}

// ruleDetail is a rules.Error's Detail.
func ruleDetail(err error) string {
	var e *rules.Error
	if errors.As(err, &e) {
		return e.Detail
	}
	return ""
}

// attachment is a Content-Disposition naming a download name. A name of
// only letters, digits, dots, dashes and underscores is sent as it is;
// any other goes in RFC 5987's filename*, percent-encoded, beside a plain
// fallback, so no catalog name can break out of the header's quoting.
func attachment(name string) string {
	ext := name[strings.LastIndexByte(name, '.'):]
	if strings.IndexFunc(name, func(c rune) bool { return !isNameChar(c) }) < 0 {
		return `attachment; filename="` + name + `"`
	}
	return `attachment; filename="rules` + ext + `"; filename*=UTF-8''` + percentEncode(name)
}

func isNameChar(c rune) bool {
	return c < utf8.RuneSelf && (unicode.IsLetter(c) || unicode.IsDigit(c)) || strings.ContainsRune(".-_", c)
}

// percentEncode encodes every byte of s but RFC 5987's attr-chars.
func percentEncode(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c < 0x80 && (isNameChar(rune(c)) || strings.IndexByte("!#$&+^`|~", c) >= 0) {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}
