// Package polaris is the auth gateway's client for Apache Polaris. As the
// identity store (app.IdentityStore, through a conversion in the composition
// root) it creates catalog principals and the principal roles that stand for
// IdP groups, and assigns and revokes principals' roles through the
// management API. As the catalog directory (app.CatalogDirectory, likewise)
// it lists catalogs and asks whether a user's own token may browse one. For
// the gateway's groups endpoint it lists and creates the principal roles
// that stand for IdP groups. For the rules API (ruleapp.AccessManager and
// ruleapp.TableSchemas) it asks whether a caller's own token may manage
// access on a catalog, and loads a table's current schema with that token.
// For the rules API's write gate it asks whether Spark's principal still
// exists.
//
// Every error names the operation and an HTTP status or a transport failure,
// never a principal or role name, a credential, a token or a response body:
// the caller logs errors as they are, and the names come from users' tokens.
package polaris

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
	"github.com/allodium-co/dataplane/internal/authz/rules"
)

// The client is the rules API's catalog: it decides who may manage access
// and loads the schemas rules are checked against.
var (
	_ ruleapp.AccessManager = (*Client)(nil)
	_ ruleapp.TableSchemas  = (*Client)(nil)
)

const (
	// ManagedRoleProperty marks a principal role as managed by the IdP when
	// its value is "true". Only such roles are reported by ManagedRoles, and
	// so only they are ever assigned or revoked. Polaris's own federated
	// flag cannot serve: Polaris refuses to assign a federated role.
	ManagedRoleProperty = "allodium.idp-group"

	// callTimeout bounds one store call, token fetch and one retry
	// included. The caller has no deadline beyond the browser request's, so
	// a slow Polaris must become a fast denial, not a hung request.
	callTimeout = 5 * time.Second
	// maxBodyBytes caps every response read. A role list is a few KiB; the
	// cap stops a misbehaving endpoint from exhausting the sidecar's memory.
	maxBodyBytes = 1 << 20
	// tokenSlack is how long before its expiry a cached token is replaced,
	// so a token is never sent in the last moments of its life.
	tokenSlack = 30 * time.Second

	// oauthPath is Polaris's client-credentials endpoint, relative to the
	// base URL.
	oauthPath = "/api/catalog/v1/oauth/tokens"
	// oauthScope activates every principal role the credential's principal
	// holds; it is service_admin that makes the management calls succeed.
	oauthScope = "PRINCIPAL_ROLE:ALL"
	// managementPath is the management API root, relative to the base URL.
	managementPath = "/api/management/v1"
	// catalogAPIPath is the Iceberg REST API root, relative to the base URL.
	catalogAPIPath = "/api/catalog/v1"
)

// Client is the gateway's identity store on one Polaris. It authenticates with the
// clientId:clientSecret read from a file and caches the token it gets.
// Build one with New; it is safe for concurrent use.
type Client struct {
	base           string
	credentialFile string
	http           *http.Client
	now            func() time.Time

	// mu guards the cached token and serialises fetches, so callers that
	// find no usable token share one fetch.
	mu     sync.Mutex
	token  string
	expiry time.Time
}

// New returns a Client for the Polaris at baseURL (scheme, host and an
// optional path prefix; see ValidateURL), authenticating with the
// credential in credentialFile. The file is read on every token fetch, not
// here: it may be missing or empty until a bootstrap job writes it, and a
// rewritten credential takes effect without a restart. Until it holds a
// usable credential every call errors. now defaults to time.Now.
func New(baseURL, credentialFile string, now func() time.Time) (*Client, error) {
	if err := ValidateURL(baseURL); err != nil {
		return nil, err
	}
	if credentialFile == "" {
		return nil, errors.New("polaris: a credential file is required")
	}
	if now == nil {
		now = time.Now
	}
	return &Client{
		base:           strings.TrimRight(baseURL, "/"),
		credentialFile: credentialFile,
		http:           newHTTPClient(),
		now:            now,
	}, nil
}

// newHTTPClient refuses redirects: a bearer token or client secret is sent
// to the configured Polaris and nowhere else, and a redirect surfaces as its
// 3xx status instead.
func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: callTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ValidateURL accepts an absolute http or https URL with a host and nothing
// after the path: no query, fragment or user info. Plain http is allowed
// because Polaris is usually reached inside the cluster. The value is not
// echoed, since a URL with user info carries a credential.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !isBaseURL(u) {
		return errors.New("polaris: url must be an absolute http:// or https:// URL with a host and no query, fragment or user info")
	}
	return nil
}

func isBaseURL(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Opaque == "" && u.User == nil && !hasSuffix(u)
}

func hasSuffix(u *url.URL) bool {
	return u.RawQuery != "" || u.ForceQuery || u.Fragment != ""
}

// EnsurePrincipal creates the principal; one that already exists (409) is
// success. The 201 response carries a newly generated client credential for
// the principal. Nothing here uses it, so it is discarded unread: users
// reach Polaris with their own token, never with a principal credential.
func (c *Client) EnsurePrincipal(ctx context.Context, name string) error {
	const op = "create principal"
	body, err := json.Marshal(createPrincipalRequest{Principal: named{Name: name}})
	if err != nil {
		return fmt.Errorf("polaris: %s: encode request", op)
	}
	status, _, err := c.call(ctx, request{op: op, method: http.MethodPost, path: "/principals", body: body})
	if err != nil {
		return err
	}
	return expect(op, status, http.StatusCreated, http.StatusConflict)
}

// PrincipalExists reads principal name with the client's own credential
// and reports whether Polaris has it: true on 200, false on 404. Any other
// status is an error, so a caller that needs the principal gone never
// mistakes a refusal or an outage for its absence. The response, which
// describes the principal, is never read.
func (c *Client) PrincipalExists(ctx context.Context, name string) (bool, error) {
	const op = "read principal"
	p, err := segment(name)
	if err != nil {
		return false, fmt.Errorf("polaris: %s: %w", op, err)
	}
	status, _, err := c.call(ctx, request{op: op, method: http.MethodGet, path: "/principals/" + p})
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		return false, nil
	}
	if err := expect(op, status, http.StatusOK); err != nil {
		return false, err
	}
	return true, nil
}

// ManagedRoles lists every principal role and keeps those whose
// ManagedRoleProperty is "true". The request sends neither pageSize nor
// pageToken, and Polaris then answers with every role in one response unless
// a maximum page size is configured, which it is not by default.
func (c *Client) ManagedRoles(ctx context.Context) ([]string, error) {
	roles, err := c.listRoles(ctx, "list principal roles", "/principal-roles")
	if err != nil {
		return nil, err
	}
	var managed []string
	for _, r := range roles {
		if r.Properties[ManagedRoleProperty] == "true" {
			managed = append(managed, r.Name)
		}
	}
	return managed, nil
}

// ErrRoleNotManaged is CreateManagedRole's answer for a principal role that
// exists without ManagedRoleProperty set to "true".
var ErrRoleNotManaged = errors.New("polaris: create managed role: the role exists and is not managed")

// CreateManagedRole creates principal role name, marked with
// ManagedRoleProperty and with no grants, and reports whether it did. A role
// that already exists is read back: false if it is marked, ErrRoleNotManaged
// if not. An unmarked role is never marked here, since that would hand
// whatever it already holds to the IdP group of that name.
func (c *Client) CreateManagedRole(ctx context.Context, name string) (bool, error) {
	const op = "create managed role"
	seg, err := segment(name)
	if err != nil {
		return false, fmt.Errorf("polaris: %s: %w", op, err)
	}
	body, err := json.Marshal(createRoleRequest{PrincipalRole: role{Name: name, Properties: map[string]string{ManagedRoleProperty: "true"}}})
	if err != nil {
		return false, fmt.Errorf("polaris: %s: encode request", op)
	}
	status, _, err := c.call(ctx, request{op: op, method: http.MethodPost, path: "/principal-roles", body: body})
	if err != nil {
		return false, err
	}
	if status == http.StatusConflict {
		return false, c.checkManaged(ctx, seg)
	}
	if err := expect(op, status, http.StatusCreated); err != nil {
		return false, err
	}
	return true, nil
}

// checkManaged reads the principal role at path segment seg and errors
// unless it is marked managed.
func (c *Client) checkManaged(ctx context.Context, seg string) error {
	const op = "read principal role"
	status, data, err := c.call(ctx, request{op: op, method: http.MethodGet, path: "/principal-roles/" + seg, keep: http.StatusOK})
	if err != nil {
		return err
	}
	if err := expect(op, status, http.StatusOK); err != nil {
		return err
	}
	var r role
	if json.Unmarshal(data, &r) != nil || r.Name == "" {
		return fmt.Errorf("polaris: %s: malformed response", op)
	}
	if r.Properties[ManagedRoleProperty] != "true" {
		return ErrRoleNotManaged
	}
	return nil
}

// AssignedRoles lists the principal roles assigned to principal, managed or
// not. The endpoint does not paginate.
func (c *Client) AssignedRoles(ctx context.Context, principal string) ([]string, error) {
	const op = "list assigned roles"
	p, err := segment(principal)
	if err != nil {
		return nil, fmt.Errorf("polaris: %s: %w", op, err)
	}
	roles, err := c.listRoles(ctx, op, "/principals/"+p+"/principal-roles")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(roles))
	for _, r := range roles {
		names = append(names, r.Name)
	}
	return names, nil
}

// AssignRole assigns role to principal. Polaris answers 201, also for an
// assignment that already exists; 409 is accepted only as a safety net.
func (c *Client) AssignRole(ctx context.Context, principal, role string) error {
	const op = "assign principal role"
	p, err := segment(principal)
	if err != nil {
		return fmt.Errorf("polaris: %s: %w", op, err)
	}
	body, err := json.Marshal(grantRoleRequest{PrincipalRole: named{Name: role}})
	if err != nil {
		return fmt.Errorf("polaris: %s: encode request", op)
	}
	status, _, err := c.call(ctx, request{op: op, method: http.MethodPut, path: "/principals/" + p + "/principal-roles", body: body})
	if err != nil {
		return err
	}
	return expect(op, status, http.StatusCreated, http.StatusConflict)
}

// RevokeRole revokes role from principal. Polaris answers 204. A role that
// exists but is not assigned gets 400 with error type GRANT_NOT_FOUND, which
// is success: another sync or an operator revoked it first. A 404, for a
// role or principal that does not exist, is success too.
func (c *Client) RevokeRole(ctx context.Context, principal, role string) error {
	const op = "revoke principal role"
	p, perr := segment(principal)
	r, rerr := segment(role)
	if err := errors.Join(perr, rerr); err != nil {
		return fmt.Errorf("polaris: %s: %w", op, err)
	}
	status, data, err := c.call(ctx, request{op: op, method: http.MethodDelete, path: "/principals/" + p + "/principal-roles/" + r, keep: http.StatusBadRequest})
	if err != nil {
		return err
	}
	if status == http.StatusBadRequest && errorType(data) == "GRANT_NOT_FOUND" {
		return nil
	}
	return expect(op, status, http.StatusNoContent, http.StatusNotFound)
}

// Catalog is the part of a Polaris catalog entity a catalog list shows.
// Everything else, such as its storage configuration, is never decoded.
type Catalog struct {
	Name       string            `json:"name"`
	Type       string            `json:"type"`
	Properties map[string]string `json:"properties"`
}

// ListCatalogs lists every catalog. Polaris allows this to
// service_admin only. The endpoint does not paginate: one response holds
// every catalog.
func (c *Client) ListCatalogs(ctx context.Context) ([]Catalog, error) {
	const op = "list catalogs"
	status, data, err := c.call(ctx, request{op: op, method: http.MethodGet, path: "/catalogs", keep: http.StatusOK})
	if err != nil {
		return nil, err
	}
	if err := expect(op, status, http.StatusOK); err != nil {
		return nil, err
	}
	var doc struct {
		Catalogs *[]Catalog `json:"catalogs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Catalogs == nil {
		return nil, fmt.Errorf("polaris: %s: malformed response", op)
	}
	return *doc.Catalogs, nil
}

// CanBrowse lists the namespaces at catalog's root with bearer, the user's
// own access token, and reports whether Polaris allowed it: true on 200,
// false on 403 (the token's principal lacks the privilege) or 404 (no such
// catalog). Any other status is an error. The service token is never used
// here, and a 401 is not retried: the token is the user's, not ours to
// replace.
//
// A name that cannot be a path segment is reported as not browsable without
// a call: no request through the gateway, whose paths are normalised, could
// open it either.
func (c *Client) CanBrowse(ctx context.Context, catalog, bearer string) (bool, error) {
	return c.probe(ctx, "probe catalog", catalog, bearer, func(seg string) string {
		return catalogAPIPath + "/" + seg + "/namespaces"
	})
}

// CanManageAccess lists catalog's catalog roles through the management API
// with bearer, the caller's own access token, and reports whether Polaris
// allowed it: true on 200, false on 403 or 404 (no such catalog). Any other
// status is an error. Like CanBrowse it never uses the service token, never
// retries a 401, and answers false without a call for a name that cannot be
// a path segment.
//
// Listing a catalog's catalog roles is what Polaris authorizes with
// CATALOG_ROLE_LIST, and of the privileges the management API lets anyone
// grant on a catalog, only CATALOG_MANAGE_ACCESS implies it: it is
// CATALOG_ROLE_LIST's super-privilege in PolarisAuthorizerImpl, and none of
// the other CatalogPrivilege values of the management spec is (Polaris
// 1.9.1). So a 200 here means the caller may manage access on the catalog,
// decided by Polaris with the caller's own grants. The response lists role
// names the answer does not need, so it is never read.
func (c *Client) CanManageAccess(ctx context.Context, catalog, bearer string) (bool, error) {
	return c.probe(ctx, "check manage access", catalog, bearer, func(seg string) string {
		return managementPath + "/catalogs/" + seg + "/catalog-roles"
	})
}

// probe GETs the path pathFor builds from catalog's escaped segment with
// bearer, and maps 200 to true and 403 and 404 to false.
func (c *Client) probe(ctx context.Context, op, catalog, bearer string, pathFor func(seg string) string) (bool, error) {
	if bearer == "" {
		return false, fmt.Errorf("polaris: %s: no bearer token", op)
	}
	seg, err := segment(catalog)
	if err != nil {
		return false, nil
	}
	status, _, err := c.userGet(ctx, userRequest{op: op, path: pathFor(seg), bearer: bearer})
	if err != nil {
		return false, err
	}
	if status == http.StatusForbidden || status == http.StatusNotFound {
		return false, nil
	}
	if err := expect(op, status, http.StatusOK); err != nil {
		return false, err
	}
	return true, nil
}

// maxTableMetadataBytes caps a loadTable response. Table metadata grows with
// the table's schemas, partition specs, snapshots and properties: a table
// whose old snapshots are expired stays well under a MiB, and the cap leaves
// room for far more while still bounding what one rules request can make the
// gateway hold. A table over it fails the request rather than being read in
// part.
const maxTableMetadataBytes = 8 << 20

// TableSchema loads table of namespace in catalog through the Iceberg REST
// API with bearer, the caller's own access token, and returns its current
// schema's top-level fields. The service token is never used and a 401 is
// never retried, as in CanBrowse. The request sends no
// X-Iceberg-Access-Delegation header, so Polaris vends no storage
// credential: the schema is all that is wanted. 404 is
// ruleapp.ErrTableNotFound and 403 ruleapp.ErrTableForbidden; any other
// status is an error.
//
// The namespace levels are joined with the unit separator and escaped as
// one path segment, as the Iceberg REST spec has it. A catalog, namespace or
// table name that cannot be a path segment, and a namespace level that is
// empty or holds the separator itself, is ErrTableNotFound without a call:
// no such name reaches a table through the gateway either.
func (c *Client) TableSchema(ctx context.Context, catalog string, namespace []string, table, bearer string) (rules.Schema, error) {
	const op = "load table"
	if bearer == "" {
		return rules.Schema{}, fmt.Errorf("polaris: %s: no bearer token", op)
	}
	path, ok := tablePath(catalog, namespace, table)
	if !ok {
		return rules.Schema{}, ruleapp.ErrTableNotFound
	}
	status, data, err := c.userGet(ctx, userRequest{op: op, path: path, bearer: bearer, keep: http.StatusOK, limit: maxTableMetadataBytes})
	if err != nil {
		return rules.Schema{}, err
	}
	switch status {
	case http.StatusNotFound:
		return rules.Schema{}, ruleapp.ErrTableNotFound
	case http.StatusForbidden:
		return rules.Schema{}, ruleapp.ErrTableForbidden
	case http.StatusOK:
		return currentSchema(op, data)
	}
	return rules.Schema{}, expect(op, status, http.StatusOK)
}

// namespaceSeparator joins a namespace's levels in an Iceberg REST path.
const namespaceSeparator = "\x1f"

// tablePath is the loadTable path of table, or false when a name cannot be
// part of it. It asks for the table as it is, all snapshots included: Polaris
// 1.9.1 answers snapshots=refs with 400 ("Cannot set metadata location with
// changes to table metadata") for any table with more than one snapshot.
func tablePath(catalog string, namespace []string, table string) (string, bool) {
	if len(namespace) == 0 || slices.ContainsFunc(namespace, func(l string) bool {
		return l == "" || strings.Contains(l, namespaceSeparator)
	}) {
		return "", false
	}
	cat, cerr := segment(catalog)
	ns, nerr := segment(strings.Join(namespace, namespaceSeparator))
	tbl, terr := segment(table)
	if errors.Join(cerr, nerr, terr) != nil {
		return "", false
	}
	return catalogAPIPath + "/" + cat + "/namespaces/" + ns + "/tables/" + tbl, true
}

// tableMetadata is the part of a loadTable response a schema is read from.
// Everything else, the storage location and config included, is never
// decoded.
type tableMetadata struct {
	Metadata *struct {
		CurrentSchemaID *int            `json:"current-schema-id"`
		Schemas         []icebergSchema `json:"schemas"`
	} `json:"metadata"`
}

type icebergSchema struct {
	SchemaID int            `json:"schema-id"`
	Fields   []icebergField `json:"fields"`
}

type icebergField struct {
	ID       int         `json:"id"`
	Name     string      `json:"name"`
	Type     icebergType `json:"type"`
	Required bool        `json:"required"`
}

// icebergType is a field's type as rules.Field has it: a primitive as the
// string table metadata writes it, and a nested type, which table metadata
// writes as an object, as that object's type: "struct", "list" or "map".
type icebergType string

func (t *icebergType) UnmarshalJSON(data []byte) error {
	var primitive string
	if json.Unmarshal(data, &primitive) == nil {
		*t = icebergType(primitive)
		return nil
	}
	var nested struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &nested); err != nil {
		return err
	}
	switch nested.Type {
	case "struct", "list", "map":
		*t = icebergType(nested.Type)
		return nil
	}
	return errors.New("not an iceberg type")
}

// currentSchema reads the current schema's top-level fields out of a
// loadTable response. A response without a current schema id, without the
// schema that id names, or with a field that has no name or type is
// malformed.
func currentSchema(op string, data []byte) (rules.Schema, error) {
	var doc tableMetadata
	if json.Unmarshal(data, &doc) != nil || doc.Metadata == nil || doc.Metadata.CurrentSchemaID == nil {
		return rules.Schema{}, fmt.Errorf("polaris: %s: malformed response", op)
	}
	i := slices.IndexFunc(doc.Metadata.Schemas, func(s icebergSchema) bool {
		return s.SchemaID == *doc.Metadata.CurrentSchemaID
	})
	if i < 0 {
		return rules.Schema{}, fmt.Errorf("polaris: %s: the current schema is missing", op)
	}
	return schemaFields(op, doc.Metadata.Schemas[i].Fields)
}

func schemaFields(op string, fields []icebergField) (rules.Schema, error) {
	out := make([]rules.Field, 0, len(fields))
	for _, f := range fields {
		if f.Name == "" || f.Type == "" {
			return rules.Schema{}, fmt.Errorf("polaris: %s: malformed response", op)
		}
		out = append(out, rules.Field{ID: f.ID, Name: f.Name, Type: string(f.Type), Required: f.Required})
	}
	return rules.Schema{Fields: out}, nil
}

// userRequest is one GET made with a caller's own token. path is relative
// to the base URL and already escaped. keep is the one status whose body is
// wanted (0 for none), read up to limit bytes (0 for maxBodyBytes).
type userRequest struct {
	op     string
	path   string
	bearer string
	keep   int
	limit  int
}

// userGet sends r under callTimeout with r.bearer, once: a 401 is the
// caller's token refused, not ours to replace.
func (c *Client) userGet(ctx context.Context, r userRequest) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+r.path, http.NoBody)
	if err != nil {
		return 0, nil, fmt.Errorf("polaris: %s: cannot build request", r.op)
	}
	req.Header.Set("Authorization", "Bearer "+r.bearer)
	req.Header.Set("Accept", "application/json")
	status, data, err := c.exchangeUpTo(req, r.keep, cmp.Or(r.limit, maxBodyBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("polaris: %s: %w", r.op, err)
	}
	return status, data, nil
}

// errorType returns the type of a Polaris error response, or "" when data
// is not one. Only that field is decoded; the message is never read.
func errorType(data []byte) string {
	var doc struct {
		Error struct {
			Type string `json:"type"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return ""
	}
	return doc.Error.Type
}

// segment escapes name as one URL path segment. "." and ".." are refused
// rather than escaped: url.PathEscape leaves dots alone, and a server that
// removes dot segments would turn /principals/../principal-roles/x, a
// revocation, into a request on the role x itself.
func segment(name string) (string, error) {
	if name == "" || name == "." || name == ".." {
		return "", errors.New("name is not usable as a path segment")
	}
	return url.PathEscape(name), nil
}

func (c *Client) listRoles(ctx context.Context, op, path string) ([]role, error) {
	status, data, err := c.call(ctx, request{op: op, method: http.MethodGet, path: path, keep: http.StatusOK})
	if err != nil {
		return nil, err
	}
	if err := expect(op, status, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeRoles(op, data)
}

// decodeRoles reads a PrincipalRoles document. Its roles field is required:
// a response without it is malformed, not an empty list.
func decodeRoles(op string, data []byte) ([]role, error) {
	var doc struct {
		Roles *[]role `json:"roles"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Roles == nil {
		return nil, fmt.Errorf("polaris: %s: malformed response", op)
	}
	return *doc.Roles, nil
}

// expect maps a status outside ok to an error naming only op and status.
func expect(op string, status int, ok ...int) error {
	if slices.Contains(ok, status) {
		return nil
	}
	return fmt.Errorf("polaris: %s: HTTP %d", op, status)
}

type named struct {
	Name string `json:"name"`
}

type createPrincipalRequest struct {
	Principal named `json:"principal"`
}

type grantRoleRequest struct {
	PrincipalRole named `json:"principalRole"`
}

type createRoleRequest struct {
	PrincipalRole role `json:"principalRole"`
}

type role struct {
	Name       string            `json:"name"`
	Properties map[string]string `json:"properties"`
}

// request is one management API call. path is relative to the management
// root and already escaped. keep is the one status whose response body is
// wanted (0 for none); every other body is drained unread.
type request struct {
	op     string
	method string
	path   string
	body   []byte
	keep   int
}

// call sends r under callTimeout. When Polaris refuses the token (401), the
// token is dropped and r is sent once more with a new one, which covers a
// token revoked or a credential rotated before the cached token expired.
func (c *Client) call(ctx context.Context, r request) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	status, data, err := c.attempt(ctx, r)
	if err == nil && status == http.StatusUnauthorized {
		return c.attempt(ctx, r)
	}
	return status, data, err
}

func (c *Client) attempt(ctx context.Context, r request) (int, []byte, error) {
	token, err := c.bearer(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("polaris: %s: %w", r.op, err)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, c.base+managementPath+r.path, bytes.NewReader(r.body))
	if err != nil {
		// Not wrapped: a URL parse error prints the URL, names included.
		return 0, nil, fmt.Errorf("polaris: %s: cannot build request", r.op)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if r.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	status, data, err := c.exchange(req, r.keep)
	if err != nil {
		return 0, nil, fmt.Errorf("polaris: %s: %w", r.op, err)
	}
	if status == http.StatusUnauthorized {
		c.dropToken(token)
	}
	return status, data, nil
}

// exchange sends req and returns the status and, if the status is keep, the
// body, read through the maxBodyBytes bound. Errors never include the request URL.
func (c *Client) exchange(req *http.Request, keep int) (int, []byte, error) {
	return c.exchangeUpTo(req, keep, maxBodyBytes)
}

// exchangeUpTo is exchange with its own bound on the body read.
func (c *Client) exchangeUpTo(req *http.Request, keep, limit int) (int, []byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("transport error: %w", withoutURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != keep {
		// Draining lets the connection be reused; the cap bounds the cost.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyBytes))
		return resp.StatusCode, nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return 0, nil, fmt.Errorf("read response: %w", withoutURL(err))
	}
	if len(data) > limit {
		return 0, nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return resp.StatusCode, data, nil
}

// withoutURL strips the *url.Error the HTTP client wraps its failures in.
// Its message starts with the request URL, which contains principal and
// role names; the network error underneath names at most a host and port.
func withoutURL(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		return ue.Err
	}
	return err
}

// bearer returns a cached token, or fetches one when there is none or it is
// within tokenSlack of expiring. A token whose lifetime is shorter than
// tokenSlack is used for this call only.
func (c *Client) bearer(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.token != "" && now.Before(c.expiry) {
		return c.token, nil
	}
	token, ttl, err := c.fetchToken(ctx)
	if err != nil {
		return "", err
	}
	c.token, c.expiry = token, now.Add(ttl-tokenSlack)
	return token, nil
}

// dropToken forgets token after Polaris refused it, unless another caller
// has already replaced it.
func (c *Client) dropToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == token {
		c.token = ""
	}
}

// fetchToken exchanges the credential for a token. The response holds the
// token itself, so neither it nor a decode error is ever included in an
// error.
func (c *Client) fetchToken(ctx context.Context) (string, time.Duration, error) {
	id, secret, err := c.readCredential()
	if err != nil {
		return "", 0, err
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {id},
		"client_secret": {secret},
		"scope":         {oauthScope},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+oauthPath, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, errors.New("token: cannot build request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	status, data, err := c.exchange(req, http.StatusOK)
	if err != nil {
		return "", 0, fmt.Errorf("token: %w", err)
	}
	if status != http.StatusOK {
		return "", 0, fmt.Errorf("token: HTTP %d", status)
	}
	return parseToken(data)
}

func parseToken(data []byte) (string, time.Duration, error) {
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if json.Unmarshal(data, &t) != nil || t.AccessToken == "" {
		return "", 0, errors.New("token: malformed response")
	}
	return t.AccessToken, time.Duration(t.ExpiresIn) * time.Second, nil
}

// readCredential reads the credential file afresh. A missing file (a Secret
// without the key) and an empty one (not provisioned yet) are errors, so the
// caller fails closed until the credential appears.
func (c *Client) readCredential() (id, secret string, err error) {
	raw, err := os.ReadFile(c.credentialFile)
	if err != nil {
		return "", "", fmt.Errorf("credential unavailable: %w", err)
	}
	return parseCredential(raw)
}

// parseCredential splits clientId:clientSecret at the first colon, as the
// bootstrap job writes it. Surrounding whitespace is dropped, since a
// trailing newline is the usual by-hand mistake and Polaris never generates
// whitespace in a credential. The contents are never put in an error.
func parseCredential(raw []byte) (id, secret string, err error) {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return "", "", errors.New("credential file is empty; it is written once the catalog bootstrap provisions the identity-sync principal")
	}
	id, secret, ok := strings.Cut(s, ":")
	if !ok || id == "" || secret == "" {
		return "", "", errors.New("credential file is malformed; want clientId:clientSecret")
	}
	return id, secret, nil
}
