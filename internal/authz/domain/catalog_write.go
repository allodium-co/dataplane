package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The catalog write guard.
//
// The gateway forwards a catalog request to Polaris with the user's own
// token, and Polaris authorizes it with the user's grants. Those grants are
// not enough on their own: Polaris checks the locations a table commit sets,
// and a snapshot's manifest-list location, but not the manifests a snapshot
// lists inline nor the files a manifest lists. A user who may write to a
// table in their own namespace could otherwise commit an add-snapshot that
// lists another table's manifests, then read that table's rows through their
// own, and have Polaris's purge delete the other table's files when they drop
// theirs. So on the catalog host the verifier lets a write through only if
// it is one the workspace UI makes: a method and path on the allowlist below
// and, for the routes that carry a body the UI builds, a body of exactly the
// shape the UI sends. Everything else is refused, so an endpoint Polaris adds
// later stays refused until it is added here.
//
// The body check is only worth anything if Polaris reads the same bytes the
// same way, and Polaris parses JSON with Jackson. Wherever Go and Jackson
// could disagree the guard refuses instead of guessing: duplicate keys (which
// one wins is the reader's choice), keys that differ only in case (Go's
// struct decoding takes them for one, Jackson does not, so the guard never
// decodes into structs), tokens after the value (Jackson ignores them, Go
// would read a second value), lone surrogates (Go reads U+FFFD, Jackson keeps
// the surrogate), a byte order mark (Jackson skips it, Go does not), and any
// content encoding, which would have Polaris parse other bytes than the
// verifier did.
//
// The guard is the gateway's only. Warehouses commit to Polaris in-plane,
// not through the gateway, and Spark is an in-plane engine that can commit
// foreign file references too: Iceberg's Spark extensions are on, so
// add_files, register_table and rewrite_table_path are callable, and Spark
// reaches Polaris directly. That adds no exposure today, because Spark holds
// the bucket-wide key and is documented as no boundary between users. If
// Spark ever moves to scoped credentials, this guard alone is not enough.

// Causes behind ReasonCatalogWriteRefused, for the decision log only. Like
// the Reasons, they must not change once shipped.
const (
	CauseCatalogRouteNotAllowed Reason = "catalog_route_not_allowed"
	CauseCatalogBodyEncoding    Reason = "catalog_body_encoding"
	CauseCatalogBodyContentType Reason = "catalog_body_content_type"
	CauseCatalogBodyPartial     Reason = "catalog_body_partial"
	CauseCatalogBodySize        Reason = "catalog_body_size"
	CauseCatalogBodyLength      Reason = "catalog_body_length"
	CauseCatalogBodyEmpty       Reason = "catalog_body_empty"
	CauseCatalogBodyUTF8        Reason = "catalog_body_utf8"
	CauseCatalogBodyJSON        Reason = "catalog_body_json"
	CauseCatalogBodyDepth       Reason = "catalog_body_depth"
	CauseCatalogBodyString      Reason = "catalog_body_string"
	CauseCatalogBodyDuplicate   Reason = "catalog_body_duplicate_key"
	CauseCatalogBodySchema      Reason = "catalog_body_schema"
	CauseCatalogUpdateAction    Reason = "catalog_update_action"
	CauseCatalogLocationProp    Reason = "catalog_location_property"
)

// catalogRefusal is a refused catalog write whose cause is code. detail must
// be a fixed description, never request content.
func catalogRefusal(code Reason, detail string) *Error {
	return &Error{Reason: ReasonCatalogWriteRefused, code: code, detail: detail}
}

// catalogRoute is one write the workspace UI makes: a method, a path pattern
// split on '/', and the shape its body must have, or nil when the route's
// body is not checked.
type catalogRoute struct {
	method  string
	pattern []string
	body    func(jsonValue) error
}

func route(method, pattern string, body func(jsonValue) error) catalogRoute {
	return catalogRoute{method: method, pattern: strings.Split(pattern, "/"), body: body}
}

// tableRenamePattern is Iceberg REST's table rename; its '*' is the catalog.
// Iceberg has no namespace rename, so this is the one way a table's name
// changes through the gateway.
const tableRenamePattern = "/api/catalog/v1/*/tables/rename"

// catalogWriteRoutes is every write the gateway forwards from the catalog
// host. A '*' segment matches one path segment that names something; every
// other segment matches only itself. Iceberg's table create, register,
// multi-table transaction, namespace properties, view commit and metrics
// report endpoints are absent on purpose: the UI never calls them, and each
// can set locations or file references the guard does not check.
var catalogWriteRoutes = []catalogRoute{
	// Iceberg REST: create and drop a namespace, edit a table's properties,
	// drop a table or view, rename a table.
	route("POST", "/api/catalog/v1/*/namespaces", checkNamespaceCreate),
	route("DELETE", "/api/catalog/v1/*/namespaces/*", nil),
	route("POST", "/api/catalog/v1/*/namespaces/*/tables/*", checkTableCommit),
	route("DELETE", "/api/catalog/v1/*/namespaces/*/tables/*", nil),
	route("DELETE", "/api/catalog/v1/*/namespaces/*/views/*", nil),
	route("POST", tableRenamePattern, checkTableRename),
	// Polaris generic tables: create and drop one.
	route("POST", "/api/catalog/polaris/v1/*/namespaces/*/generic-tables", checkGenericTableCreate),
	route("DELETE", "/api/catalog/polaris/v1/*/namespaces/*/generic-tables/*", nil),
	// Polaris management, the workspace's admin pages: update a catalog's
	// properties, manage its catalog roles and their grants, and assign
	// catalog roles to principal roles. Granting is Polaris's own access
	// control, and a grant names no file, so those bodies are not checked.
	// A catalog update is open to anyone Polaris gives CATALOG_WRITE_PROPERTIES,
	// which CATALOG_MANAGE_CONTENT includes, so its body is held to the
	// properties the UI edits: no storage configuration.
	route("PUT", "/api/management/v1/catalogs/*", checkCatalogUpdate),
	route("POST", "/api/management/v1/catalogs/*/catalog-roles", nil),
	route("DELETE", "/api/management/v1/catalogs/*/catalog-roles/*", nil),
	route("PUT", "/api/management/v1/catalogs/*/catalog-roles/*/grants", nil),
	route("POST", "/api/management/v1/catalogs/*/catalog-roles/*/grants", nil),
	route("PUT", "/api/management/v1/principal-roles/*/catalog-roles/*", nil),
	route("DELETE", "/api/management/v1/principal-roles/*/catalog-roles/*/*", nil),
	// The verifier's own routes on the catalog host: creating a group,
	// issuing a tool sign-in code, and writing and importing access rules.
	// Their bodies are not checked here: the verifier's own handlers parse
	// them strictly, and Polaris never sees them, so there is no second
	// reader to disagree with.
	route("POST", "/api/allodium/v1/groups", nil),
	route("POST", "/api/allodium/v1/tool-sign-in-codes", nil),
	route("POST", "/api/allodium/v1/rules", nil),
	route("PUT", "/api/allodium/v1/rules", nil),
	route("DELETE", "/api/allodium/v1/rules", nil),
	route("POST", "/api/allodium/v1/rules/import", nil),
}

// CheckCatalogWrite refuses a request to the catalog that is not one the
// workspace UI makes. Reads pass. A write must match catalogWriteRoutes
// exactly, method case included, and where the route has a body shape, its
// body must have exactly that shape. Every refusal is ReasonCatalogWriteRefused
// with the rule that refused it as the cause.
func CheckCatalogWrite(req Request) error {
	if isCatalogRead(req.Method) {
		return nil
	}
	r, ok := matchCatalogRoute(req.Method, req.Path)
	if !ok {
		return catalogRefusal(CauseCatalogRouteNotAllowed, "the catalog write is not one the workspace makes")
	}
	if r.body == nil {
		return nil
	}
	return checkCatalogBody(req, r.body)
}

// isCatalogRead reports whether method is one Polaris never writes on.
// Methods are case-sensitive (RFC 9110 §9.1): "get" is not GET, and is a
// write that no route allows.
func isCatalogRead(method string) bool {
	return method == "GET" || method == "HEAD" || method == "OPTIONS"
}

func matchCatalogRoute(method, path string) (catalogRoute, bool) {
	segments := pathSegments(path)
	for _, r := range catalogWriteRoutes {
		if r.method == method && matchSegments(r.pattern, segments) {
			return r, true
		}
	}
	return catalogRoute{}, false
}

// pathSegments is path without its query, split on '/'.
func pathSegments(path string) []string {
	path, _, _ = strings.Cut(path, "?")
	return strings.Split(path, "/")
}

// matchSegments requires as many segments as the pattern has, so a trailing
// slash or an extra segment is no match.
func matchSegments(pattern, segments []string) bool {
	if len(pattern) != len(segments) {
		return false
	}
	for i, p := range pattern {
		if !matchSegment(p, segments[i]) {
			return false
		}
	}
	return true
}

func matchSegment(pattern, segment string) bool {
	if pattern == "*" {
		return isNameSegment(segment)
	}
	return pattern == segment
}

// isNameSegment reports whether segment names one thing however Polaris
// decodes it: not empty, no dot segment, and no slash or backslash, raw or
// percent-encoded, that a server could route on. Iceberg's multi-level
// namespace separator, %1F, is a name character.
func isNameSegment(segment string) bool {
	decoded, err := url.PathUnescape(segment)
	if err != nil || decoded == "" || decoded == "." || decoded == ".." {
		return false
	}
	return !strings.ContainsAny(segment+decoded, `/\`)
}

// checkCatalogBody checks that the body is exactly what Polaris will parse
// and then that it has the route's shape.
func checkCatalogBody(req Request, shape func(jsonValue) error) error {
	if err := checkBodyHeaders(req); err != nil {
		return err
	}
	if err := checkBodyBytes(req); err != nil {
		return err
	}
	if err := checkBodyText(req.Body); err != nil {
		return err
	}
	v, err := parseStrictJSON(req.Body)
	if err != nil {
		return err
	}
	return shape(v)
}

// checkBodyHeaders refuses any content encoding, identity included: the
// guard reads the bytes as sent, and Polaris must not decode them into
// others. The only media type is JSON in UTF-8, which is what the UI sends;
// Envoy joins a repeated Content-Type with ',', which matches neither.
func checkBodyHeaders(req Request) error {
	if req.ContentEncoding != "" {
		return catalogRefusal(CauseCatalogBodyEncoding, "the body has a content encoding")
	}
	switch normalizeMediaType(req.ContentType) {
	case "application/json", "application/json;charset=utf-8":
		return nil
	default:
		return catalogRefusal(CauseCatalogBodyContentType, "the body is not JSON in UTF-8")
	}
}

// normalizeMediaType lower-cases a Content-Type and drops the spaces around
// its ';'s.
func normalizeMediaType(ct string) string {
	parts := strings.Split(strings.ToLower(ct), ";")
	for i, p := range parts {
		parts[i] = strings.Trim(p, " \t")
	}
	return strings.Join(parts, ";")
}

// maxCatalogBodyBytes is the largest body the guard checks, the most Envoy
// buffers for it on the catalog routes. It must equal the routes' contract
// value, internal/domain.GatewayCatalogMaxBodyBytes, which a test holds it
// to. It is a copy rather than an import because this package must not
// build from internal/domain: the query-log service builds from this
// package and must share none of the agent's.
const maxCatalogBodyBytes = 256 * 1024

// checkBodyBytes refuses a body the guard has not seen whole: one Envoy cut
// short, one larger than Envoy buffers, or one whose length is not the
// Content-Length Polaris will read.
func checkBodyBytes(req Request) error {
	switch {
	case req.BodyPartial:
		return catalogRefusal(CauseCatalogBodyPartial, "the body is partial")
	case len(req.Body) > maxCatalogBodyBytes:
		return catalogRefusal(CauseCatalogBodySize, "the body is too large")
	case req.ContentLength != "" && req.ContentLength != strconv.Itoa(len(req.Body)):
		return catalogRefusal(CauseCatalogBodyLength, "the body is not its content length")
	case len(req.Body) == 0:
		return catalogRefusal(CauseCatalogBodyEmpty, "the body is empty")
	}
	return nil
}

// utf8BOM is the UTF-8 encoding of U+FEFF, the byte order mark.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// checkBodyText refuses a body that is not plain UTF-8: Go would read
// invalid bytes as U+FFFD, and Jackson skips a byte order mark that Go's
// decoder does not.
func checkBodyText(body []byte) error {
	if !utf8.Valid(body) || bytes.HasPrefix(body, utf8BOM) {
		return catalogRefusal(CauseCatalogBodyUTF8, "the body is not plain UTF-8")
	}
	return nil
}

// maxJSONDepth bounds how deeply arrays and objects nest. The deepest body
// the UI sends nests four levels.
const maxJSONDepth = 16

// jsonKind is the type of a jsonValue.
type jsonKind int

const (
	jsonNull jsonKind = iota
	jsonBool
	jsonNumber
	jsonString
	jsonArray
	jsonObject
)

// jsonValue is a parsed JSON value that keeps what encoding/json's decoding
// into Go values loses: the order of an object's members and their exact
// keys.
type jsonValue struct {
	kind jsonKind
	// str is a string's value.
	str string
	// items are an array's elements.
	items []jsonValue
	// members are an object's members, in order.
	members []jsonMember
}

type jsonMember struct {
	key   string
	value jsonValue
}

// member returns the value of the member whose key is exactly key.
func (v jsonValue) member(key string) (jsonValue, bool) {
	for _, m := range v.members {
		if m.key == key {
			return m.value, true
		}
	}
	return jsonValue{}, false
}

func errBodyJSON() error {
	return catalogRefusal(CauseCatalogBodyJSON, "the body is not a single JSON value")
}

// parseStrictJSON parses body as exactly one JSON value, refusing what Go
// and Jackson could read differently.
func parseStrictJSON(body []byte) (jsonValue, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	v, err := readJSONValue(dec, 0)
	if err != nil {
		return jsonValue{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return jsonValue{}, errBodyJSON()
	}
	return v, nil
}

// readJSONValue reads the next value; depth is the number of arrays and
// objects it is inside.
func readJSONValue(dec *json.Decoder, depth int) (jsonValue, error) {
	tok, err := dec.Token()
	if err != nil {
		return jsonValue{}, errBodyJSON()
	}
	switch t := tok.(type) {
	case json.Delim:
		return readJSONContainer(dec, t, depth+1)
	case string:
		return jsonValue{kind: jsonString, str: t}, checkJSONString(t)
	case json.Number:
		return jsonValue{kind: jsonNumber}, nil
	case bool:
		return jsonValue{kind: jsonBool}, nil
	case nil:
		return jsonValue{kind: jsonNull}, nil
	}
	return jsonValue{}, errBodyJSON()
}

func readJSONContainer(dec *json.Decoder, open json.Delim, depth int) (jsonValue, error) {
	if depth > maxJSONDepth {
		return jsonValue{}, catalogRefusal(CauseCatalogBodyDepth, "the body nests too deeply")
	}
	switch open {
	case '[':
		return readJSONArray(dec, depth)
	case '{':
		return readJSONObject(dec, depth)
	}
	return jsonValue{}, errBodyJSON()
}

func readJSONArray(dec *json.Decoder, depth int) (jsonValue, error) {
	v := jsonValue{kind: jsonArray}
	for dec.More() {
		item, err := readJSONValue(dec, depth)
		if err != nil {
			return jsonValue{}, err
		}
		v.items = append(v.items, item)
	}
	return v, readJSONClose(dec)
}

// readJSONObject refuses two keys that are equal, or equal but for case:
// a case-insensitive reader would take them for one.
func readJSONObject(dec *json.Decoder, depth int) (jsonValue, error) {
	v := jsonValue{kind: jsonObject}
	seen := map[string]bool{}
	for dec.More() {
		key, err := readJSONKey(dec)
		if err != nil {
			return jsonValue{}, err
		}
		folded := foldKey(key)
		if seen[folded] {
			return jsonValue{}, catalogRefusal(CauseCatalogBodyDuplicate, "an object repeats a key")
		}
		seen[folded] = true
		value, err := readJSONValue(dec, depth)
		if err != nil {
			return jsonValue{}, err
		}
		v.members = append(v.members, jsonMember{key: key, value: value})
	}
	return v, readJSONClose(dec)
}

func readJSONKey(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", errBodyJSON()
	}
	key, ok := tok.(string)
	if !ok {
		return "", errBodyJSON()
	}
	return key, checkJSONString(key)
}

// readJSONClose consumes the delimiter that closes an array or object; the
// decoder has already checked that it matches the one that opened it.
func readJSONClose(dec *json.Decoder) error {
	if _, err := dec.Token(); err != nil {
		return errBodyJSON()
	}
	return nil
}

// checkJSONString refuses a decoded string holding U+FFFD. The body is valid
// UTF-8, so the only way one gets there is an escape, and Go decodes a lone
// surrogate escape such as \ud800 to U+FFFD where Jackson keeps the
// surrogate: the two would read different strings.
func checkJSONString(s string) error {
	if strings.ContainsRune(s, utf8.RuneError) {
		return catalogRefusal(CauseCatalogBodyString, "a string holds a replacement character")
	}
	return nil
}

// foldKey maps every rune of s to the smallest rune it case-folds to, so two
// keys fold to the same string exactly when strings.EqualFold holds for
// them. A map of folded keys finds a case-fold duplicate in linear time.
func foldKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		b.WriteRune(foldRune(r))
	}
	return b.String()
}

func foldRune(r rune) rune {
	least := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		least = min(least, f)
	}
	return least
}

// Body shapes. Each is the body the workspace UI sends to its route and
// nothing more; keys compare exactly, case included, and any key not named
// is refused.

func errBodySchema() error {
	return catalogRefusal(CauseCatalogBodySchema, "the body is not the shape the workspace sends")
}

// fields maps each key an object may have to the check its value must pass.
type fields map[string]func(jsonValue) error

// checkFields requires v to be an object with every key in required, no key
// that fields does not name, and each value passing its key's check.
func checkFields(v jsonValue, f fields, required ...string) error {
	if v.kind != jsonObject || !hasMembers(v, required) {
		return errBodySchema()
	}
	for _, m := range v.members {
		check, ok := f[m.key]
		if !ok {
			return errBodySchema()
		}
		if err := check(m.value); err != nil {
			return err
		}
	}
	return nil
}

func hasMembers(v jsonValue, keys []string) bool {
	for _, k := range keys {
		if _, ok := v.member(k); !ok {
			return false
		}
	}
	return true
}

func checkString(v jsonValue) error {
	if v.kind != jsonString {
		return errBodySchema()
	}
	return nil
}

func checkStringArray(v jsonValue) error {
	if v.kind != jsonArray {
		return errBodySchema()
	}
	for _, item := range v.items {
		if err := checkString(item); err != nil {
			return err
		}
	}
	return nil
}

func checkNonEmptyStringArray(v jsonValue) error {
	if len(v.items) == 0 {
		return errBodySchema()
	}
	return checkStringArray(v)
}

func checkEmptyArray(v jsonValue) error {
	if v.kind != jsonArray || len(v.items) != 0 {
		return errBodySchema()
	}
	return nil
}

func checkEmptyObject(v jsonValue) error {
	if v.kind != jsonObject || len(v.members) != 0 {
		return errBodySchema()
	}
	return nil
}

// checkTableCommit is the commit the UI's table properties editor sends:
// set-properties and remove-properties updates, with no requirements. Any
// other update, add-snapshot and set-location among them, can point the
// table at files that are not its own.
func checkTableCommit(v jsonValue) error {
	return checkFields(v, fields{
		"identifier":   checkTableIdentifier,
		"requirements": checkEmptyArray,
		"updates":      checkTableUpdates,
	}, "updates")
}

// checkTableRename is the rename the UI sends: the table's identifier before
// and after, and nothing else.
func checkTableRename(v jsonValue) error {
	return checkFields(v, fields{
		"source":      checkTableIdentifier,
		"destination": checkTableIdentifier,
	}, "source", "destination")
}

func checkTableIdentifier(v jsonValue) error {
	return checkFields(v, fields{
		"namespace": checkStringArray,
		"name":      checkString,
	}, "namespace", "name")
}

func checkTableUpdates(v jsonValue) error {
	if v.kind != jsonArray || len(v.items) == 0 {
		return errBodySchema()
	}
	for _, u := range v.items {
		if err := checkTableUpdate(u); err != nil {
			return err
		}
	}
	return nil
}

// checkTableUpdate allows the two property updates. The action must be
// exactly lower case: Polaris lower-cases it before matching, so it would
// take "SET-PROPERTIES" too, but the UI never sends that.
func checkTableUpdate(u jsonValue) error {
	action, ok := u.member("action")
	if u.kind != jsonObject || !ok || action.kind != jsonString {
		return errBodySchema()
	}
	switch action.str {
	case "set-properties":
		return checkFields(u, fields{"action": checkString, "updates": checkPropertyMap}, "action", "updates")
	case "remove-properties":
		return checkFields(u, fields{"action": checkString, "removals": checkStringArray}, "action", "removals")
	}
	return catalogRefusal(CauseCatalogUpdateAction, "the table update is not a property update")
}

// checkPropertyMap is the properties a set-properties update sets: string
// values, and no property that decides where the table writes.
func checkPropertyMap(v jsonValue) error {
	if v.kind != jsonObject {
		return errBodySchema()
	}
	for _, p := range v.members {
		if err := checkString(p.value); err != nil {
			return err
		}
		if isLocationProperty(p.key) {
			return catalogRefusal(CauseCatalogLocationProp, "the property sets where the table writes")
		}
	}
	return nil
}

// isLocationProperty reports whether key is a table property that decides
// where the table's new files go: write.data.path, write.metadata.path and
// the other write.*.path properties, and the location provider. Set, they
// could point the table's new files into another table's directory. Iceberg
// reads property keys exactly; comparing without case only refuses more.
func isLocationProperty(key string) bool {
	k := strings.ToLower(key)
	return (strings.HasPrefix(k, "write.") && strings.HasSuffix(k, ".path")) || k == "write.location-provider.impl"
}

// checkNamespaceCreate is the namespace the UI creates: a name and no
// properties. A location property could otherwise place the namespace
// inside another namespace's directory.
func checkNamespaceCreate(v jsonValue) error {
	return checkFields(v, fields{
		"namespace":  checkNonEmptyStringArray,
		"properties": checkEmptyObject,
	}, "namespace")
}

// checkCatalogUpdate is the catalog update the UI's properties editor
// sends: the entity version it read and the properties, string valued. No
// storageConfigInfo: changing where a catalog may store files is the
// install's job, and a catalog's storage settings decide which files its
// tables may name. The properties themselves are not checked, because the
// UI sends back every property the catalog already has.
func checkCatalogUpdate(v jsonValue) error {
	return checkFields(v, fields{
		"currentEntityVersion": checkNumber,
		"properties":           checkStringMap,
	}, "currentEntityVersion", "properties")
}

func checkNumber(v jsonValue) error {
	if v.kind != jsonNumber {
		return errBodySchema()
	}
	return nil
}

func checkStringMap(v jsonValue) error {
	if v.kind != jsonObject {
		return errBodySchema()
	}
	for _, m := range v.members {
		if err := checkString(m.value); err != nil {
			return err
		}
	}
	return nil
}

// checkGenericTableCreate is the generic table the UI creates: a name, a
// format and an optional description, and no base location, which could
// otherwise name another table's directory.
func checkGenericTableCreate(v jsonValue) error {
	return checkFields(v, fields{
		"name":   checkString,
		"format": checkString,
		"doc":    checkString,
	}, "name", "format")
}

// The rename guard.
//
// Access rules are stored under a table's name, not under the table, so
// renaming a table that has rules would leave them on a name no table has,
// and renaming another table to that name would give it rules written for a
// different one. The checker refuses both on the catalog host, the same two
// Trino's policy refuses for a rename sent as SQL.

// TableName is a table of one catalog as the rule store names it: its
// namespace levels and its name.
type TableName struct {
	Namespace []string
	Name      string
}

// TableRename is a table rename sent to the catalog host: the catalog it is
// in and the table's name before and after.
type TableRename struct {
	// Catalog is the Polaris catalog name, percent-decoded from the path:
	// the name the rule store keys a catalog's rules on.
	Catalog     string
	Source      TableName
	Destination TableName
}

// CatalogRename returns the rename req asks for, and true, when req is a
// POST to the table rename route, and false for every other request. It
// checks the body as CheckCatalogWrite does, so a rename body it cannot read
// is a catalog refusal, never a rename let through unread.
func CatalogRename(req Request) (TableRename, bool, error) {
	segments := pathSegments(req.Path)
	if req.Method != "POST" || !matchSegments(strings.Split(tableRenamePattern, "/"), segments) {
		return TableRename{}, false, nil
	}
	var body jsonValue
	err := checkCatalogBody(req, func(v jsonValue) error {
		body = v
		return checkTableRename(v)
	})
	if err != nil {
		return TableRename{}, true, err
	}
	// matchSegments has already checked that the catalog segment decodes.
	catalog, _ := url.PathUnescape(segments[4])
	source, _ := body.member("source")
	destination, _ := body.member("destination")
	return TableRename{Catalog: catalog, Source: tableNameOf(source), Destination: tableNameOf(destination)}, true, nil
}

// tableNameOf reads an identifier that checkTableIdentifier has passed.
func tableNameOf(identifier jsonValue) TableName {
	ns, _ := identifier.member("namespace")
	name, _ := identifier.member("name")
	t := TableName{Namespace: make([]string, len(ns.items)), Name: name.str}
	for i, level := range ns.items {
		t.Namespace[i] = level.str
	}
	return t
}

// CheckRename refuses r when its source or its destination is a protected
// table: one of the catalog's tables that have access rules.
func CheckRename(r TableRename, protected []TableName) error {
	if IsProtected(protected, r.Source) || IsProtected(protected, r.Destination) {
		return NewError(ReasonProtectedTableRename, "the rename names a table with access rules")
	}
	return nil
}

// IsProtected reports whether t is one of the protected tables, matched the
// way the rule bundle keys tables for Trino: namespace levels joined with
// '.', and the table name, both lower-cased. So ["Sales"].Orders matches
// ["sales"].orders, and ["a.b"].t matches ["a","b"].t: Trino cannot tell
// such tables apart either, and matching more only refuses more.
func IsProtected(protected []TableName, t TableName) bool {
	key := t.ruleKey()
	for _, p := range protected {
		if p.ruleKey() == key {
			return true
		}
	}
	return false
}

// ruleKey is the key the rule bundle files t under.
func (t TableName) ruleKey() [2]string {
	return [2]string{strings.ToLower(strings.Join(t.Namespace, ".")), strings.ToLower(t.Name)}
}
