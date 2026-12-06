package domain

import (
	"strconv"
	"strings"
	"testing"

	gateway "github.com/allodium-co/dataplane/internal/domain"
)

// The bodies the workspace UI sends, exactly.
const (
	uiTableCommit = `{"identifier":{"namespace":["sales"],"name":"orders"},"requirements":[],` +
		`"updates":[{"action":"set-properties","updates":{"comment":"x"}},{"action":"remove-properties","removals":["owner"]}]}`
	uiNamespaceCreate    = `{"namespace":["sales"],"properties":{}}`
	uiGenericTableCreate = `{"name":"g","format":"delta","doc":"d"}`
	uiCatalogUpdate      = `{"currentEntityVersion":3,"properties":{"default-base-location":"s3://bucket/acme","polaris.config.drop-with-purge.enabled":"true"}}`
	catalogPath          = "/api/management/v1/catalogs/acme"
)

const (
	tablePath     = "/api/catalog/v1/acme/namespaces/sales/tables/orders"
	namespacePath = "/api/catalog/v1/acme/namespaces"
	genericPath   = "/api/catalog/polaris/v1/acme/namespaces/sales/generic-tables"
)

// catalogReq is a request to the catalog host with a JSON body.
func catalogReq(method, path, body string) Request {
	return Request{
		Method: method, Host: "catalog.dp.example.com", Path: path,
		ContentType: "application/json", Body: []byte(body),
	}
}

// commit is a table commit whose updates array is updates.
func commit(updates string) Request {
	return catalogReq("POST", tablePath, `{"updates":[`+updates+`]}`)
}

// setProps is a commit setting the properties in the JSON object props.
func setProps(props string) Request {
	return commit(`{"action":"set-properties","updates":` + props + `}`)
}

func with(r Request, f func(*Request)) Request {
	f(&r)
	return r
}

type catalogCase struct {
	name  string
	req   Request
	cause Reason // "" means allowed
}

func runCatalogCases(t *testing.T, cases []catalogCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckCatalogWrite(tc.req)
			if tc.cause == "" {
				if err != nil {
					t.Fatalf("CheckCatalogWrite = %v, want allowed", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("CheckCatalogWrite allowed it, want refused with %s", tc.cause)
			}
			if got := ReasonOf(err); got != ReasonCatalogWriteRefused {
				t.Fatalf("reason = %s, want %s", got, ReasonCatalogWriteRefused)
			}
			if got := CauseOf(err); got != tc.cause {
				t.Fatalf("cause = %s (%v), want %s", got, err, tc.cause)
			}
		})
	}
}

// Every write on the allowlist passes, with the body the UI sends where the
// route has one.
func TestCheckCatalogWriteAllowsTheWorkspacesWrites(t *testing.T) {
	runCatalogCases(t, []catalogCase{
		{name: "create namespace", req: catalogReq("POST", namespacePath, uiNamespaceCreate)},
		{name: "create namespace without properties", req: catalogReq("POST", namespacePath, `{"namespace":["sales","q1"]}`)},
		{name: "drop namespace", req: catalogReq("DELETE", namespacePath+"/sales", "")},
		{name: "drop nested namespace", req: catalogReq("DELETE", namespacePath+"/sales%1Fq1", "")},
		{name: "table properties commit", req: catalogReq("POST", tablePath, uiTableCommit)},
		{name: "table properties commit with a query", req: catalogReq("POST", tablePath+"?x=/a/b", uiTableCommit)},
		{name: "commit without identifier or requirements", req: setProps(`{"a":"b","write.format.default":"parquet"}`)},
		{name: "commit with an empty properties map", req: setProps(`{}`)},
		{name: "commit with an empty removals list", req: commit(`{"action":"remove-properties","removals":[]}`)},
		{name: "drop table", req: catalogReq("DELETE", tablePath+"?purgeRequested=true", "")},
		{name: "drop view", req: catalogReq("DELETE", "/api/catalog/v1/acme/namespaces/sales/views/v", "")},
		{name: "rename table", req: catalogReq("POST", "/api/catalog/v1/acme/tables/rename", `{"anything":1}`)},
		{name: "create generic table", req: catalogReq("POST", genericPath, uiGenericTableCreate)},
		{name: "create generic table without doc", req: catalogReq("POST", genericPath, `{"name":"g","format":"delta"}`)},
		{name: "drop generic table", req: catalogReq("DELETE", genericPath+"/g", "")},
		{name: "update catalog", req: catalogReq("PUT", catalogPath, uiCatalogUpdate)},
		{name: "create catalog role", req: catalogReq("POST", "/api/management/v1/catalogs/acme/catalog-roles", "")},
		{name: "drop catalog role", req: catalogReq("DELETE", "/api/management/v1/catalogs/acme/catalog-roles/r", "")},
		{name: "add grant", req: catalogReq("PUT", "/api/management/v1/catalogs/acme/catalog-roles/r/grants", "")},
		{name: "revoke grant", req: catalogReq("POST", "/api/management/v1/catalogs/acme/catalog-roles/r/grants", "")},
		{name: "assign catalog role", req: catalogReq("PUT", "/api/management/v1/principal-roles/p/catalog-roles/acme", "")},
		{name: "revoke catalog role", req: catalogReq("DELETE", "/api/management/v1/principal-roles/p/catalog-roles/acme/r", "")},
		{name: "create group", req: catalogReq("POST", "/api/allodium/v1/groups", "")},
		{name: "issue tool sign-in code", req: catalogReq("POST", "/api/allodium/v1/tool-sign-in-codes", "")},
		{name: "create rule", req: catalogReq("POST", "/api/allodium/v1/rules?warehouse=wh-1", `{"kind":"row_filter"}`)},
		{name: "update rule", req: catalogReq("PUT", "/api/allodium/v1/rules?id=r1&version=2", "")},
		{name: "delete rule", req: catalogReq("DELETE", "/api/allodium/v1/rules?catalog=acme&id=r1&version=2", "")},
		{name: "import rules", req: with(catalogReq("POST", "/api/allodium/v1/rules/import", "rules: []"),
			func(r *Request) { r.ContentType = "application/yaml" })},
		{name: "export rules is a read", req: catalogReq("GET", "/api/allodium/v1/rules/export", "")},
		{name: "rule history is a read", req: catalogReq("GET", "/api/allodium/v1/rules/history", "")},
		{name: "GET passes whatever its body", req: catalogReq("GET", tablePath+"/metrics", "garbage")},
		{name: "HEAD passes", req: catalogReq("HEAD", tablePath, "")},
		{name: "OPTIONS passes", req: catalogReq("OPTIONS", "/anything", "")},
	})
}

// A write not on the allowlist is refused: the method must match exactly,
// the path segment for segment, and the endpoints the UI does not call are
// refused by omission.
func TestCheckCatalogWriteRefusesOtherRoutes(t *testing.T) {
	cases := []catalogCase{
		{name: "lower-case post", req: catalogReq("post", tablePath, uiTableCommit)},
		{name: "lower-case get", req: catalogReq("get", tablePath, "")},
		{name: "empty method", req: catalogReq("", tablePath, uiTableCommit)},
		{name: "trailing slash", req: catalogReq("POST", tablePath+"/", uiTableCommit)},
		{name: "extra segment", req: catalogReq("POST", tablePath+"/x", uiTableCommit)},
		{name: "dot-dot segment", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces/../tables/orders", uiTableCommit)},
		{name: "dot segment", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces/./tables/orders", uiTableCommit)},
		{name: "empty segment", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces//tables/orders", uiTableCommit)},
		{name: "encoded dot-dot", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces/%2e%2E/tables/orders", uiTableCommit)},
		{name: "encoded slash", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces/sales/tables/a%2Fmetrics", uiTableCommit)},
		{name: "backslash", req: catalogReq("POST", `/api/catalog/v1/acme/namespaces/sales/tables/a\metrics`, uiTableCommit)},
		{name: "bad escape", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces/sales/tables/a%zz", uiTableCommit)},
		{name: "no leading slash", req: catalogReq("POST", strings.TrimPrefix(tablePath, "/"), uiTableCommit)},
		{name: "literal in other case", req: catalogReq("POST", "/api/catalog/v1/acme/Namespaces/sales/tables/orders", uiTableCommit)},
		{name: "create table", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces/sales/tables", `{"name":"t"}`)},
		{name: "register table", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces/sales/register", `{"name":"t"}`)},
		{name: "multi-table commit", req: catalogReq("POST", "/api/catalog/v1/acme/transactions/commit", `{}`)},
		{name: "namespace properties", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces/sales/properties", `{}`)},
		{name: "create view", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces/sales/views", `{}`)},
		{name: "view commit", req: catalogReq("POST", "/api/catalog/v1/acme/namespaces/sales/views/v", `{}`)},
		{name: "metrics report", req: catalogReq("POST", tablePath+"/metrics", `{}`)},
		{name: "PUT on a table", req: catalogReq("PUT", tablePath, uiTableCommit)},
		{name: "PATCH on a table", req: catalogReq("PATCH", tablePath, uiTableCommit)},
		{name: "PUT on a namespace", req: catalogReq("PUT", namespacePath+"/sales", "")},
		{name: "PATCH on a catalog", req: catalogReq("PATCH", "/api/management/v1/catalogs/acme", "")},
		{name: "delete catalog", req: catalogReq("DELETE", "/api/management/v1/catalogs/acme", "")},
		{name: "create catalog", req: catalogReq("POST", "/api/management/v1/catalogs", "")},
		{name: "create principal", req: catalogReq("POST", "/api/management/v1/principals", "")},
		{name: "PATCH a rule", req: catalogReq("PATCH", "/api/allodium/v1/rules", "")},
		{name: "POST to the rules export", req: catalogReq("POST", "/api/allodium/v1/rules/export", "")},
		{name: "POST to the rule history", req: catalogReq("POST", "/api/allodium/v1/rules/history", "")},
		{name: "DELETE the rules import", req: catalogReq("DELETE", "/api/allodium/v1/rules/import", "")},
		{name: "PUT the rules import", req: catalogReq("PUT", "/api/allodium/v1/rules/import?catalog=acme", "")},
		{name: "rules path with a trailing slash", req: catalogReq("POST", "/api/allodium/v1/rules/", "")},
		{name: "a rule ID in the path", req: catalogReq("DELETE", "/api/allodium/v1/rules/r1", "")},
	}
	for i := range cases {
		cases[i].cause = CauseCatalogRouteNotAllowed
	}
	runCatalogCases(t, cases)
}

// The body is checked to be exactly what Polaris will parse, fail closed.
func TestCheckCatalogWriteRefusesBodiesPolarisCouldReadDifferently(t *testing.T) {
	ui := catalogReq("POST", tablePath, uiTableCommit)
	oversize := catalogReq("POST", namespacePath, uiNamespaceCreate+strings.Repeat(" ", gateway.GatewayCatalogMaxBodyBytes))
	atLimit := catalogReq("POST", namespacePath, uiNamespaceCreate+strings.Repeat(" ", gateway.GatewayCatalogMaxBodyBytes-len(uiNamespaceCreate)))
	runCatalogCases(t, []catalogCase{
		{name: "gzip", req: with(ui, func(r *Request) { r.ContentEncoding = "gzip" }), cause: CauseCatalogBodyEncoding},
		{name: "identity encoding", req: with(ui, func(r *Request) { r.ContentEncoding = "identity" }), cause: CauseCatalogBodyEncoding},
		{name: "text/plain", req: with(ui, func(r *Request) { r.ContentType = "text/plain" }), cause: CauseCatalogBodyContentType},
		{name: "no content type", req: with(ui, func(r *Request) { r.ContentType = "" }), cause: CauseCatalogBodyContentType},
		{name: "duplicate content type", req: with(ui, func(r *Request) { r.ContentType = "application/json,application/json" }), cause: CauseCatalogBodyContentType},
		{name: "other charset", req: with(ui, func(r *Request) { r.ContentType = "application/json; charset=utf-16" }), cause: CauseCatalogBodyContentType},
		{name: "json suffix type", req: with(ui, func(r *Request) { r.ContentType = "application/vnd.x+json" }), cause: CauseCatalogBodyContentType},
		{name: "charset with spaces and case", req: with(ui, func(r *Request) { r.ContentType = "Application/JSON ; Charset=UTF-8" })},
		{name: "partial", req: with(ui, func(r *Request) { r.BodyPartial = true }), cause: CauseCatalogBodyPartial},
		{name: "oversize", req: oversize, cause: CauseCatalogBodySize},
		{name: "at the size limit", req: atLimit},
		{name: "content length mismatch", req: with(ui, func(r *Request) { r.ContentLength = "1" }), cause: CauseCatalogBodyLength},
		{name: "content length matches", req: with(ui, func(r *Request) { r.ContentLength = strconv.Itoa(len(uiTableCommit)) })},
		{name: "empty", req: with(ui, func(r *Request) { r.Body = nil }), cause: CauseCatalogBodyEmpty},
		{name: "invalid UTF-8", req: setProps("{\"comment\":\"\xff\"}"), cause: CauseCatalogBodyUTF8},
		{name: "BOM", req: with(ui, func(r *Request) { r.Body = append([]byte("\xef\xbb\xbf"), r.Body...) }), cause: CauseCatalogBodyUTF8},
		{name: "duplicate key", req: catalogReq("POST", tablePath, `{"updates":[],"updates":[]}`), cause: CauseCatalogBodyDuplicate},
		{name: "case-fold duplicate key", req: catalogReq("POST", tablePath,
			`{"updates":[{"action":"set-properties","updates":{"a":"b"}}],"Updates":[{"action":"add-snapshot"}]}`), cause: CauseCatalogBodyDuplicate},
		{name: "case-fold duplicate property", req: setProps(`{"comment":"a","Comment":"b"}`), cause: CauseCatalogBodyDuplicate},
		{name: "Kelvin sign duplicate", req: setProps(`{"k":"a","K":"b"}`), cause: CauseCatalogBodyDuplicate},
		{name: "escaped duplicate", req: catalogReq("POST", namespacePath, `{"namespace":["a"],"namespace":["b"]}`), cause: CauseCatalogBodyDuplicate},
		{name: "trailing value", req: catalogReq("POST", tablePath, uiTableCommit+" "+uiTableCommit), cause: CauseCatalogBodyJSON},
		{name: "trailing garbage", req: catalogReq("POST", tablePath, uiTableCommit+"x"), cause: CauseCatalogBodyJSON},
		{name: "trailing whitespace", req: catalogReq("POST", tablePath, uiTableCommit+" \r\n\t")},
		{name: "truncated", req: catalogReq("POST", tablePath, uiTableCommit[:len(uiTableCommit)-1]), cause: CauseCatalogBodyJSON},
		{name: "not JSON", req: catalogReq("POST", tablePath, "updates=1"), cause: CauseCatalogBodyJSON},
		{name: "number key", req: catalogReq("POST", tablePath, `{1:2}`), cause: CauseCatalogBodyJSON},
		{name: "too deep", req: catalogReq("POST", tablePath, `{"a":`+strings.Repeat("[", 16)+strings.Repeat("]", 16)+`}`), cause: CauseCatalogBodyDepth},
		{name: "deep but not too deep", req: catalogReq("POST", tablePath, `{"a":`+strings.Repeat("[", 15)+strings.Repeat("]", 15)+`}`), cause: CauseCatalogBodySchema},
		{name: "lone surrogate value", req: setProps(`{"comment":"\ud800"}`), cause: CauseCatalogBodyString},
		{name: "lone surrogate key", req: setProps(`{"\udc00":"x"}`), cause: CauseCatalogBodyString},
		{name: "escaped replacement character", req: setProps(`{"comment":"�"}`), cause: CauseCatalogBodyString},
	})
}

// The body must have exactly the shape the UI sends to its route.
func TestCheckCatalogWriteRefusesOtherBodyShapes(t *testing.T) {
	runCatalogCases(t, []catalogCase{
		{name: "unknown top-level key", req: catalogReq("POST", tablePath, `{"updates":[{"action":"remove-properties","removals":[]}],"x":1}`), cause: CauseCatalogBodySchema},
		{name: "no updates", req: catalogReq("POST", tablePath, `{"requirements":[]}`), cause: CauseCatalogBodySchema},
		{name: "null updates", req: catalogReq("POST", tablePath, `{"updates":null}`), cause: CauseCatalogBodySchema},
		{name: "empty updates", req: commit(``), cause: CauseCatalogBodySchema},
		{name: "top-level array", req: catalogReq("POST", tablePath, `[]`), cause: CauseCatalogBodySchema},
		{name: "top-level string", req: catalogReq("POST", tablePath, `"x"`), cause: CauseCatalogBodySchema},
		{name: "top-level null", req: catalogReq("POST", tablePath, `null`), cause: CauseCatalogBodySchema},
		{name: "update not an object", req: commit(`"set-properties"`), cause: CauseCatalogBodySchema},
		{name: "update without action", req: commit(`{"updates":{}}`), cause: CauseCatalogBodySchema},
		{name: "action not a string", req: commit(`{"action":1,"updates":{}}`), cause: CauseCatalogBodySchema},
		{name: "add-snapshot", req: commit(`{"action":"add-snapshot","snapshot":{"snapshot-id":1,` +
			`"manifest-list":"s3://bucket/other_ns/other_table/metadata/snap-1.avro"}}`), cause: CauseCatalogUpdateAction},
		{name: "add-snapshot with inline manifests", req: commit(`{"action":"add-snapshot","snapshot":{"snapshot-id":1,` +
			`"manifests":["s3://bucket/other_ns/other_table/metadata/m0.avro"]}}`), cause: CauseCatalogUpdateAction},
		{name: "catalog update with storage configuration", req: catalogReq("PUT", catalogPath,
			`{"currentEntityVersion":3,"properties":{},"storageConfigInfo":{"storageType":"S3","allowedLocations":["s3://bucket/"]}}`), cause: CauseCatalogBodySchema},
		{name: "catalog update without properties", req: catalogReq("PUT", catalogPath, `{"currentEntityVersion":3}`), cause: CauseCatalogBodySchema},
		{name: "catalog update with a version string", req: catalogReq("PUT", catalogPath, `{"currentEntityVersion":"3","properties":{}}`), cause: CauseCatalogBodySchema},
		{name: "catalog update with a non-string property", req: catalogReq("PUT", catalogPath, `{"currentEntityVersion":3,"properties":{"a":1}}`), cause: CauseCatalogBodySchema},
		{name: "set-snapshot-ref", req: commit(`{"action":"set-snapshot-ref","ref-name":"main","snapshot-id":1,"type":"branch"}`), cause: CauseCatalogUpdateAction},
		{name: "set-location", req: commit(`{"action":"set-location","location":"s3://bucket/other"}`), cause: CauseCatalogUpdateAction},
		{name: "upper-case SET-PROPERTIES", req: commit(`{"action":"SET-PROPERTIES","updates":{"a":"b"}}`), cause: CauseCatalogUpdateAction},
		{name: "a good update then add-snapshot", req: commit(`{"action":"set-properties","updates":{}},{"action":"add-snapshot"}`), cause: CauseCatalogUpdateAction},
		{name: "write.data.path", req: setProps(`{"write.data.path":"s3://bucket/other"}`), cause: CauseCatalogLocationProp},
		{name: "WRITE.METADATA.PATH", req: setProps(`{"WRITE.METADATA.PATH":"s3://bucket/other"}`), cause: CauseCatalogLocationProp},
		{name: "write.object-storage.path", req: setProps(`{"write.object-storage.path":"s3://bucket/other"}`), cause: CauseCatalogLocationProp},
		{name: "write.folder-storage.path", req: setProps(`{"write.folder-storage.path":"s3://bucket/other"}`), cause: CauseCatalogLocationProp},
		{name: "write.location-provider.impl", req: setProps(`{"write.location-provider.impl":"x.Y"}`), cause: CauseCatalogLocationProp},
		{name: "non-string property value", req: setProps(`{"comment":1}`), cause: CauseCatalogBodySchema},
		{name: "null property value", req: setProps(`{"comment":null}`), cause: CauseCatalogBodySchema},
		{name: "properties not an object", req: setProps(`["comment"]`), cause: CauseCatalogBodySchema},
		{name: "set-properties with an extra key", req: commit(`{"action":"set-properties","updates":{},"removals":[]}`), cause: CauseCatalogBodySchema},
		{name: "set-properties without updates", req: commit(`{"action":"set-properties"}`), cause: CauseCatalogBodySchema},
		{name: "remove-properties without removals", req: commit(`{"action":"remove-properties"}`), cause: CauseCatalogBodySchema},
		{name: "removals not strings", req: commit(`{"action":"remove-properties","removals":[1]}`), cause: CauseCatalogBodySchema},
		{name: "non-empty requirements", req: catalogReq("POST", tablePath,
			`{"requirements":[{"type":"assert-create"}],"updates":[{"action":"remove-properties","removals":[]}]}`), cause: CauseCatalogBodySchema},
		{name: "identifier with an extra key", req: catalogReq("POST", tablePath,
			`{"identifier":{"namespace":["a"],"name":"t","x":1},"updates":[{"action":"remove-properties","removals":[]}]}`), cause: CauseCatalogBodySchema},
		{name: "identifier without name", req: catalogReq("POST", tablePath,
			`{"identifier":{"namespace":["a"]},"updates":[{"action":"remove-properties","removals":[]}]}`), cause: CauseCatalogBodySchema},
		{name: "identifier namespace not strings", req: catalogReq("POST", tablePath,
			`{"identifier":{"namespace":"a","name":"t"},"updates":[{"action":"remove-properties","removals":[]}]}`), cause: CauseCatalogBodySchema},
		{name: "namespace location property", req: catalogReq("POST", namespacePath,
			`{"namespace":["sales"],"properties":{"location":"s3://bucket/other_ns"}}`), cause: CauseCatalogBodySchema},
		{name: "namespace empty", req: catalogReq("POST", namespacePath, `{"namespace":[]}`), cause: CauseCatalogBodySchema},
		{name: "namespace not strings", req: catalogReq("POST", namespacePath, `{"namespace":[1]}`), cause: CauseCatalogBodySchema},
		{name: "namespace missing", req: catalogReq("POST", namespacePath, `{"properties":{}}`), cause: CauseCatalogBodySchema},
		{name: "namespace properties not an object", req: catalogReq("POST", namespacePath, `{"namespace":["a"],"properties":[]}`), cause: CauseCatalogBodySchema},
		{name: "generic table base-location", req: catalogReq("POST", genericPath,
			`{"name":"g","format":"delta","base-location":"s3://bucket/other"}`), cause: CauseCatalogBodySchema},
		{name: "generic table without format", req: catalogReq("POST", genericPath, `{"name":"g"}`), cause: CauseCatalogBodySchema},
		{name: "generic table doc not a string", req: catalogReq("POST", genericPath, `{"name":"g","format":"delta","doc":1}`), cause: CauseCatalogBodySchema},
		{name: "generic table with properties", req: catalogReq("POST", genericPath, `{"name":"g","format":"delta","properties":{}}`), cause: CauseCatalogBodySchema},
		{name: "key compared with case", req: catalogReq("POST", genericPath, `{"Name":"g","format":"delta"}`), cause: CauseCatalogBodySchema},
	})
}

// The guard checks bodies up to exactly the size Envoy buffers for it.
func TestMaxCatalogBodyBytesIsTheRoutesLimit(t *testing.T) {
	if maxCatalogBodyBytes != gateway.GatewayCatalogMaxBodyBytes {
		t.Fatalf("maxCatalogBodyBytes = %d, want the catalog routes' %d", maxCatalogBodyBytes, gateway.GatewayCatalogMaxBodyBytes)
	}
}

// A refused write is a 403 with the public reason alone and the rule in
// Cause, and no DPoP challenge: no credential would make it acceptable.
func TestDenyErrorForACatalogRefusal(t *testing.T) {
	cfg := Config{}.WithDefaults()
	d := DenyError(CheckCatalogWrite(catalogReq("PATCH", tablePath, "")), cfg)
	if d.Allow || d.Status != 403 || d.Reason != ReasonCatalogWriteRefused || d.Cause != CauseCatalogRouteNotAllowed || d.WWWAuthenticate != "" {
		t.Fatalf("decision = %+v, want 403 catalog_write_refused, cause catalog_route_not_allowed, no challenge", d)
	}
	d = DenyError(NewError(ReasonTokenExpired, "expired"), cfg)
	if d.Status != 401 || d.Cause != "" || d.WWWAuthenticate == "" {
		t.Fatalf("decision = %+v, want a plain 401 with a challenge and no cause", d)
	}
}

// foldKey folds two keys to the same string exactly when EqualFold holds.
func TestFoldKey(t *testing.T) {
	for _, pair := range [][2]string{
		{"updates", "Updates"}, {"k", "K"}, {"K", "K"}, {"ß", "ẞ"}, {"σ", "ς"}, {"Σ", "ς"},
		{"a", "b"}, {"updates", "update"}, {"ss", "ß"}, {"i", "İ"},
	} {
		a, b := pair[0], pair[1]
		if got, want := foldKey(a) == foldKey(b), strings.EqualFold(a, b); got != want {
			t.Errorf("foldKey(%q) == foldKey(%q) is %t, EqualFold is %t", a, b, got, want)
		}
	}
}

// FuzzCheckCatalogWrite only requires that no input panics, and that every
// refusal is a catalog refusal naming its rule.
func FuzzCheckCatalogWrite(f *testing.F) {
	f.Add("POST", tablePath, "application/json", []byte(uiTableCommit))
	f.Add("POST", namespacePath, "application/json", []byte(uiNamespaceCreate))
	f.Add("POST", genericPath, "application/json", []byte(uiGenericTableCreate))
	f.Add("POST", tablePath, "application/json", []byte(`{"updates":[{"action":"add-snapshot"}],"Updates":[]}`))
	f.Add("POST", tablePath, "application/json", []byte(`{"a":[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]}`))
	f.Add("DELETE", "/api/catalog/v1/%2e/namespaces/x", "", []byte(nil))
	f.Fuzz(func(t *testing.T, method, path, contentType string, body []byte) {
		err := CheckCatalogWrite(Request{Method: method, Path: path, ContentType: contentType, Body: body})
		if err != nil && (ReasonOf(err) != ReasonCatalogWriteRefused || CauseOf(err) == "") {
			t.Fatalf("refusal %v is not a catalog refusal with a cause", err)
		}
	})
}
