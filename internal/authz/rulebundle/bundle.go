// Package rulebundle serves one catalog's row filters and column masks to
// the warehouses' OPA sidecars, as an OPA bundle the sidecars long poll. The
// warehouse coordinator asks its sidecar, never the store, so the rules
// reach Trino without the agent reading or carrying them. The bundle is
// built from the store in the background and served from memory, issued
// afresh often enough that a sidecar cut off from it stops trusting its
// rules within a minute, and only to callers the Kubernetes API vouches
// for as a warehouse coordinator's pod.
//
// The bundle holds what the policy needs to enforce and nothing else: per
// table, each filter's expression and audience and each mask's replacement
// and the groups that see the column unmasked. Keys are lower case, as
// Trino sends them. A table whose stored rules cannot be read, or whose
// keys clash once lower-cased, is marked broken rather than left out or
// half-served, so the policy refuses it instead of serving it unfiltered.
package rulebundle

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/rules"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
)

// Root is the bundle's one root: the policy reads the document at
// data.rules, and the bundle owns nothing else in OPA's data.
const Root = "rules"

// saltMessage, followed by the catalog's name, is what the salt secret is
// the HMAC key of, to derive the key of the sha-256-query-local mask. The
// NUL ends the fixed part, and the catalog gives each catalog its own key
// from one secret. Changing either changes every masked value users see,
// so neither may change once shipped.
const saltMessage = "allodium sha-256-query-local\x00"

// The bundle's two files, at the paths `opa build` writes them to.
const (
	manifestPath = "/.manifest"
	dataPath     = "/data.json"
)

// Document is the bundle's data at data.rules.
type Document struct {
	// Revision is the lower-case hex SHA-256 of the canonical JSON of
	// SaltKey, Tables and ValidUntil, so it changes exactly when what the
	// policy reads does.
	Revision string `json:"revision"`
	// ValidUntil is when the policy stops trusting this document, in Unix
	// nanoseconds, the unit of OPA's time.now_ns. Past it, a table with
	// rules is refused rather than served under rules that may since have
	// changed.
	ValidUntil int64 `json:"valid_until"`
	// SaltKey is the catalog's key for the sha-256-query-local mask; see
	// the SaltKey function.
	SaltKey string `json:"salt_key"`
	// Tables is keyed by schema, the lower-cased namespace joined with ".",
	// then by the lower-cased table name.
	Tables map[string]map[string]Table `json:"tables"`
}

// Table is one table's rules. A broken table has neither filters nor masks.
type Table struct {
	Broken  bool            `json:"broken,omitempty"`
	Filters []Filter        `json:"filters,omitempty"`
	Masks   map[string]Mask `json:"masks,omitempty"`
}

// Filter is one row filter: exactly one of AllReaders and a non-empty
// Groups, as the rule model requires.
type Filter struct {
	Expression string   `json:"expression"`
	AllReaders bool     `json:"all_readers,omitempty"`
	Groups     []string `json:"groups,omitempty"`
}

// Mask is one column mask: exactly one of Standard and Expression.
// UnmaskedFor is always present, so the policy never tells null from none.
type Mask struct {
	Standard    string   `json:"standard,omitempty"`
	Expression  string   `json:"expression,omitempty"`
	UnmaskedFor []string `json:"unmasked_for"`
}

// Build is the document for a catalog's stored records under saltKey,
// valid until validUntil. Filters are ordered by rule ID, so the revision
// does not move with the order the store returns rows in.
func Build(records []rulestore.Record, saltKey string, validUntil time.Time) Document {
	doc := Document{ValidUntil: validUntil.UnixNano(), SaltKey: saltKey, Tables: tablesOf(records)}
	doc.Revision = revision(doc)
	return doc
}

// SaltKey is the lower-case hex HMAC-SHA256, under secret, of saltMessage
// followed by catalog. The secret is the verifier's alone and is never a
// credential, so nothing a warehouse holds lets anyone recompute the key a
// masked value hides behind.
func SaltKey(secret []byte, catalog string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(saltMessage + catalog))
	return hex.EncodeToString(mac.Sum(nil))
}

// errEmptySalt is ReadSaltSecret's refusal of a file with nothing in it.
var errEmptySalt = errors.New("holds no salt secret")

// ReadSaltSecret reads the salt secret from path, without surrounding
// whitespace. An empty secret is refused: every catalog's key would then be
// public. The error never holds the file's contents or its path, only why.
func ReadSaltSecret(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the path is the deployment's own mount, not request input
	if pe := (*fs.PathError)(nil); errors.As(err, &pe) {
		return nil, fmt.Errorf("cannot read it: %w", pe.Err)
	}
	if err != nil {
		return nil, err
	}
	if b = bytes.TrimSpace(b); len(b) == 0 {
		return nil, errEmptySalt
	}
	return b, nil
}

// revision hashes everything in doc but the revision itself. Go encodes
// struct fields in order, here the keys' sorted order, and map keys sorted,
// so equal documents always hash alike.
func revision(doc Document) string {
	sum := sha256.Sum256(marshal(struct {
		SaltKey    string                      `json:"salt_key"`
		Tables     map[string]map[string]Table `json:"tables"`
		ValidUntil int64                       `json:"valid_until"`
	}{doc.SaltKey, doc.Tables, doc.ValidUntil}))
	return hex.EncodeToString(sum[:])
}

// tableKey is a table as Trino names it to the policy.
type tableKey struct{ schema, table string }

// tableBuild gathers what the store holds under one tableKey.
type tableBuild struct {
	// stored is the distinct tables, as the store keys them, that fold to
	// this key; more than one means the policy cannot tell them apart.
	stored map[string]bool
	rules  []rules.Rule
	broken bool
}

func tablesOf(records []rulestore.Record) map[string]map[string]Table {
	byKey := map[tableKey]*tableBuild{}
	for _, rec := range sortedByID(records) {
		k := tableKey{strings.ToLower(strings.Join(rec.Namespace, ".")), strings.ToLower(rec.Table)}
		tb := byKey[k]
		if tb == nil {
			tb = &tableBuild{stored: map[string]bool{}}
			byKey[k] = tb
		}
		tb.add(rec)
	}
	out := map[string]map[string]Table{}
	for k, tb := range byKey {
		if out[k.schema] == nil {
			out[k.schema] = map[string]Table{}
		}
		out[k.schema][k.table] = tb.table()
	}
	return out
}

func sortedByID(records []rulestore.Record) []rulestore.Record {
	out := slices.Clone(records)
	slices.SortStableFunc(out, func(a, b rulestore.Record) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func (tb *tableBuild) add(rec rulestore.Record) {
	tb.stored[fmt.Sprintf("%q/%q", rec.Namespace, rec.Table)] = true
	r, ok := parse(rec)
	if !ok {
		tb.broken = true
		return
	}
	tb.rules = append(tb.rules, r)
}

// parse reads a stored record as the rules API wrote it. ParseRule
// validates what it returns. A body that disagrees with the columns it is
// stored under is as unreadable as one that does not parse: which table it
// belongs to cannot be trusted.
func parse(rec rulestore.Record) (rules.Rule, bool) {
	r, err := rules.ParseRule(rec.Catalog, rec.Body)
	if err != nil {
		return rules.Rule{}, false
	}
	same := string(r.Kind) == rec.Kind && r.Table == rec.Table && slices.Equal(r.Namespace, rec.Namespace)
	return r, same
}

func (tb *tableBuild) table() Table {
	if tb.broken || len(tb.stored) > 1 {
		return Table{Broken: true}
	}
	var t Table
	for _, r := range tb.rules {
		if !t.add(r) {
			return Table{Broken: true}
		}
	}
	return t
}

// add puts r in t, and reports false when it is a mask on a column that
// already has one under the lower-cased name.
func (t *Table) add(r rules.Rule) bool {
	if r.Kind == rules.KindRowFilter {
		t.Filters = append(t.Filters, Filter{Expression: r.Filter, AllReaders: r.AllReaders, Groups: r.Groups})
		return true
	}
	col := strings.ToLower(r.Column)
	if _, dup := t.Masks[col]; dup {
		return false
	}
	if t.Masks == nil {
		t.Masks = map[string]Mask{}
	}
	t.Masks[col] = Mask{Standard: r.Mask.Standard, Expression: r.Mask.Expression, UnmaskedFor: nonNil(r.UnmaskedFor)}
	return true
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// marshal encodes v without escaping '<', '>' and '&', which expressions
// are full of and which need no escaping outside HTML.
func marshal(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v) // strings, bools and slices and maps of them always encode
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// Archive is doc as an OPA bundle: a tar.gz of the manifest, naming the
// revision and the one root, and data.json, holding doc at data.rules.
func Archive(doc Document) ([]byte, error) {
	manifest := marshal(struct {
		Revision string   `json:"revision"`
		Roots    []string `json:"roots"`
	}{doc.Revision, []string{Root}})
	data := marshal(map[string]Document{Root: doc})

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := errors.Join(writeFile(tw, manifestPath, manifest), writeFile(tw, dataPath, data)); err != nil {
		return nil, fmt.Errorf("rulebundle: archive: %w", err)
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		return nil, fmt.Errorf("rulebundle: archive: %w", err)
	}
	return buf.Bytes(), nil
}

func writeFile(tw *tar.Writer, name string, body []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err := tw.Write(body)
	return err
}
