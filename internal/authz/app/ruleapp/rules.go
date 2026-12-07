// Package ruleapp is the use case of the rules API: a catalog admin
// listing, writing, exporting and importing the row filters and column
// masks of a catalog's tables, and reading their history.
//
// It sits beside internal/authz/app rather than in it because the rule
// model imports app for the group-name rule, so app cannot import the
// model. Like app it is pure: every catalog, store, Trino and token
// concern is a port its callers implement.
package ruleapp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/rules"
)

// The errors the service returns, for the HTTP layer to map to a response.
// A rule error of the model keeps its rules.Code. Any other error means a
// port is unavailable; none of them carries a token, a rule's text or a
// name, so every one may be logged.
var (
	// ErrInvalidToken is a bearer token that does not verify.
	ErrInvalidToken = errors.New("rules: the bearer token does not verify")
	// ErrForbidden is a caller the catalog does not let manage access.
	ErrForbidden = errors.New("rules: the caller may not manage access on the catalog")
	// ErrRuleNotFound is a rule the catalog does not have.
	ErrRuleNotFound = errors.New("rules: rule not found")
	// ErrVersionConflict is a write naming a version other than the stored
	// one.
	ErrVersionConflict = errors.New("rules: rule version conflict")
	// ErrDuplicateMask is a second mask on a column that has one.
	ErrDuplicateMask = errors.New("rules: the column already has a mask")
	// ErrTableNotFound is a rule's table the catalog does not have.
	ErrTableNotFound = errors.New("rules: table not found")
	// ErrTableForbidden is a rule's table the caller may not load.
	ErrTableForbidden = errors.New("rules: the caller may not load the table")
	// ErrUnknownGroup is a group that no IdP group's principal role stands
	// for. UnknownGroupError says which.
	ErrUnknownGroup = errors.New("rules: unknown group")
	// ErrWarehouseRequired is a Trino-evaluated rule written without naming
	// the warehouse to dry-run it on.
	ErrWarehouseRequired = errors.New("rules: a trino-evaluated rule needs a warehouse to dry-run it")
	// ErrWarehouseUnavailable is a warehouse that cannot dry-run: not
	// reachable, not running, or without a dry run configured.
	ErrWarehouseUnavailable = errors.New("rules: the warehouse cannot dry-run the expression")
	// ErrCatalogNotQueryable is a catalog the warehouses do not serve.
	ErrCatalogNotQueryable = errors.New("rules: the warehouse does not serve the catalog")
	// ErrDryRunRefused is a dry run in which Trino or the catalog refused
	// the caller access to a table the expression reads.
	ErrDryRunRefused = errors.New("rules: the dry run was refused access")
	// ErrExpressionRejected is an expression Trino refuses.
	// ExpressionRejectedError carries Trino's message.
	ErrExpressionRejected = errors.New("rules: trino rejected the expression")
	// ErrTypeMismatch is an expression of the wrong type for its rule.
	// TypeMismatchError carries the two types.
	ErrTypeMismatch = errors.New("rules: the expression is of the wrong type")
	// ErrCatalogMismatch is an imported document for another catalog.
	ErrCatalogMismatch = errors.New("rules: the document is for another catalog")
	// ErrTooManyRules is an import of more rules than the service takes.
	ErrTooManyRules = errors.New("rules: the document has too many rules")
	// ErrImportTimeout is an import that did not finish within its
	// deadline. Nothing of it was stored.
	ErrImportTimeout = errors.New("rules: the import did not finish in time")
	// ErrNetworkPolicyNotEnforced is a create or an import on a cluster
	// that is not known to enforce the NetworkPolicies keeping every pod
	// that runs users' code away from the catalog. A rule is only applied
	// by the warehouses: a pod that reaches the catalog directly reads
	// past it, so a rule there would promise what it cannot keep.
	ErrNetworkPolicyNotEnforced = errors.New("rules: this cluster does not enforce the NetworkPolicies access rules depend on")
	// ErrRulesUnavailable is a rule write the data plane refuses because
	// rules cannot be in force on it yet. UnavailableError says why.
	ErrRulesUnavailable = errors.New("rules: rules cannot be written on this data plane")
)

// The codes of an UnavailableError: why the write gate is closed. The HTTP
// layer returns them as they are.
const (
	// CodeSparkEnabled is a data plane whose Spark switch is on.
	CodeSparkEnabled = "spark_enabled"
	// CodeSparkPrincipalPresent is a catalog that still has Spark's
	// principal.
	CodeSparkPrincipalPresent = "spark_principal_present"
	// CodeSparkKeyLive is a retired Spark storage key the object store
	// still accepts.
	CodeSparkKeyLive = "spark_key_live"
	// CodeSparkCheckFailed is a check the gate could not complete, so it
	// cannot tell whether Spark is gone.
	CodeSparkCheckFailed = "spark_check_failed"
)

// UnavailableError is a closed write gate. Code is one of the Code
// constants; Detail tells an admin what to do to open the gate. Neither
// carries a credential, so both may be returned and logged.
type UnavailableError struct {
	Code, Detail string
}

func (e *UnavailableError) Error() string {
	return fmt.Sprintf("%s: %s", ErrRulesUnavailable, e.Code)
}

// Is makes the error match ErrRulesUnavailable.
func (e *UnavailableError) Is(target error) bool { return target == ErrRulesUnavailable }

// ExpressionRejectedError is Trino's refusal of an expression. Message is
// Trino's own text: it may quote the expression, so it goes back to the
// caller who wrote it and is never logged.
type ExpressionRejectedError struct {
	Message string
}

func (e *ExpressionRejectedError) Error() string { return ErrExpressionRejected.Error() }

// Is makes the error match ErrExpressionRejected.
func (e *ExpressionRejectedError) Is(target error) bool { return target == ErrExpressionRejected }

// TypeMismatchError is an expression whose type is not its rule's: a row
// filter's must be boolean, and a mask's its column's Trino type. The
// types are Trino's names for them, safe to return and to log.
type TypeMismatchError struct {
	Expected, Actual string
}

func (e *TypeMismatchError) Error() string {
	return fmt.Sprintf("%s: expected %s, got %s", ErrTypeMismatch, e.Expected, e.Actual)
}

// Is makes the error match ErrTypeMismatch.
func (e *TypeMismatchError) Is(target error) bool { return target == ErrTypeMismatch }

// UnknownGroupError names the unknown group by its field and index, never
// by its name.
type UnknownGroupError struct {
	Field string
	Index int
}

func (e *UnknownGroupError) Error() string {
	return fmt.Sprintf("%s: %s[%d]", ErrUnknownGroup, e.Field, e.Index)
}

// Is makes the error match ErrUnknownGroup.
func (e *UnknownGroupError) Is(target error) bool { return target == ErrUnknownGroup }

// Identity verifies a bearer token. Its error wraps ErrInvalidToken for a
// token that does not verify or names no subject; any other error means it
// cannot tell.
type Identity interface {
	// Identity returns the token's subject and the user name changes are
	// recorded under.
	Identity(ctx context.Context, bearer string) (subject, username string, err error)
}

// AccessManager asks the catalog whether the caller may manage access on a
// catalog. It must decide with the caller's token and no other credential:
// its answer is what makes someone a catalog admin.
type AccessManager interface {
	// CanManageAccess is true when the catalog, asked with bearer, allows a
	// management read only CATALOG_MANAGE_ACCESS grants (listing the
	// catalog's catalog roles); false when it refuses or does not know the
	// catalog. Any other answer, and failing to get one, is an error.
	CanManageAccess(ctx context.Context, catalog, bearer string) (bool, error)
}

// TableSchemas loads a table's current schema from the catalog with the
// caller's token. A table the catalog does not have is ErrTableNotFound;
// one the token may not load is ErrTableForbidden.
type TableSchemas interface {
	TableSchema(ctx context.Context, catalog string, namespace []string, table, bearer string) (rules.Schema, error)
}

// GroupDirectory lists the principal roles that stand for IdP groups: the
// groups a rule may name.
type GroupDirectory interface {
	ManagedRoles(ctx context.Context) ([]string, error)
}

// DryRunRequest is one expression to type on a warehouse's Trino, as the
// caller.
type DryRunRequest struct {
	Warehouse, Catalog string
	Namespace          []string
	Table              string
	Expression         string
	Bearer             string
}

// DryRunner types an expression over a table without reading a row: it
// prepares SELECT (<expression>) FROM <table> WHERE false on the
// warehouse's Trino as the caller and returns the one output column's Trino
// type ("boolean", "varchar", "decimal(10,2)"). Its errors are
// ErrWarehouseUnavailable, ErrCatalogNotQueryable, ErrDryRunRefused, an
// *ExpressionRejectedError, or anything else for a failure to get an
// answer.
type DryRunner interface {
	DryRun(ctx context.Context, req DryRunRequest) (trinoType string, err error)
}

// Enforcement says whether the cluster enforces the NetworkPolicies that
// keep every pod running users' code away from the catalog. It is asked
// before a rule is created, never before one is changed, removed or read:
// on a cluster that does not enforce them, rules must still be removable.
type Enforcement interface {
	// NetworkPolicyEnforced is nil only while enforcement is known; any
	// error, whatever its cause, refuses the create.
	NetworkPolicyEnforced(ctx context.Context) error
}

// WriteGate decides whether rules may be written at all on this data
// plane, whoever asks. A row filter or column mask restricts nobody who can
// reach the storage or the catalog around it, so a rule is refused while
// anything that can is still in force.
//
// RulesAllowed is nil when rules may be written and an *UnavailableError
// when they may not. Any other error means the gate cannot tell, and the
// write is refused. An implementation checks the Spark switch before
// anything else, so a gate closed with CodeSparkEnabled is what says Spark
// is on, and a gate open or closed for any other reason says it is off.
type WriteGate interface {
	RulesAllowed(ctx context.Context) error
}

// Actor is who makes a change: the token's subject and user name.
type Actor struct {
	Subject, Name string
}

// TableRef names one table of a catalog.
type TableRef struct {
	Namespace []string
	Table     string
}

// HistoryQuery narrows a catalog's history. Zero values mean no filter.
type HistoryQuery struct {
	Table  *TableRef
	RuleID string
	// Before returns changes older than this seq.
	Before int64
	// Limit is the page size: DefaultHistoryLimit when 0, at most
	// MaxHistoryLimit.
	Limit int
}

// History page sizes, the store's own.
const (
	DefaultHistoryLimit = 100
	MaxHistoryLimit     = 500
)

// The actions a Change records.
const (
	ActionCreate = "create"
	ActionUpdate = "update"
	ActionDelete = "delete"
)

// Change is one entry of a catalog's history. Previous is nil on a create
// and New on a delete; both carry the rule's ID and their label, and no
// version.
type Change struct {
	Seq       int64
	RuleID    string
	Namespace []string
	Table     string
	Action    string
	Actor     Actor
	At        time.Time
	Previous  *rules.Rule
	New       *rules.Rule
}

// HistoryPage is one page of history, newest first. NextBefore is the
// Before of the next page, or 0 when this one is the last.
type HistoryPage struct {
	Changes    []Change
	NextBefore int64
}

// ReplaceResult is what replacing a catalog's rules did, and the rules it
// has after.
type ReplaceResult struct {
	Created, Updated, Deleted, Unchanged int
	Rules                                []rules.Rule
}

// Store keeps rules and their history. A rule it returns carries its ID,
// Version, UpdatedAt, UpdatedBy, and the Label and Iceberg it was stored
// with. Its errors are ErrRuleNotFound, ErrVersionConflict,
// ErrDuplicateMask, or anything else for the store being unavailable.
type Store interface {
	List(ctx context.Context, catalog string, t TableRef) ([]rules.Rule, error)
	ListCatalog(ctx context.Context, catalog string) ([]rules.Rule, error)
	Get(ctx context.Context, catalog, id string) (rules.Rule, error)
	// Create stores r, labelled, as a new rule at version 1.
	Create(ctx context.Context, r rules.Rule, a Actor) (rules.Rule, error)
	// Update replaces rule id of r's catalog with r if its version is
	// expectedVersion. The stored rule's table and kind never change.
	Update(ctx context.Context, id string, expectedVersion int64, r rules.Rule, a Actor) (rules.Rule, error)
	Delete(ctx context.Context, catalog, id string, expectedVersion int64, a Actor) error
	// Replace makes rs the catalog's rules, all or nothing, recording only
	// what changes.
	Replace(ctx context.Context, catalog string, rs []rules.Rule, a Actor) (ReplaceResult, error)
	History(ctx context.Context, catalog string, q HistoryQuery) ([]Change, error)
}

// Config is the service's ports and limits.
type Config struct {
	Identity Identity
	Access   AccessManager
	Schemas  TableSchemas
	Groups   GroupDirectory
	DryRun   DryRunner
	Store    Store
	Gate     WriteGate
	// Enforcement is asked before every create and import.
	Enforcement Enforcement

	// MaxImportRules caps one import; 0 means DefaultMaxImportRules.
	MaxImportRules int
	// ImportTimeout bounds one import; 0 means DefaultImportTimeout.
	ImportTimeout time.Duration
	// DryRunConcurrency caps the dry runs and schema loads one import runs
	// at once; 0 means DefaultDryRunConcurrency.
	DryRunConcurrency int
}

const (
	// DefaultMaxImportRules bounds the work one import can ask for.
	DefaultMaxImportRules = 1000
	// DefaultImportTimeout is below Envoy's 60 s route timeout, so an import
	// that runs long fails here, with nothing stored, rather than being cut
	// off by Envoy while it may still store.
	DefaultImportTimeout = 50 * time.Second
	// DefaultDryRunConcurrency keeps one import from loading a warehouse's
	// coordinator or the catalog with more than a few requests at once.
	DefaultDryRunConcurrency = 4
)

// RuleService is the rules API's use case. Every call verifies the token,
// then asks the catalog whether the caller may manage access on the
// catalog, before it reads or writes anything else. A write that can add a
// rule then asks the write gate, so a caller who may not manage access
// learns nothing about how the data plane is set up. Delete never asks it:
// removing rules always works, since that is how a data plane goes back to
// Spark.
type RuleService struct {
	identity    Identity
	access      AccessManager
	schemas     TableSchemas
	groups      GroupDirectory
	dryRun      DryRunner
	store       Store
	enforcement Enforcement
	gate        WriteGate
	maxImport   int
	timeout     time.Duration
	concurrency int
}

// NewRuleService returns a RuleService over cfg's ports, all of which are
// required.
func NewRuleService(cfg Config) (*RuleService, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &RuleService{
		identity: cfg.Identity, access: cfg.Access, schemas: cfg.Schemas, groups: cfg.Groups,
		dryRun: cfg.DryRun, store: cfg.Store, enforcement: cfg.Enforcement, gate: cfg.Gate,
		maxImport:   orDefault(cfg.MaxImportRules, DefaultMaxImportRules),
		timeout:     orDefault(cfg.ImportTimeout, DefaultImportTimeout),
		concurrency: orDefault(cfg.DryRunConcurrency, DefaultDryRunConcurrency),
	}, nil
}

func (cfg Config) validate() error {
	ports := []any{cfg.Identity, cfg.Access, cfg.Schemas, cfg.Groups, cfg.DryRun, cfg.Store, cfg.Enforcement, cfg.Gate}
	if slices.Contains(ports, nil) {
		return errors.New("rules: every port is required")
	}
	if cfg.MaxImportRules < 0 || cfg.ImportTimeout < 0 || cfg.DryRunConcurrency < 0 {
		return errors.New("rules: limits must not be negative")
	}
	return nil
}

func orDefault[T int | time.Duration](v, def T) T {
	if v == 0 {
		return def
	}
	return v
}

// authorize verifies bearer and asks the catalog whether it may manage
// access on catalog, and returns who the caller is.
func (s *RuleService) authorize(ctx context.Context, catalog, bearer string) (Actor, error) {
	actor, err := s.verify(ctx, bearer)
	if err != nil {
		return Actor{}, err
	}
	ok, err := s.access.CanManageAccess(ctx, catalog, bearer)
	if err != nil {
		return Actor{}, fmt.Errorf("rules: check access: %w", err)
	}
	if !ok {
		return Actor{}, ErrForbidden
	}
	return actor, nil
}

// enforced refuses a new rule while the cluster is not known to enforce
// the NetworkPolicies rules depend on. The port's own error is not
// returned: why enforcement is unknown is the operator's to read in the
// verifier's log, not the caller's.
func (s *RuleService) enforced(ctx context.Context) error {
	if err := s.enforcement.NetworkPolicyEnforced(ctx); err != nil {
		return ErrNetworkPolicyNotEnforced
	}
	return nil
}

func (s *RuleService) verify(ctx context.Context, bearer string) (Actor, error) {
	if bearer == "" {
		return Actor{}, ErrInvalidToken
	}
	sub, name, err := s.identity.Identity(ctx, bearer)
	switch {
	case errors.Is(err, ErrInvalidToken):
		return Actor{}, ErrInvalidToken
	case err != nil:
		return Actor{}, fmt.Errorf("rules: verify token: %w", err)
	case sub == "":
		return Actor{}, ErrInvalidToken
	}
	return Actor{Subject: sub, Name: name}, nil
}

// gateOpen asks the write gate and returns its *UnavailableError as it
// is. Any other answer is the gate failing, which refuses the write as an
// unavailable port does.
func (s *RuleService) gateOpen(ctx context.Context) error {
	err := s.gate.RulesAllowed(ctx)
	if err == nil {
		return nil
	}
	var closed *UnavailableError
	if errors.As(err, &closed) {
		return closed
	}
	// Not wrapped: whatever the gate failed with is never one of the
	// caller's errors, and never a reason to write.
	return fmt.Errorf("rules: check whether rules may be written: %v", err)
}

// RulesStatus is whether this data plane has Spark on and whether rules
// may be created on it. Reason is why not, empty when they may: the code a
// create would be refused with.
type RulesStatus struct {
	SparkEnabled bool
	RulesAllowed bool
	Reason       string
}

// ReasonNetworkPolicyNotEnforced is RulesStatus.Reason while the cluster is
// not known to enforce NetworkPolicy, the code ErrNetworkPolicyNotEnforced
// is answered with.
const ReasonNetworkPolicyNotEnforced = "network_policy_not_enforced"

// Status says what a rule create would be told now, asking what Create
// asks in the same order: the NetworkPolicy enforcement, then the write
// gate. Spark is on exactly when the gate is closed with CodeSparkEnabled,
// since the gate checks that first, so the gate is asked even when
// enforcement already refuses. A gate that fails rather than closes is an
// error.
func (s *RuleService) Status(ctx context.Context, bearer, catalog string) (RulesStatus, error) {
	if _, err := s.authorize(ctx, catalog, bearer); err != nil {
		return RulesStatus{}, err
	}
	st, err := s.gateStatus(ctx)
	if err != nil {
		return RulesStatus{}, err
	}
	if s.enforced(ctx) != nil {
		st.RulesAllowed, st.Reason = false, ReasonNetworkPolicyNotEnforced
	}
	return st, nil
}

// gateStatus is the write gate's answer as a RulesStatus.
func (s *RuleService) gateStatus(ctx context.Context) (RulesStatus, error) {
	err := s.gateOpen(ctx)
	if err == nil {
		return RulesStatus{RulesAllowed: true}, nil
	}
	var closed *UnavailableError
	if !errors.As(err, &closed) {
		return RulesStatus{}, err
	}
	return RulesStatus{SparkEnabled: closed.Code == CodeSparkEnabled, Reason: closed.Code}, nil
}

// List returns one table's rules.
func (s *RuleService) List(ctx context.Context, bearer, catalog string, t TableRef) ([]rules.Rule, error) {
	if _, err := s.authorize(ctx, catalog, bearer); err != nil {
		return nil, err
	}
	return s.store.List(ctx, catalog, t)
}

// Create checks r, labels it, and stores it as a new rule of r.Catalog. A
// Trino-evaluated rule is dry-run on warehouse. While the cluster is not
// known to enforce the NetworkPolicies rules depend on, it is refused with
// ErrNetworkPolicyNotEnforced before anything is checked or stored.
func (s *RuleService) Create(ctx context.Context, bearer, warehouse string, r rules.Rule) (rules.Rule, error) {
	actor, err := s.authorize(ctx, r.Catalog, bearer)
	if err != nil {
		return rules.Rule{}, err
	}
	if err := s.enforced(ctx); err != nil {
		return rules.Rule{}, err
	}
	if err := s.gateOpen(ctx); err != nil {
		return rules.Rule{}, err
	}
	checked, err := s.checkOne(ctx, bearer, warehouse, r)
	if err != nil {
		return rules.Rule{}, err
	}
	return s.store.Create(ctx, checked, actor)
}

// Update checks r as Create does and makes it rule id of r.Catalog if that
// rule is at expectedVersion. A rule's table and kind cannot change. It is
// not refused on a cluster that does not enforce NetworkPolicy: the rule
// exists already, and an admin must be able to correct it.
func (s *RuleService) Update(ctx context.Context, bearer, warehouse, id string, expectedVersion int64, r rules.Rule) (rules.Rule, error) {
	actor, err := s.authorize(ctx, r.Catalog, bearer)
	if err != nil {
		return rules.Rule{}, err
	}
	if err := s.gateOpen(ctx); err != nil {
		return rules.Rule{}, err
	}
	stored, err := s.store.Get(ctx, r.Catalog, id)
	if err != nil {
		return rules.Rule{}, err
	}
	if !sameTarget(stored, r) {
		return rules.Rule{}, &rules.Error{Code: rules.CodeInvalidRule, Detail: "a rule's table and kind cannot change"}
	}
	checked, err := s.checkOne(ctx, bearer, warehouse, r)
	if err != nil {
		return rules.Rule{}, err
	}
	return s.store.Update(ctx, id, expectedVersion, checked, actor)
}

func sameTarget(a, b rules.Rule) bool {
	return a.Kind == b.Kind && a.Table == b.Table && slices.Equal(a.Namespace, b.Namespace)
}

// Delete removes rule id of catalog if it is at expectedVersion.
func (s *RuleService) Delete(ctx context.Context, bearer, catalog, id string, expectedVersion int64) error {
	actor, err := s.authorize(ctx, catalog, bearer)
	if err != nil {
		return err
	}
	return s.store.Delete(ctx, catalog, id, expectedVersion, actor)
}

// Export returns catalog's full rule set as a document in format f.
func (s *RuleService) Export(ctx context.Context, bearer, catalog string, f rules.Format) ([]byte, error) {
	if _, err := s.authorize(ctx, catalog, bearer); err != nil {
		return nil, err
	}
	rs, err := s.store.ListCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	data, err := rules.EncodeDocument(rules.Document{Catalog: catalog, Rules: rs}, f)
	if err != nil {
		// Not wrapped: a stored rule that no longer encodes is the store's
		// failure, never the caller's rule error.
		return nil, fmt.Errorf("rules: encode the stored rules: %v", err)
	}
	return data, nil
}

// History returns a page of catalog's changes, newest first.
func (s *RuleService) History(ctx context.Context, bearer, catalog string, q HistoryQuery) (HistoryPage, error) {
	if _, err := s.authorize(ctx, catalog, bearer); err != nil {
		return HistoryPage{}, err
	}
	q.Limit = min(orDefault(q.Limit, DefaultHistoryLimit), MaxHistoryLimit)
	changes, err := s.store.History(ctx, catalog, q)
	if err != nil {
		return HistoryPage{}, err
	}
	page := HistoryPage{Changes: changes}
	if len(changes) == q.Limit {
		page.NextBefore = changes[len(changes)-1].Seq
	}
	return page, nil
}
