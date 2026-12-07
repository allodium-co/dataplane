// Package sparkgate is the rules API's write gate (ruleapp.WriteGate) for
// the Spark-or-rules switch: a data plane runs Spark or has row and column
// rules, never both. Every Spark cluster holds a storage key that opens the
// whole bucket and a catalog principal that can change any table, and code
// a user runs on a driver can read both, so a rule restricts nobody while
// either still works. Stopping Spark does not revoke a key someone already
// copied; only the object store refusing it does.
//
// So the gate opens only when, checked in this order on every gated write,
// Spark is switched off, the catalog no longer has Spark's principal, and
// the object store refuses Spark's retired key, when one is configured.
// Anything it cannot check keeps it closed.
//
// A refusal's detail tells an admin what to do and never carries the key,
// not even its ID. What went wrong in a failed check is logged here, never
// returned.
package sparkgate

import (
	"cmp"
	"context"
	"errors"
	"log/slog"

	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
)

var _ ruleapp.WriteGate = (*Gate)(nil)

// What a refusal tells an admin to do. None names a credential.
const (
	detailSparkEnabled = "Spark is switched on for this data plane, and a data plane runs Spark or has row and column rules, never both. " +
		"To use rules, switch Spark off in the data plane's Terraform module and apply it, then rotate or delete Spark's storage key at the object store."
	detailPrincipalPresent = "The catalog still has Spark's principal. " +
		"Re-apply the data plane's Terraform module with Spark switched off: its catalog bootstrap removes the principal."
	detailKeyLive = "The object store still accepts Spark's retired storage key. " +
		"Rotate or delete that key at the object store; rules can be written once the object store refuses it."
	detailPrincipalUnknown = "The data plane could not check that Spark's principal is gone from the catalog. " +
		"Try again; if this keeps happening, the auth gateway's logs say why."
	detailKeyUnknown = "The data plane could not check that the object store refuses Spark's retired storage key. " +
		"Try again; if this keeps happening, the auth gateway's logs say why."
)

// PrincipalChecker asks the catalog whether a principal exists. Its error
// means it cannot tell, never that the principal is absent.
type PrincipalChecker interface {
	PrincipalExists(ctx context.Context, name string) (bool, error)
}

// RetiredKey is where Spark's retired storage key is tried. Endpoint is
// the object store's http or https URL, scheme and host only; Bucket is the
// catalog's bucket and Region the one requests are signed for. Dir holds
// the key as the files access-key and secret-key, read on every check, so
// a rotated Secret takes effect without a restart.
type RetiredKey struct {
	Endpoint, Region, Bucket string
	Dir                      string
}

// Config is the gate's switch and what it checks. With SparkEnabled set
// the gate is always closed and nothing else is used or required. With it
// unset, Principal and Principals are required, and RetiredKey is checked
// when set. Logger defaults to slog.Default.
type Config struct {
	SparkEnabled bool
	Principal    string
	Principals   PrincipalChecker
	RetiredKey   *RetiredKey
	Logger       *slog.Logger
}

// Gate is ruleapp.WriteGate over Config. Build one with New; it is safe for
// concurrent use.
type Gate struct {
	sparkEnabled bool
	principal    string
	principals   PrincipalChecker
	key          *keyProbe // nil when no retired key is configured
	log          *slog.Logger
}

// New returns the gate cfg describes, or an error naming what is missing
// or malformed.
func New(cfg Config) (*Gate, error) {
	g := &Gate{sparkEnabled: cfg.SparkEnabled, log: cmp.Or(cfg.Logger, slog.Default())}
	if cfg.SparkEnabled {
		return g, nil
	}
	if cfg.Principal == "" || cfg.Principals == nil {
		return nil, errors.New("sparkgate: with Spark off, Spark's principal and a principal checker are required")
	}
	g.principal, g.principals = cfg.Principal, cfg.Principals
	if cfg.RetiredKey == nil {
		return g, nil
	}
	key, err := newKeyProbe(*cfg.RetiredKey)
	if err != nil {
		return nil, err
	}
	g.key = key
	return g, nil
}

// RulesAllowed is nil when every check passes, and otherwise the first
// failing check's *ruleapp.UnavailableError.
func (g *Gate) RulesAllowed(ctx context.Context) error {
	if g.sparkEnabled {
		return closed(ruleapp.CodeSparkEnabled, detailSparkEnabled)
	}
	if err := g.checkPrincipal(ctx); err != nil {
		return err
	}
	return g.checkKey(ctx)
}

func (g *Gate) checkPrincipal(ctx context.Context) error {
	exists, err := g.principals.PrincipalExists(ctx, g.principal)
	switch {
	case err != nil:
		g.log.Warn("sparkgate: cannot tell whether Spark's principal is gone, so rules stay refused", "err", err)
		return closed(ruleapp.CodeSparkCheckFailed, detailPrincipalUnknown)
	case exists:
		return closed(ruleapp.CodeSparkPrincipalPresent, detailPrincipalPresent)
	}
	return nil
}

func (g *Gate) checkKey(ctx context.Context) error {
	if g.key == nil {
		return nil
	}
	live, err := g.key.live(ctx)
	switch {
	case err != nil:
		g.log.Warn("sparkgate: cannot tell whether the object store refuses Spark's retired key, so rules stay refused", "err", err)
		return closed(ruleapp.CodeSparkCheckFailed, detailKeyUnknown)
	case live:
		return closed(ruleapp.CodeSparkKeyLive, detailKeyLive)
	}
	return nil
}

func closed(code, detail string) error {
	return &ruleapp.UnavailableError{Code: code, Detail: detail}
}
