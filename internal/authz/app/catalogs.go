package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Catalog is one catalog as a user may see it in a list.
type Catalog struct {
	Name       string
	Type       string
	Properties map[string]string
}

// CatalogDirectory lists the catalogs and asks the catalog whether a user's
// token may browse one.
//
// Polaris 1.5 lets only service_admin list catalogs, so ListCatalogs needs
// the same credential as the IdentityStore. CanBrowse must use the caller's
// token and nothing else: its answer is what decides who sees a catalog.
//
// Errors are logged, so they must not carry a credential, a token or a
// catalog name.
type CatalogDirectory interface {
	// ListCatalogs returns every catalog.
	ListCatalogs(ctx context.Context) ([]Catalog, error)
	// CanBrowse reports whether bearer may list the namespaces at catalog's
	// root: true when the catalog answers with success, false when it
	// refuses the token or does not know the catalog. Any other answer, and
	// any failure to get one, is an error.
	CanBrowse(ctx context.Context, catalog, bearer string) (bool, error)
}

const (
	// DefaultCatalogListTimeout bounds one list request: the catalog listing
	// and every probe. Past it the request fails rather than answering with
	// whatever was probed in time.
	DefaultCatalogListTimeout = 10 * time.Second
	// maxProbesInFlight caps the probes one request runs at once, so a data
	// plane with many catalogs does not open a connection per catalog.
	maxProbesInFlight = 8
)

// CatalogLister answers "which catalogs may this user browse?". It lists
// every catalog with the directory's own credential, then keeps only those
// the user's token may browse, asking the catalog itself, so the answer is
// the catalog's access policy and not a copy of it.
//
// It fails closed: a failed listing, or any probe that ends in neither yes
// nor no, fails the whole request. A partial list could hide a catalog the
// user may open, and an unfiltered one would show catalogs they may not.
type CatalogLister struct {
	dir     CatalogDirectory
	timeout time.Duration
}

// NewCatalogLister returns a CatalogLister over dir. A timeout of 0 means
// DefaultCatalogListTimeout.
func NewCatalogLister(dir CatalogDirectory, timeout time.Duration) (*CatalogLister, error) {
	if dir == nil {
		return nil, errors.New("catalog list: a directory is required")
	}
	if timeout < 0 {
		return nil, errors.New("catalog list: timeout must not be negative")
	}
	if timeout == 0 {
		timeout = DefaultCatalogListTimeout
	}
	return &CatalogLister{dir: dir, timeout: timeout}, nil
}

// Browsable returns the catalogs bearer may browse, sorted by name. Errors
// wrap the directory's error but never carry the token or a catalog name.
func (l *CatalogLister) Browsable(ctx context.Context, bearer string) ([]Catalog, error) {
	if bearer == "" {
		return nil, errors.New("catalog list: no bearer token")
	}
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()
	all, err := l.dir.ListCatalogs(ctx)
	if err != nil {
		return nil, fmt.Errorf("catalog list: list catalogs: %w", err)
	}
	keep, err := l.probeAll(ctx, all, bearer)
	if err != nil {
		return nil, err
	}
	out := make([]Catalog, 0, len(all))
	for i, c := range all {
		if keep[i] {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b Catalog) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// probeAll asks CanBrowse for every catalog, at most maxProbesInFlight at a
// time. The first failure cancels the probes still running and is the
// result; so is ctx ending before every probe has answered.
func (l *CatalogLister) probeAll(ctx context.Context, all []Catalog, bearer string) ([]bool, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	keep := make([]bool, len(all))
	sem := make(chan struct{}, maxProbesInFlight)
	var wg sync.WaitGroup
	for i, c := range all {
		if !acquire(ctx, sem) {
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			ok, err := l.dir.CanBrowse(ctx, c.Name, bearer)
			if err != nil {
				cancel(fmt.Errorf("probe catalog: %w", err))
				return
			}
			keep[i] = ok
		})
	}
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return nil, fmt.Errorf("catalog list: %w", err)
	}
	return keep, nil
}

// acquire takes a slot in sem, or reports false once ctx has ended.
func acquire(ctx context.Context, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}
