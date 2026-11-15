package app

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// probe is how fakeDirectory answers CanBrowse for one catalog.
type probe int

const (
	probeAllow probe = iota
	probeDeny
	probeFail
	probeHang
)

// fakeDirectory lists catalogs and answers each probe as configured. It
// records the bearer every probe used and the most probes in flight at once.
type fakeDirectory struct {
	catalogs []Catalog
	listErr  error
	probes   map[string]probe
	// gate, when set, holds every probe until it is closed.
	gate chan struct{}

	mu       sync.Mutex
	bearers  []string
	inFlight int
	peak     int
}

func (f *fakeDirectory) ListCatalogs(context.Context) ([]Catalog, error) {
	return f.catalogs, f.listErr
}

func (f *fakeDirectory) CanBrowse(ctx context.Context, catalog, bearer string) (bool, error) {
	f.enter(bearer)
	defer f.leave()
	if f.gate != nil {
		<-f.gate
	}
	switch f.probes[catalog] {
	case probeDeny:
		return false, nil
	case probeFail:
		return false, errors.New("polaris: probe catalog: HTTP 500")
	case probeHang:
		<-ctx.Done()
		return false, ctx.Err()
	default:
		return true, nil
	}
}

func (f *fakeDirectory) enter(bearer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bearers = append(f.bearers, bearer)
	f.inFlight++
	f.peak = max(f.peak, f.inFlight)
}

func (f *fakeDirectory) leave() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inFlight--
}

func catalogs(names ...string) []Catalog {
	out := make([]Catalog, len(names))
	for i, n := range names {
		out[i] = Catalog{Name: n, Type: "INTERNAL", Properties: map[string]string{"default-base-location": "s3://lake/" + n}}
	}
	return out
}

func catalogNames(cs []Catalog) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Name
	}
	return out
}

func newLister(t *testing.T, dir CatalogDirectory, timeout time.Duration) *CatalogLister {
	t.Helper()
	l, err := NewCatalogLister(dir, timeout)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestCatalogListerFilters(t *testing.T) {
	tests := []struct {
		name   string
		probes map[string]probe
		want   []string
	}{
		{name: "all", probes: map[string]probe{}, want: []string{"finance", "marketing", "sales"}},
		{name: "some", probes: map[string]probe{"finance": probeDeny}, want: []string{"marketing", "sales"}},
		{name: "none", probes: map[string]probe{"finance": probeDeny, "marketing": probeDeny, "sales": probeDeny}, want: []string{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := &fakeDirectory{catalogs: catalogs("sales", "finance", "marketing"), probes: tc.probes}
			got, err := newLister(t, dir, 0).Browsable(t.Context(), "user-token")
			if err != nil {
				t.Fatal(err)
			}
			if names := catalogNames(got); !reflect.DeepEqual(names, tc.want) {
				t.Fatalf("catalogs = %v, want %v (sorted)", names, tc.want)
			}
			for _, b := range dir.bearers {
				if b != "user-token" {
					t.Fatalf("a probe used bearer %q, want the user's token", b)
				}
			}
			if len(dir.bearers) != 3 {
				t.Fatalf("probes = %d, want one per catalog", len(dir.bearers))
			}
		})
	}
}

func TestCatalogListerKeepsTheEntry(t *testing.T) {
	dir := &fakeDirectory{catalogs: catalogs("sales")}
	got, err := newLister(t, dir, 0).Browsable(t.Context(), "user-token")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, catalogs("sales")) {
		t.Fatalf("catalogs = %#v", got)
	}
}

func TestCatalogListerNoCatalogs(t *testing.T) {
	got, err := newLister(t, &fakeDirectory{}, 0).Browsable(t.Context(), "user-token")
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("Browsable = %#v, %v; want an empty, non-nil list", got, err)
	}
}

func TestCatalogListerFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		dir  *fakeDirectory
		want string
	}{
		{
			name: "listing fails",
			dir:  &fakeDirectory{listErr: errors.New("polaris: list catalogs: HTTP 503")},
			want: "list catalogs: polaris: list catalogs: HTTP 503",
		},
		{
			name: "one probe fails",
			dir:  &fakeDirectory{catalogs: catalogs("finance", "sales"), probes: map[string]probe{"finance": probeFail}},
			want: "probe catalog: polaris: probe catalog: HTTP 500",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := newLister(t, tc.dir, 0).Browsable(t.Context(), "user-token")
			if err == nil || got != nil {
				t.Fatalf("Browsable = %v, %v; want no list and an error", got, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "user-token") {
				t.Fatalf("err carries the token: %v", err)
			}
		})
	}
}

func TestCatalogListerTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := &fakeDirectory{catalogs: catalogs("finance", "sales"), probes: map[string]probe{"finance": probeHang}}
		start := time.Now()
		got, err := newLister(t, dir, 3*time.Second).Browsable(t.Context(), "user-token")
		if !errors.Is(err, context.DeadlineExceeded) || got != nil {
			t.Fatalf("Browsable = %v, %v; want the deadline error and no list", got, err)
		}
		if elapsed := time.Since(start); elapsed != 3*time.Second {
			t.Fatalf("gave up after %s, want the 3s timeout", elapsed)
		}
	})
}

func TestCatalogListerCallerCancels(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dir := &fakeDirectory{catalogs: catalogs("finance", "sales")}
	if got, err := newLister(t, dir, 0).Browsable(ctx, "user-token"); err == nil || got != nil {
		t.Fatalf("Browsable = %v, %v; want an error", got, err)
	}
}

func TestCatalogListerCapsProbesInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		names := make([]string, 3*maxProbesInFlight)
		for i := range names {
			names[i] = "catalog-" + strings.Repeat("x", i)
		}
		gate := make(chan struct{})
		dir := &fakeDirectory{catalogs: catalogs(names...), gate: gate}
		done := make(chan error, 1)
		go func() {
			_, err := newLister(t, dir, 0).Browsable(t.Context(), "user-token")
			done <- err
		}()
		synctest.Wait()
		if got := dir.currentInFlight(); got != maxProbesInFlight {
			t.Fatalf("probes in flight while held = %d, want %d", got, maxProbesInFlight)
		}
		close(gate)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if dir.peak != maxProbesInFlight || len(dir.bearers) != len(names) {
			t.Fatalf("peak = %d, probes = %d; want peak %d and every catalog probed", dir.peak, len(dir.bearers), maxProbesInFlight)
		}
	})
}

func (f *fakeDirectory) currentInFlight() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inFlight
}

func TestCatalogListerRefusesNoToken(t *testing.T) {
	dir := &fakeDirectory{catalogs: catalogs("sales")}
	if _, err := newLister(t, dir, 0).Browsable(t.Context(), ""); err == nil {
		t.Fatal("Browsable without a token must fail")
	}
	if len(dir.bearers) != 0 {
		t.Fatal("a probe ran without a token")
	}
}

func TestNewCatalogLister(t *testing.T) {
	if _, err := NewCatalogLister(nil, 0); err == nil {
		t.Error("nil directory accepted")
	}
	if _, err := NewCatalogLister(&fakeDirectory{}, -time.Second); err == nil {
		t.Error("negative timeout accepted")
	}
	l, err := NewCatalogLister(&fakeDirectory{}, 0)
	if err != nil || l.timeout != DefaultCatalogListTimeout {
		t.Errorf("NewCatalogLister(dir, 0) = %+v, %v; want the default timeout", l, err)
	}
}
