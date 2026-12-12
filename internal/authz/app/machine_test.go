package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

const (
	warehouseDomain = "dp.example.com"
	machineClient   = "etl-client"
	machineSecret   = "s3cret-Value-9"
	machineSub      = "service-account-etl"
)

// machineClock is a settable clock that goroutines may share.
type machineClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *machineClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *machineClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeVerifier accepts the clients in secrets with their secret, refuses
// every other credential, and answers err instead when it is set.
type fakeVerifier struct {
	mu      sync.Mutex
	secrets map[string]string
	err     error
	id      *MachineIdentity // returned instead of the client's own identity when set
	calls   int
}

func (f *fakeVerifier) Verify(_ context.Context, c domain.ClientCredentials) (MachineIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return MachineIdentity{}, f.err
	}
	if want, ok := f.secrets[c.ClientID]; !ok || want != c.Secret() {
		return MachineIdentity{}, fmt.Errorf("fake verifier: %w", ErrCredentialRefused)
	}
	if f.id != nil {
		return *f.id, nil
	}
	return MachineIdentity{ClientID: c.ClientID}, nil
}

func (f *fakeVerifier) setSecret(client, secret string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secrets[client] = secret
}

func (f *fakeVerifier) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeVerifier) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// fakeTokenSource mints realm-shaped machine tokens signed by the issuer
// key, counting its calls. err, when set, is returned instead; claims edits
// what it mints; block, when set, holds every Mint until it is closed or the
// mint's context ends; started receives one value per call, if set.
type fakeTokenSource struct {
	mu      sync.Mutex
	clock   *machineClock
	kid     string
	key     any
	alg     jose.SignatureAlgorithm // RS256 when empty
	issuer  string
	err     error
	claims  func(c map[string]any)
	block   chan struct{}
	started chan struct{}
	calls   int
	minted  []string
}

func (f *fakeTokenSource) Mint(ctx context.Context, id MachineIdentity) (string, error) {
	f.mu.Lock()
	f.calls++
	err, block, started := f.err, f.block, f.started
	f.mu.Unlock()
	if started != nil {
		started <- struct{}{}
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if err != nil {
		return "", err
	}
	raw, err := f.sign(id)
	f.mu.Lock()
	f.minted = append(f.minted, raw)
	f.mu.Unlock()
	return raw, err
}

func (f *fakeTokenSource) sign(id MachineIdentity) (string, error) {
	now := f.clock.now()
	c := map[string]any{
		"iss": f.issuer, "sub": machineSub, "aud": audience, "typ": "Bearer",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"azp": id.ClientID, "preferred_username": "service-account-" + id.ClientID, tokenclaims.ClaimMachine: true, "groups": []string{"analysts"},
		"allodium_roles": []string{string(tokenclaims.RoleComputeUser)},
	}
	f.mu.Lock()
	edit := f.claims
	f.mu.Unlock()
	if edit != nil {
		edit(c)
	}
	alg := f.alg
	if alg == "" {
		alg = jose.RS256
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: f.key, KeyID: f.kid}}, nil)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

func (f *fakeTokenSource) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeTokenSource) setClaims(edit func(c map[string]any)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims = edit
}

func (f *fakeTokenSource) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeTokenSource) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.minted[len(f.minted)-1]
}

// machineFixture is a checker with machine access enabled over the fakes.
type machineFixture struct {
	c        *Checker
	clock    *machineClock
	verifier *fakeVerifier
	tokens   *fakeTokenSource
	logs     *syncBuffer
}

// syncBuffer is a bytes.Buffer that goroutines may log to.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newMachineFixture(t *testing.T, edit ...func(*MachineAccess)) *machineFixture {
	t.Helper()
	f := &machineFixture{clock: &machineClock{t: now}, logs: &syncBuffer{}}
	f.verifier = &fakeVerifier{secrets: map[string]string{machineClient: machineSecret}}
	f.tokens = &fakeTokenSource{clock: f.clock, kid: kid, key: loadKeys().issuer, issuer: issuer}
	c, err := NewChecker(domain.Config{Issuer: issuer, Audience: audience, AllowedOrigin: origin},
		&fakeKeys{set: keySet()}, &fakeReplay{}, f.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	c.log = slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	m := MachineAccess{WarehouseDomain: warehouseDomain, Credentials: f.verifier, Tokens: f.tokens}
	for _, e := range edit {
		e(&m)
	}
	if err := c.EnableMachineAccess(m); err != nil {
		t.Fatal(err)
	}
	f.c = c
	return f
}

func basicAuth(client, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(client+":"+secret))
}

// machineRequest is the client's Basic request to the warehouse host.
func machineRequest(method, path string) domain.Request {
	return domain.Request{Method: method, Host: host, Path: path, Authorization: basicAuth(machineClient, machineSecret)}
}

func (f *machineFixture) check(t *testing.T, req domain.Request) domain.Decision {
	t.Helper()
	return f.c.Check(context.Background(), req)
}

func (f *machineFixture) submit(t *testing.T) domain.Decision {
	t.Helper()
	return f.check(t, machineRequest("POST", path))
}

func wantMachineAllowed(t *testing.T, d domain.Decision, token string) {
	t.Helper()
	if !d.Allow || d.Subject != machineSub {
		t.Fatalf("decision = %+v, want allow", d)
	}
	if d.SetHeaders["authorization"] != "Bearer "+token {
		t.Fatalf("authorization = %q, want the minted token as Bearer", d.SetHeaders["authorization"])
	}
}

func wantMachineDenied(t *testing.T, d domain.Decision, status int, cause domain.Reason) {
	t.Helper()
	reason := domain.ReasonMachineAccessDenied
	if status == 503 {
		reason = domain.ReasonMachineBackendUnavailable
	}
	if d.Allow || d.Status != status || d.Reason != reason || d.Cause != cause {
		t.Fatalf("decision = %+v, want deny %d %s cause %s", d, status, reason, cause)
	}
	if d.WWWAuthenticate != "" {
		t.Fatalf("a machine denial challenges: %q", d.WWWAuthenticate)
	}
}

func TestMachineAllowForwardsTheMintedToken(t *testing.T) {
	f := newMachineFixture(t)
	store := newFakeStore()
	sync, err := NewIdentitySync(store, 0, f.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.c.EnableIdentitySync(catalogHost, sync); err != nil {
		t.Fatal(err)
	}
	req := machineRequest("POST", path)
	req.Authorization = "basic " + req.Authorization[len("Basic "):]

	d := f.check(t, req)

	token := f.tokens.last()
	wantMachineAllowed(t, d, token)
	if d.SetHeaders["x-trino-extra-credential"] != "token="+token || d.SetHeaders["x-trino-trace-token"] != machineSub {
		t.Fatalf("set headers = %v", d.SetHeaders)
	}
	if !slices.Equal(d.RemoveHeaders, []string{"dpop", "x-trino-user", "x-trino-original-user"}) {
		t.Fatalf("RemoveHeaders = %v", d.RemoveHeaders)
	}
	for name, v := range d.SetHeaders {
		if strings.Contains(v, machineSecret) || strings.Contains(v, req.Authorization[len("basic "):]) {
			t.Fatalf("forwarded header %s carries the client's credential", name)
		}
	}
	if calls := store.takeCalls(); !slices.Contains(calls, "EnsurePrincipal "+machineSub) {
		t.Fatalf("the statement submission did not sync the principal: %v", calls)
	}

	// Following the statement's nextUri forwards without a sync.
	next := f.check(t, machineRequest("GET", "/v1/statement/queued/q1/s1/1"))
	wantMachineAllowed(t, next, token)
	if calls := store.takeCalls(); len(calls) != 0 {
		t.Fatalf("a nextUri GET synced the principal: %v", calls)
	}
}

// Every refusal answers the same 401, whatever refused it, and never asks
// a backend more than it needs to.
func TestMachineRefusalsAreUniform(t *testing.T) {
	type tc struct {
		name       string
		req        func(r *domain.Request)
		setup      func(f *machineFixture)
		cause      domain.Reason
		verifyCall bool
		mintCall   bool
	}
	cases := []tc{
		{name: "wrong secret", req: func(r *domain.Request) { r.Authorization = basicAuth(machineClient, "guess") },
			cause: domain.ReasonCredentialRefused, verifyCall: true},
		{name: "unknown client", req: func(r *domain.Request) { r.Authorization = basicAuth("nobody", machineSecret) },
			cause: domain.ReasonCredentialRefused, verifyCall: true},
		{name: "catalog host", req: func(r *domain.Request) { r.Host = catalogHost }, cause: domain.ReasonBasicHostNotWarehouse},
		{name: "workspace origin", req: func(r *domain.Request) { r.Origin = origin }, cause: domain.ReasonBasicOriginPresent},
		{name: "DPoP header", req: func(r *domain.Request) { r.DPoP = "x.y.z" }, cause: domain.ReasonBasicDPoPPresent},
		{name: "query list", req: func(r *domain.Request) { r.Method, r.Path = "GET", "/v1/query/q1" }, cause: domain.ReasonBasicPathNotAllowed},
		{name: "malformed", req: func(r *domain.Request) { r.Authorization = "Basic !!" }, cause: domain.ReasonBasicMalformed},
		{name: "issuer refuses the client", setup: func(f *machineFixture) { f.tokens.setErr(fmt.Errorf("HTTP 401: %w", ErrTokenRefused)) },
			cause: domain.ReasonTokenRefused, verifyCall: true, mintCall: true},
		{name: "minted token without the marker", setup: func(f *machineFixture) {
			f.tokens.setClaims(func(c map[string]any) { delete(c, tokenclaims.ClaimMachine) })
		}, cause: domain.ReasonMachineMarker, verifyCall: true, mintCall: true},
		{name: "minted token for the workspace admin", setup: func(f *machineFixture) {
			f.tokens.setClaims(func(c map[string]any) { c["allodium_roles"] = []string{string(tokenclaims.RoleWorkspaceAdmin)} })
		}, cause: domain.ReasonMachineRole, verifyCall: true, mintCall: true},
		{name: "minted token without a compute role", setup: func(f *machineFixture) {
			f.tokens.setClaims(func(c map[string]any) { delete(c, "allodium_roles") })
		}, cause: domain.ReasonComputeRoleRequired, verifyCall: true, mintCall: true},
		{name: "minted token for a catalog admin", setup: func(f *machineFixture) {
			f.tokens.setClaims(func(c map[string]any) { c["allodium_roles"] = []string{string(tokenclaims.RoleCatalogAdmin)} })
		}, cause: domain.ReasonMachineRole, verifyCall: true, mintCall: true},
		{name: "minted token from another issuer", setup: func(f *machineFixture) {
			f.tokens.setClaims(func(c map[string]any) { c["iss"] = "https://idp.example.com/realms/other" })
		}, cause: domain.ReasonTokenIssuer, verifyCall: true, mintCall: true},
	}
	var first *domain.Decision
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newMachineFixture(t)
			if c.setup != nil {
				c.setup(f)
			}
			req := machineRequest("POST", path)
			if c.req != nil {
				c.req(&req)
			}

			d := f.check(t, req)

			wantMachineDenied(t, d, 401, c.cause)
			if got := f.verifier.callCount() > 0; got != c.verifyCall {
				t.Fatalf("verifier asked = %v, want %v", got, c.verifyCall)
			}
			if got := f.tokens.callCount() > 0; got != c.mintCall {
				t.Fatalf("token source asked = %v, want %v", got, c.mintCall)
			}
			d.Cause = ""
			if first == nil {
				first = &d
			} else if !reflect.DeepEqual(d, *first) {
				t.Fatalf("decision = %+v, differs from %+v", d, *first)
			}
		})
	}
}

// A machine client is held to the compute role a browser user is: its
// minted token must name compute:user or compute:manager, or the request is
// refused with the machine path's one 401 and the role check as its cause,
// before the principal is synced into the catalog.
func TestMachineNeedsAComputeRole(t *testing.T) {
	for _, tc := range []struct {
		name    string
		roles   []string
		allowed bool
	}{
		{name: "compute:user", roles: []string{string(tokenclaims.RoleComputeUser)}, allowed: true},
		{name: "compute:manager", roles: []string{string(tokenclaims.RoleComputeManager)}, allowed: true},
		{name: "no role claim"},
		{name: "compute:monitor", roles: []string{string(tokenclaims.RoleComputeMonitor)}},
		{name: "another role", roles: []string{"workspace:viewer"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMachineFixture(t)
			store := newFakeStore()
			sync, err := NewIdentitySync(store, 0, f.clock.now)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.c.EnableIdentitySync(catalogHost, sync); err != nil {
				t.Fatal(err)
			}
			f.tokens.setClaims(func(c map[string]any) {
				delete(c, "allodium_roles")
				if tc.roles != nil {
					c["allodium_roles"] = tc.roles
				}
			})

			d := f.submit(t)

			synced := len(store.takeCalls()) > 0
			if tc.allowed {
				wantMachineAllowed(t, d, f.tokens.last())
				return
			}
			wantMachineDenied(t, d, 401, domain.ReasonComputeRoleRequired)
			if synced {
				t.Fatal("a machine request refused for its role synced the catalog identity")
			}
		})
	}
}

// A minted token that fails the policy is logged and never cached, and does
// not count as an issuer outage.
func TestMachinePolicyFailureIsNotCached(t *testing.T) {
	f := newMachineFixture(t)
	f.tokens.setClaims(func(c map[string]any) { c["azp"] = "other-client" })
	for range mintBreakerThreshold + 1 {
		wantMachineDenied(t, f.submit(t), 401, domain.ReasonMachineAZP)
	}
	if f.tokens.callCount() != mintBreakerThreshold+1 {
		t.Fatalf("Mint calls = %d, want one per request", f.tokens.callCount())
	}
	if !strings.Contains(f.logs.String(), "level=ERROR") || !strings.Contains(f.logs.String(), "cause=machine_azp") {
		t.Fatalf("the policy failure is not logged: %s", f.logs.String())
	}
	f.tokens.setClaims(nil)
	wantMachineAllowed(t, f.submit(t), f.tokens.last())
}

func TestMachineShortLivedTokenIsServedWithAWarning(t *testing.T) {
	f := newMachineFixture(t)
	f.tokens.setClaims(func(c map[string]any) { c["exp"] = now.Add(10 * time.Minute).Unix() })
	wantMachineAllowed(t, f.submit(t), f.tokens.last())
	if !strings.Contains(f.logs.String(), "level=WARN") || !strings.Contains(f.logs.String(), "expires sooner") {
		t.Fatalf("no warning: %s", f.logs.String())
	}
}

// A minted token under a kid the key set lacks gets the browser path's
// one-shot refresh.
func TestMachineTokenRefreshesKeysForUnknownKid(t *testing.T) {
	keys := &fakeRefresher{fakeKeys: fakeKeys{set: keySet()}, refreshed: withRotatedKey()}
	f := newMachineFixture(t, func(m *MachineAccess) { m.Keys = keys })
	f.tokens.kid = rotatedKID
	wantMachineAllowed(t, f.submit(t), f.tokens.last())
	if keys.refreshes != 1 {
		t.Fatalf("refreshes = %d, want 1", keys.refreshes)
	}
}

// The machine tokens may come from an issuer of their own, with its own keys.
func TestMachineAccessWithItsOwnIssuer(t *testing.T) {
	const dpIssuer = "https://dp.example.com/issuer"
	other := p256()
	keys := &fakeKeys{set: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &other.PublicKey, KeyID: "dp-1", Algorithm: "ES256"}}}}
	f := newMachineFixture(t, func(m *MachineAccess) { m.Issuer, m.Keys = dpIssuer, keys })
	f.tokens.issuer, f.tokens.kid, f.tokens.key, f.tokens.alg = dpIssuer, "dp-1", other, jose.ES256
	wantMachineAllowed(t, f.submit(t), f.tokens.last())

	// A token of the browser issuer is not one of the machine issuer's.
	g := newMachineFixture(t, func(m *MachineAccess) { m.Issuer, m.Keys = dpIssuer, keys })
	g.tokens.kid, g.tokens.key, g.tokens.alg = "dp-1", other, jose.ES256
	wantMachineDenied(t, g.submit(t), 401, domain.ReasonTokenIssuer)
}

func TestMachineBackendOutages(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, f *machineFixture)
		cause domain.Reason
	}{
		{name: "verifier down", setup: func(_ *testing.T, f *machineFixture) { f.verifier.setErr(errors.New("store: timeout")) },
			cause: domain.ReasonMachineBackendUnavailable},
		{name: "verifier names no client", setup: func(_ *testing.T, f *machineFixture) { f.verifier.id = &MachineIdentity{} },
			cause: domain.ReasonMachineBackendUnavailable},
		{name: "issuer down with nothing cached", setup: func(_ *testing.T, f *machineFixture) { f.tokens.setErr(errors.New("HTTP 502")) },
			cause: domain.ReasonMachineBackendUnavailable},
		{name: "issuer key set down", setup: func(_ *testing.T, f *machineFixture) {
			f.c.machine.keys = &fakeKeys{err: errors.New("jwks: refused")}
		}, cause: domain.ReasonKeySourceUnavailable},
		{name: "identity sync down", setup: func(t *testing.T, f *machineFixture) {
			store := newFakeStore()
			store.errs["EnsurePrincipal"] = errors.New("polaris: 500")
			s, err := NewIdentitySync(store, 0, f.clock.now)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.c.EnableIdentitySync(catalogHost, s); err != nil {
				t.Fatal(err)
			}
		}, cause: domain.ReasonIdentitySyncUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMachineFixture(t)
			tc.setup(t, f)
			d := f.submit(t)
			wantMachineDenied(t, d, 503, tc.cause)
			if d.Body != "service unavailable\n" {
				t.Fatalf("body = %q", d.Body)
			}
		})
	}
}

// With machine access on, a Bearer token is still refused as the browser
// path refuses it, whether it is a browser's token or a minted one.
func TestMachineAccessStillRefusesBearer(t *testing.T) {
	f := newMachineFixture(t)
	browser := scenario{req: func(r *domain.Request) {
		r.Authorization = "Bearer " + r.Authorization[len("DPoP "):]
	}}.build(t)
	wantMachineAllowed(t, f.submit(t), f.tokens.last())
	minted := domain.Request{Method: "POST", Host: host, Path: path, Authorization: "Bearer " + f.tokens.last()}

	for name, req := range map[string]domain.Request{"browser token": browser, "minted token": minted} {
		d := f.check(t, req)
		want := domain.DenyError(domain.NewError(domain.ReasonBadAuthScheme, ""), f.c.cfg)
		if !reflect.DeepEqual(d, want) {
			t.Errorf("%s as Bearer: decision = %+v, want %+v", name, d, want)
		}
	}
}

// Without EnableMachineAccess a Basic request is refused as it always was.
func TestBasicWithoutMachineAccess(t *testing.T) {
	c := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{})
	d := c.Check(context.Background(), machineRequest("POST", path))
	want := domain.Deny(domain.ReasonBadAuthScheme, c.cfg)
	if !reflect.DeepEqual(d, want) || d.WWWAuthenticate == "" {
		t.Fatalf("decision = %+v, want %+v", d, want)
	}
	c.RevokeMachineClient(machineClient) // a no-op without machine access
}

func TestEnableMachineAccessRefusesBadConfig(t *testing.T) {
	v, s := &fakeVerifier{}, &fakeTokenSource{}
	cases := map[string]MachineAccess{
		"no domain":       {Credentials: v, Tokens: s},
		"upper case":      {WarehouseDomain: "DP.example.com", Credentials: v, Tokens: s},
		"with a port":     {WarehouseDomain: "dp.example.com:443", Credentials: v, Tokens: s},
		"empty label":     {WarehouseDomain: "dp..example.com", Credentials: v, Tokens: s},
		"regex in it":     {WarehouseDomain: "dp.example.com|evil.com", Credentials: v, Tokens: s},
		"no verifier":     {WarehouseDomain: warehouseDomain, Tokens: s},
		"no token source": {WarehouseDomain: warehouseDomain, Credentials: v},
	}
	for name, m := range cases {
		c := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{})
		if err := c.EnableMachineAccess(m); err == nil || c.machine != nil {
			t.Errorf("%s: EnableMachineAccess = %v, machine = %v, want refused", name, err, c.machine)
		}
	}
}

// Nothing the machine path logs carries the secret, a token or a cache key.
func TestMachineLogsCarryNoCredential(t *testing.T) {
	f := newMachineFixture(t)
	f.tokens.setClaims(func(c map[string]any) { c["exp"] = now.Add(10 * time.Minute).Unix() })
	f.submit(t)
	token := f.tokens.last()
	f.clock.advance(6 * time.Minute)
	f.tokens.setErr(errors.New("HTTP 503"))
	f.submit(t)
	f.verifier.setErr(errors.New("store: timeout"))
	f.submit(t)
	f.verifier.setErr(nil)
	f.tokens.setErr(fmt.Errorf("HTTP 401: %w", ErrTokenRefused))
	f.clock.advance(time.Minute)
	f.submit(t)

	logs := f.logs.String()
	key := domain.MachineCacheKey(f.c.machine.hmacKey, domain.NewClientCredentials(machineClient, machineSecret))
	for name, secret := range map[string]string{"secret": machineSecret, "token": token, "cache key": key,
		"basic value": basicAuth(machineClient, machineSecret)[len("Basic "):]} {
		if strings.Contains(logs, secret) {
			t.Errorf("the logs carry the %s: %s", name, logs)
		}
	}
	for _, want := range []string{"mint failed", "serving a cached machine token", "err=\"store: timeout\"", "refused a machine client"} {
		if !strings.Contains(logs, want) {
			t.Errorf("the logs lack %q: %s", want, logs)
		}
	}
}

func TestMachineWarmCacheFailsClosedWith503AndRetryAfterWhenIssuerUnreachable(t *testing.T) {
	const validClient = "svc-dbt"
	f := newMachineFixture(t)
	f.verifier.secrets[validClient] = machineSecret
	req := domain.Request{Method: "POST", Host: host, Path: path, Authorization: basicAuth(validClient, machineSecret)}

	first := f.check(t, req)
	wantMachineAllowed(t, first, f.tokens.last())

	f.verifier.setErr(errors.New("dial tcp: connection refused"))
	outage := f.check(t, req)
	wantMachineDenied(t, outage, 503, domain.ReasonMachineBackendUnavailable)
	if outage.ResponseHeaders["retry-after"] != "1" {
		t.Fatalf("Retry-After = %q, want 1", outage.ResponseHeaders["retry-after"])
	}

	f.verifier.setErr(ErrCredentialRefused)
	refused := f.check(t, req)
	wantMachineDenied(t, refused, 401, domain.ReasonCredentialRefused)

	var prom bytes.Buffer
	f.c.WriteMetrics(&prom)
	out := prom.String()
	for _, want := range []string{
		`gateway_machine_verify_total{outcome="ok"} 1`,
		`gateway_machine_verify_total{outcome="refused"} 1`,
		`gateway_machine_verify_total{outcome="unavailable"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q in:\n%s", want, out)
		}
	}

	logs := f.logs.String()
	if strings.Contains(logs, machineSecret) {
		t.Fatalf("logs leaked machine secret: %s", logs)
	}
	for _, want := range []string{
		"client_id=" + validClient,
		"reason=" + string(domain.ReasonMachineBackendUnavailable),
		"reason=" + string(domain.ReasonCredentialRefused),
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %q in:\n%s", want, logs)
		}
	}
}

func TestMachineLogsRedactInvalidClientIDOnSwappedCredentials(t *testing.T) {
	f := newMachineFixture(t)
	swappedSecret := "alm_svc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA123456"
	swappedReq := domain.Request{
		Method:        "POST",
		Host:          host,
		Path:          path,
		Authorization: basicAuth(swappedSecret, "svc-dbt"),
	}

	f.verifier.setErr(ErrCredentialRefused)
	refused := f.check(t, swappedReq)
	wantMachineDenied(t, refused, 401, domain.ReasonCredentialRefused)

	f.verifier.setErr(errors.New("dial tcp: connection refused"))
	outage := f.check(t, swappedReq)
	wantMachineDenied(t, outage, 503, domain.ReasonMachineBackendUnavailable)

	logs := f.logs.String()
	if strings.Contains(logs, swappedSecret) || strings.Contains(logs, "alm_svc_") {
		t.Fatalf("logs leaked secret placed in Basic username: %s", logs)
	}
	if !strings.Contains(logs, "client_id=<invalid>") {
		t.Fatalf("logs missing redacted client_id=<invalid>: %s", logs)
	}
}
