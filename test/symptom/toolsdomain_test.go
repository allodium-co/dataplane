package symptom

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"
	"golang.org/x/net/publicsuffix"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/k8stest"
)

const (
	acmeDataplaneDomain = "lakehouse.acme.com"
	acmeToolsDomain     = "acme-tools.com"
	acmeIssuerURL       = "https://login." + acmeDataplaneDomain
	acmeWorkspaceOrigin = "https://acme.app.allodium.io"
	toolsDomainSession  = "t7dq3ucoi4mxvwcbbq7rsgfz3e"
	toolsDomainWH       = "toolsdomwh1"
	toolsDomainImage    = "mirror.example.com/marimo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	httptestCertName    = "example.com"
)

func TestNotebookHostsAreServedOnTheToolsDomainNotTheSignInDomain(t *testing.T) {
	for _, tc := range []struct {
		name        string
		toolsDomain string
		toolHosts   string
	}{
		{name: "with a tools domain", toolsDomain: acmeToolsDomain, toolHosts: acmeToolsDomain},
		{name: "control: without a tools domain, tools beside sign-in", toolsDomain: "", toolHosts: acmeDataplaneDomain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := startToolsDomainAgent(t, tc.toolsDomain)

			want := []string{
				"*",
				"catalog." + acmeDataplaneDomain,
				"k-" + toolsDomainSession + "." + tc.toolHosts,
				"t-" + toolsDomainSession + "." + tc.toolHosts,
				"tools-callback." + tc.toolHosts,
				"wh-" + toolsDomainWH + "." + acmeDataplaneDomain,
			}
			if !slices.Equal(got.hosts, want) {
				t.Errorf("the gateway serves hosts\n %q\nwant\n %q", got.hosts, want)
			}

			origin := "https://t-" + toolsDomainSession + "." + tc.toolHosts
			if wantArgs := []string{"--allow-origins", origin}; !slices.Equal(got.toolArgs, wantArgs) {
				t.Errorf("the tool runs with args %q, want %q", got.toolArgs, wantArgs)
			}
			for name, want := range map[string]string{
				"ALLODIUM_TOOL_ORIGIN":         origin,
				"ALLODIUM_KERNEL_REDIRECT_URI": "https://tools-callback." + tc.toolHosts + "/" + toolsDomainSession,
				"ALLODIUM_GATEWAY_DOMAIN":      acmeDataplaneDomain,
			} {
				if v := got.identityEnv[name]; v != want {
					t.Errorf("identity container %s = %q, want %q", name, v, want)
				}
			}
			if v := got.toolEnv["ALLODIUM_GATEWAY_DOMAIN"]; v != acmeDataplaneDomain {
				t.Errorf("the kernel's ALLODIUM_GATEWAY_DOMAIN = %q, want %q, where its warehouses are", v, acmeDataplaneDomain)
			}
		})
	}
}

func TestAToolPageCannotTossACookieOntoTheSignInHostOrPostToIt(t *testing.T) {
	for _, tc := range []struct {
		name        string
		toolsDomain string
		wantTossed  bool
	}{
		{name: "with a tools domain", toolsDomain: acmeToolsDomain, wantTossed: false},
		{name: "control: without a tools domain the cookie is tossed", toolsDomain: "", wantTossed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			toolOrigin := startToolsDomainAgent(t, tc.toolsDomain).identityEnv["ALLODIUM_TOOL_ORIGIN"]
			if toolOrigin == "" {
				t.Fatal("the tool pod names no ALLODIUM_TOOL_ORIGIN")
			}
			site := newTossSite(t, toolOrigin)

			site.visit(t, toolOrigin+"/")
			site.visit(t, acmeIssuerURL+issuer.PathDiscovery)

			if tossed := site.issuerSawCookie("tossed"); tossed != tc.wantTossed {
				t.Errorf("the sign-in host received the tool page's cookie: %t, want %t (tool origin %s)", tossed, tc.wantTossed, toolOrigin)
			}
		})
	}

	t.Run("a preflight for the token endpoint from the tool origin gets no CORS grant", func(t *testing.T) {
		toolOrigin := startToolsDomainAgent(t, acmeToolsDomain).identityEnv["ALLODIUM_TOOL_ORIGIN"]
		site := newTossSite(t, toolOrigin)
		for _, tc := range []struct {
			origin, wantAllowed string
		}{
			{origin: toolOrigin, wantAllowed: ""},
			{origin: acmeWorkspaceOrigin, wantAllowed: acmeWorkspaceOrigin},
		} {
			if got := site.preflightToken(t, tc.origin); got != tc.wantAllowed {
				t.Errorf("preflight POST %s from %s: Access-Control-Allow-Origin %q, want %q", issuer.PathToken, tc.origin, got, tc.wantAllowed)
			}
		}
	})
}

type toolsDomainRender struct {
	hosts       []string
	toolArgs    []string
	toolEnv     map[string]string
	identityEnv map[string]string
}

func startToolsDomainAgent(t *testing.T, toolsDomain string) toolsDomainRender {
	t.Helper()
	store, ns := newSpecStore(t)
	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)
	spec := &clusterspec.ClusterSpec{
		Warehouses: []clusterspec.WarehouseSpec{{
			ID: toolsDomainWH, Name: "analytics", Profile: "small", HeapSizeGb: 1, WorkerMode: "none",
		}},
		ToolSessions: []clusterspec.ToolSessionSpec{{
			ID: toolsDomainSession, OwnerSub: "user-7", Tool: "marimo", Size: "small",
			DesiredPhase: clusterspec.PhaseRunning,
		}},
	}
	if err := store.ApplySpec(ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	routes := &publishedRoutes{}
	exec := executor.NewWithClient(toolsDomainExecutorConfig(ns, toolsDomain), k8s, routes)
	runReconciler(t, app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, store, exec, exec))

	hosts := routes.waitForHosts(ctx, t, "t-"+toolsDomainSession+".", "wh-"+toolsDomainWH+".")
	var pod toolsDomainPod
	decodeInto(t, waitForObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/pods/"+domain.ToolSessionName(toolsDomainSession)), &pod)
	tool, identity := pod.container("tool"), pod.container(domain.ToolIdentityContainerName)
	return toolsDomainRender{hosts: hosts, toolArgs: tool.Args, toolEnv: tool.env(), identityEnv: identity.env()}
}

func toolsDomainExecutorConfig(ns, toolsDomain string) executor.Config {
	return executor.Config{
		Namespace:                  ns,
		TrinoImage:                 "mirror.example.com/trino:test",
		CatalogName:                "lakehouse",
		IcebergRestURL:             "http://polaris:8181/api/catalog",
		S3CredentialsSecret:        executor.S3CredentialsSecret{Name: "object-store-credentials"},
		CatalogCredentialsSecret:   executor.CatalogCredentialsSecret{Name: "polaris-catalog-credentials"},
		WarehouseVendedCredentials: true,
		GatewayDomain:              acmeDataplaneDomain,
		ToolsDomain:                toolsDomain,
		GatewayWorkspaceOrigin:     acmeWorkspaceOrigin,
		WorkspaceID:                "ws-1",
		TrinoJWTIssuer:             "https://idp.example.com/realms/acme",
		TrinoJWTAudience:           "allodium-data-plane",
		TrinoJWTJWKSURI:            "https://idp.example.com/realms/acme/protocol/openid-connect/certs",
		TrinoInternalSecret:        executor.TrinoInternalSecret{Name: "agent-trino-internal"},
		ToolCatalog: domain.ToolCatalog{
			Kernel: domain.ToolKernel{TokenURL: "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token"},
			Catalog: map[string]domain.ToolEntry{"marimo": {
				Image: toolsDomainImage, Port: 2718, HealthPath: "/health", OriginFlag: "--allow-origins",
				WorkDir: "/home/tool/work", RunAsUser: 1000, Storage: "1Gi",
				Sizes: map[string]domain.ToolSize{"small": {}},
				Identity: &domain.ToolIdentity{
					Command: []string{"identity"}, Port: 8091, SignerPort: 8092, ActivityPort: 8093, RunAsUser: 1001,
				},
			}},
		},
	}
}

type publishedRoutes struct {
	mu  sync.Mutex
	rds []byte
}

func (p *publishedRoutes) Publish(_ context.Context, rds, _ []byte, _ []string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rds = bytes.Clone(rds)
	return nil
}

func (p *publishedRoutes) Routed([]string, string) bool { return true }

func (p *publishedRoutes) hosts(t *testing.T) []string {
	t.Helper()
	p.mu.Lock()
	rds := p.rds
	p.mu.Unlock()
	if rds == nil {
		return nil
	}
	var doc struct {
		Resources []struct {
			VirtualHosts []struct {
				Domains []string `json:"domains"`
			} `json:"virtual_hosts"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(rds, &doc); err != nil {
		t.Fatalf("published RDS is not JSON: %v", err)
	}
	var hosts []string
	for _, rc := range doc.Resources {
		for _, vh := range rc.VirtualHosts {
			hosts = append(hosts, vh.Domains...)
		}
	}
	slices.Sort(hosts)
	return hosts
}

func (p *publishedRoutes) waitForHosts(ctx context.Context, t *testing.T, prefixes ...string) []string {
	t.Helper()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		hosts := p.hosts(t)
		if hasHostPrefixes(hosts, prefixes) {
			return hosts
		}
		select {
		case <-ctx.Done():
			t.Fatalf("the gateway never got hosts starting with %q; last published %q", prefixes, hosts)
		case <-tick.C:
		}
	}
}

func hasHostPrefixes(hosts, prefixes []string) bool {
	for _, prefix := range prefixes {
		if !slices.ContainsFunc(hosts, func(h string) bool { return strings.HasPrefix(h, prefix) }) {
			return false
		}
	}
	return true
}

type toolsDomainContainer struct {
	Name string   `json:"name"`
	Args []string `json:"args"`
	Env  []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"env"`
}

func (c toolsDomainContainer) env() map[string]string {
	env := make(map[string]string, len(c.Env))
	for _, e := range c.Env {
		env[e.Name] = e.Value
	}
	return env
}

type toolsDomainPod struct {
	Spec struct {
		Containers []toolsDomainContainer `json:"containers"`
	} `json:"spec"`
}

func (p toolsDomainPod) container(name string) toolsDomainContainer {
	for _, c := range p.Spec.Containers {
		if c.Name == name {
			return c
		}
	}
	return toolsDomainContainer{}
}

type tossSite struct {
	browser *http.Client
	mu      sync.Mutex
	seen    []*http.Cookie
}

func newTossSite(t *testing.T, toolOrigin string) *tossSite {
	t.Helper()
	site := &tossSite{}
	issuerHandler := issuer.NewPublicHandler(issuer.PublicConfig{IssuerURL: acmeIssuerURL, WorkspaceOrigin: acmeWorkspaceOrigin})
	toolHost := strings.TrimPrefix(toolOrigin, "https://")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == toolHost {
			w.Header().Add("Set-Cookie", "tossed=1; Domain="+acmeDataplaneDomain+"; Path=/; Secure")
			w.WriteHeader(http.StatusOK)
			return
		}
		site.mu.Lock()
		site.seen = append(site.seen, r.Cookies()...)
		site.mu.Unlock()
		issuerHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	transport := srv.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = httptestCertName
	addr := srv.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	site.browser = &http.Client{Transport: transport, Jar: jar}
	return site
}

func (s *tossSite) visit(t *testing.T, url string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("request %s: %v", url, err)
	}
	resp, err := s.browser.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d, want 200", url, resp.StatusCode)
	}
}

func (s *tossSite) issuerSawCookie(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.seen, func(c *http.Cookie) bool { return c.Name == name })
}

func (s *tossSite) preflightToken(t *testing.T, origin string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodOptions, acmeIssuerURL+issuer.PathToken, nil)
	if err != nil {
		t.Fatalf("preflight request: %v", err)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	req.Header.Set("Access-Control-Request-Headers", "content-type, dpop")
	resp, err := s.browser.Do(req)
	if err != nil {
		t.Fatalf("preflight from %s: %v", origin, err)
	}
	_ = resp.Body.Close()
	return resp.Header.Get("Access-Control-Allow-Origin")
}
