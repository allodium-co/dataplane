package run

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/authz/activityapi"
	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/authz/machine"
	"github.com/allodium-co/dataplane/internal/authz/specwatch"
)

var (
	_ app.CredentialVerifier    = (*machine.Accounts)(nil)
	_ app.TokenSource           = (*machine.KeycloakTokens)(nil)
	_ activityapi.MachineStatus = machineAccess{}
)

// machineTokenTimeout is only a backstop on one token request to the IdP:
// the checker calls the token source with a context that ends within the
// ext_authz timeout, which is far shorter.
const machineTokenTimeout = 10 * time.Second

// machineTarget is satisfied by *app.Checker.
type machineTarget interface {
	EnableMachineAccess(m app.MachineAccess) error
	RevokeMachineClient(clientID string)
}

// machineAccess is the machine path's key, the service accounts the
// checker verifies Basic credentials against, and the watch that keeps
// them current. All are nil when the machine path is off.
type machineAccess struct {
	key      *machine.SigningKey
	accounts *machine.Accounts
	watcher  *specwatch.Watcher
	log      *slog.Logger
}

// enableMachineAccess makes target take machine clients' Basic credentials
// on warehouse hosts when cfg enables it: credentials are checked against
// the ClusterSpec's service accounts, and requests are forwarded with
// tokens minted at the IdP by a client assertion signed with the key. The
// tokens come from the realm that signs browser tokens, so they are
// verified with the checker's own issuer and keys. An unusable key file
// stops the gateway from starting. Nothing here dials the IdP or the
// Kubernetes API: until the watch has read the service accounts, every
// Basic request is answered as undecidable, never accepted.
func enableMachineAccess(cfg Config, target machineTarget, readFile func(string) ([]byte, error)) (machineAccess, error) {
	if !cfg.Machine.Enabled() {
		slog.Info("authz: machine access is off; Basic credentials are refused")
		return machineAccess{}, nil
	}
	key, err := machine.LoadSigningKey(cfg.Machine.KeyFile)
	if err != nil {
		return machineAccess{}, wrap("AUTHZ_MACHINE_KEY_FILE", err)
	}
	tokens, err := newMachineTokens(cfg, key, readFile)
	if err != nil {
		return machineAccess{}, err
	}
	accounts := machine.NewAccounts(target.RevokeMachineClient, nil)
	if err := target.EnableMachineAccess(app.MachineAccess{
		WarehouseDomain: cfg.Machine.WarehouseDomain, Credentials: accounts, Tokens: tokens,
	}); err != nil {
		return machineAccess{}, wrap("AUTHZ_MACHINE_WAREHOUSE_DOMAIN", err)
	}
	watcher, err := specwatch.New(specwatch.Config{
		APIServer: cfg.Machine.APIServer, CAFile: cfg.Machine.APICAFile, TokenFile: cfg.Machine.APITokenFile,
		Namespace: cfg.Machine.ClusterSpecNamespace, Name: cfg.Machine.ClusterSpecName, Logger: slog.Default(),
	})
	if err != nil {
		return machineAccess{}, fmt.Errorf("machine access: %w", err)
	}
	slog.Info("authz: machine access enabled; Basic credentials are taken on warehouse hosts",
		"kid", key.KeyID(), "warehouse_domain", cfg.Machine.WarehouseDomain)
	return machineAccess{key: key, accounts: accounts, watcher: watcher, log: slog.Default()}, nil
}

// newMachineTokens builds the token source, which signs its client
// assertions with key and follows no redirect, on machineIdPClient.
func newMachineTokens(cfg Config, key *machine.SigningKey, readFile func(string) ([]byte, error)) (*machine.KeycloakTokens, error) {
	client, err := machineIdPClient(cfg.JWKSCAFile, readFile)
	if err != nil {
		return nil, err
	}
	tokens, err := machine.NewKeycloakTokens(machine.KeycloakConfig{
		TokenEndpoint: cfg.Machine.TokenEndpoint, Key: key, HTTPClient: client,
	})
	return tokens, wrap("AUTHZ_MACHINE_TOKEN_ENDPOINT", err)
}

// machineIdPClient is the token source's HTTP client. It trusts the CA
// bundle at caFile beside the system roots when one is set, the token
// endpoint being on the same IdP as the jwks_uri, and uses no proxy from
// the environment, which would see every client assertion.
func machineIdPClient(caFile string, readFile func(string) ([]byte, error)) (*http.Client, error) {
	caPEM, err := readCA(caFile, readFile)
	if err != nil {
		return nil, err
	}
	client, err := jwks.NewHTTPClient(caPEM)
	if err != nil {
		return nil, wrap("AUTHZ_JWKS_CA_FILE", err)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil, errors.New("machine access: the IdP client has no HTTP transport to keep off the environment's proxy")
	}
	transport.Proxy = nil
	client.Timeout = machineTokenTimeout
	return client, nil
}

// start runs the watch until ctx is done or stop is called; stop returns
// once it has. Without the machine path there is nothing to run.
func (m machineAccess) start(ctx context.Context) (stop func()) {
	if m.watcher == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.watcher.Run(ctx, m.apply, m.accounts.Confirm)
	}()
	return func() {
		cancel()
		<-done
	}
}

// apply makes the service accounts desired state holds the ones Basic
// credentials are checked against. An account that is malformed, or whose
// client ID is repeated, is left out, and so refused, and logged: the
// index's error names each such account by its position and client ID and
// gives the reason, never a hash or a salt.
func (m machineAccess) apply(accounts []clusterspec.ServiceAccountSpec) {
	index, err := clusterspec.IndexServiceAccounts(accounts)
	if err != nil {
		m.log.Warn("authz: service accounts in desired state are left out and refused",
			"left_out", len(accounts)-len(index), "err", err)
	}
	m.accounts.Apply(index)
}

// MachineStatus is the agent's view of the machine path: the public key
// set and each service account's last use, or no keys and no accounts
// while the machine path is off.
func (m machineAccess) MachineStatus() (*clusterspec.JWKS, []clusterspec.ServiceAccountStatus) {
	if m.key == nil {
		return nil, nil
	}
	keys := m.key.JWKS()
	return &keys, m.accounts.LastUsed()
}
