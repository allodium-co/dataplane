package run

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/machine"
)

var (
	_ app.CredentialVerifier = (*machine.IssuerTokens)(nil)
	_ app.TokenSource        = (*machine.IssuerTokens)(nil)
)

const machineTokenTimeout = 10 * time.Second

type machineTarget interface {
	EnableMachineAccess(m app.MachineAccess) error
}

func enableMachineAccess(cfg Config, target machineTarget, readFile func(string) ([]byte, error)) error {
	if !cfg.Machine.Enabled() {
		slog.Info("authz: machine access is off; Basic credentials are refused")
		return nil
	}
	tokens, err := newMachineTokens(cfg, readFile)
	if err != nil {
		return err
	}
	if err := target.EnableMachineAccess(app.MachineAccess{
		WarehouseDomain: cfg.Machine.WarehouseDomain,
		Credentials:     tokens,
		Tokens:          tokens,
	}); err != nil {
		return wrap("AUTHZ_MACHINE_WAREHOUSE_DOMAIN", err)
	}
	slog.Info("authz: machine access enabled; Basic credentials are taken on warehouse hosts",
		"warehouse_domain", cfg.Machine.WarehouseDomain)
	return nil
}

func newMachineTokens(cfg Config, readFile func(string) ([]byte, error)) (*machine.IssuerTokens, error) {
	client, err := machineIssuerClient(cfg.JWKSCAFile, readFile)
	if err != nil {
		return nil, err
	}
	tokens, err := machine.NewIssuerTokens(machine.IssuerConfig{
		TokenEndpoint: cfg.Machine.TokenEndpoint,
		TokenFile:     cfg.Machine.SATokenFile,
		HTTPClient:    client,
	})
	return tokens, wrap("AUTHZ_MACHINE_TOKEN_ENDPOINT", err)
}

func machineIssuerClient(caFile string, readFile func(string) ([]byte, error)) (*http.Client, error) {
	caPEM, err := readCA(caFile, readFile)
	if err != nil {
		return nil, err
	}
	client, err := newJWKSHTTPClient(caPEM)
	if err != nil {
		return nil, wrap("AUTHZ_JWKS_CA_FILE", err)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil, errors.New("machine access: the issuer client has no HTTP transport to keep off the environment's proxy")
	}
	transport.Proxy = nil
	client.Timeout = machineTokenTimeout
	return client, nil
}
