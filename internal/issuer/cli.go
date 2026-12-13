package issuer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

const adminClientTimeout = 10 * time.Second

func RunCLI(ctx context.Context, args []string, getenv func(string) string) int {
	return RunCLIWithIO(ctx, args, getenv, os.Stdout, os.Stderr)
}

var initSubcommands = map[string]func(context.Context, []string, func(string) string) int{
	"init-service-accounts": InitServiceAccountsMain,
	"init-signing-key":      InitSigningKeyMain,
	"init-jwks-tls":         InitJWKSTLSMain,
	"init-valkey-secrets":   InitValkeySecretsMain,
}

func RunCLIWithIO(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		slog.SetDefault(slog.New(slog.NewJSONHandler(stdout, nil)))
		return Main(ctx, getenv)
	}
	if fn, ok := initSubcommands[args[0]]; ok {
		slog.SetDefault(slog.New(slog.NewJSONHandler(stdout, nil)))
		return fn(ctx, args[1:], getenv)
	}
	switch args[0] {
	case "rotate-key":
		return RunRotateKeyCLI(ctx, args[1:], getenv, stdout, stderr)
	case "break-glass":
		return runBreakGlassSubcommand(ctx, args[1:], getenv, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "issuer: unknown command %q (usage: issuer [init-service-accounts | init-signing-key | init-jwks-tls | init-valkey-secrets | rotate-key <status|publish|switch|retire|advance|run> | break-glass --operator <name> --reason <text>])\n", args[0])
		return 2
	}
}

func runBreakGlassSubcommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("break-glass", flag.ContinueOnError)
	fs.SetOutput(stderr)
	operator := fs.String("operator", "", "operator name for the break-glass audit record")
	reason := fs.String("reason", "", "reason for invoking break-glass recovery")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "issuer break-glass: unexpected positional arguments")
		return 2
	}
	adminAddr := envOrDefault(getenv, "ISSUER_ADMIN_ADDR", defaultAdminAddr)
	if !isLoopbackListenAddr(adminAddr) {
		_, _ = fmt.Fprintf(stderr, "issuer break-glass: ISSUER_ADMIN_ADDR %q must be a loopback address\n", adminAddr)
		return 2
	}
	resp, err := RequestBreakGlassLink(ctx, adminAddr, *operator, *reason)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "issuer break-glass: %v\n", err)
		return 1
	}
	writeBreakGlassOutput(stdout, resp)
	return 0
}

func RequestBreakGlassLink(ctx context.Context, adminAddr, operator, reason string) (BreakGlassMintResponse, error) {
	op, err := validateBreakGlassField("operator", operator)
	if err != nil {
		return BreakGlassMintResponse{}, err
	}
	rsn, err := validateBreakGlassField("reason", reason)
	if err != nil {
		return BreakGlassMintResponse{}, err
	}
	payload, err := json.Marshal(BreakGlassMintRequest{Operator: op, Reason: rsn})
	if err != nil {
		return BreakGlassMintResponse{}, err
	}
	endpoint := "http://" + adminAddr + PathInternalBreakGlass
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return BreakGlassMintResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: adminClientTimeout}
	httpResp, err := client.Do(req)
	if err != nil {
		return BreakGlassMintResponse{}, fmt.Errorf("contact local issuer admin listener: %w", err)
	}
	defer func() { _ = httpResp.Body.Close() }()
	return decodeBreakGlassAdminResponse(httpResp)
}

func decodeBreakGlassAdminResponse(httpResp *http.Response) (BreakGlassMintResponse, error) {
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxAdminRequestBytes))
	if err != nil {
		return BreakGlassMintResponse{}, fmt.Errorf("read response: %w", err)
	}
	if httpResp.StatusCode != http.StatusOK {
		return BreakGlassMintResponse{}, formatAdminHTTPError(httpResp.StatusCode, body)
	}
	var out BreakGlassMintResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return BreakGlassMintResponse{}, fmt.Errorf("decode response: %w", err)
	}
	if out.URL == "" {
		return BreakGlassMintResponse{}, errors.New("empty break-glass URL in response")
	}
	return out, nil
}

func formatAdminHTTPError(status int, body []byte) error {
	var errBody struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if json.Unmarshal(body, &errBody) == nil && errBody.ErrorDescription != "" {
		return fmt.Errorf("HTTP %d (%s): %s", status, errBody.Error, errBody.ErrorDescription)
	}
	return fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(body)))
}

func writeBreakGlassOutput(w io.Writer, resp BreakGlassMintResponse) {
	_, _ = fmt.Fprintf(w, "Break-glass single-use link (expires %s):\n%s\nSubject: %s\nOperator: %s\nReason: %s\n",
		resp.ExpiresAt,
		resp.URL,
		resp.Subject,
		resp.Operator,
		resp.Reason,
	)
}
