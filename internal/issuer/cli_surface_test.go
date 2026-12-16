package issuer

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/signing"
)

const cliSurfaceNamespace = "tenant-a-issuer"

func noEnv(string) string { return "" }

func TestIssuerBinaryHasNoCommandThatCouldExportTheSigningKey(t *testing.T) {
	names := make([]string, 0, len(subcommands))
	for _, sc := range subcommands {
		names = append(names, sc.name)
	}
	wantCommands := []string{
		"init-service-accounts",
		"init-signing-key",
		"init-jwks-tls",
		"init-valkey-secrets",
		"rotate-key",
		"break-glass",
	}
	if !slices.Equal(names, wantCommands) {
		t.Errorf("issuer commands = %v, want exactly %v", names, wantCommands)
	}
	wantActions := []string{"status", "publish", "switch", "retire", "advance", "run"}
	if got := rotateKeyActionNames(); !slices.Equal(got, wantActions) {
		t.Errorf("rotate-key actions = %v, want exactly %v", got, wantActions)
	}
}

func TestIssuerCLIUsageMessages(t *testing.T) {
	store := newMemSecretStore()
	buildStore := func(func(string) string, string, string) (SecretStore, error) { return store, nil }

	var stdout, stderr bytes.Buffer
	if code := RunCLIWithIO(t.Context(), []string{"export-key"}, noEnv, &stdout, &stderr); code != 2 {
		t.Errorf("unknown command exit = %d, want 2", code)
	}
	if code := runRotateKeyCLIWithBuilder(t.Context(), nil, noEnv, &stdout, &stderr, buildStore); code != 2 {
		t.Errorf("rotate-key without action exit = %d, want 2", code)
	}
	if code := runRotateKeyCLIWithBuilder(t.Context(), []string{"export", "--namespace", cliSurfaceNamespace}, noEnv, &stdout, &stderr, buildStore); code != 1 {
		t.Errorf("rotate-key export exit = %d, want 1", code)
	}
	want := `issuer: unknown command "export-key" (usage: issuer [init-service-accounts | init-signing-key | init-jwks-tls | init-valkey-secrets | rotate-key <status|publish|switch|retire|advance|run> | break-glass --operator <name> --reason <text>])
issuer rotate-key: missing action (usage: issuer rotate-key <status|publish|switch|retire|advance|run> [flags])
issuer rotate-key export: unknown action "export" (want status, publish, switch, retire, advance, or run)
`
	if stderr.String() != want {
		t.Errorf("stderr =\n%s\nwant\n%s", stderr.String(), want)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty", stdout.String())
	}
}

type privateKeyWatch struct {
	store *memSecretStore
	pems  map[string]struct{}
}

func (w *privateKeyWatch) recordStoredKeys(t *testing.T) {
	t.Helper()
	sec, err := w.store.GetSecret(t.Context(), cliSurfaceNamespace, DefaultSigningKeySecretName)
	if err != nil {
		t.Fatalf("read signing key Secret: %v", err)
	}
	for _, value := range sec.Data {
		if block, _ := pem.Decode(value); block != nil && strings.Contains(block.Type, "PRIVATE KEY") {
			w.pems[string(value)] = struct{}{}
		}
	}
}

func (w *privateKeyWatch) assertAbsent(t *testing.T, source, output string) {
	t.Helper()
	forbidden := []string{"PRIVATE KEY"}
	for key := range w.pems {
		forbidden = append(forbidden, base64.StdEncoding.EncodeToString([]byte(key)))
		for line := range strings.Lines(key) {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "-----") {
				forbidden = append(forbidden, line)
			}
		}
	}
	for _, secret := range forbidden {
		if strings.Contains(output, secret) {
			t.Errorf("%s output contains private key material", source)
			return
		}
	}
}

func TestSigningKeyCommandsNeverOutputPrivateKeyMaterial(t *testing.T) {
	var output bytes.Buffer
	previousLogger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))

	store := newMemSecretStore()
	watch := &privateKeyWatch{store: store, pems: map[string]struct{}{}}
	initSigningKey := func() int {
		return runInitSigningKeyWithStore(t.Context(), store, SigningKeyManagerConfig{
			Namespace:  cliSurfaceNamespace,
			SecretName: DefaultSigningKeySecretName,
			Logger:     slog.Default(),
		})
	}
	if code := initSigningKey(); code != 0 {
		t.Fatalf("init-signing-key = %d, output=%s", code, output.String())
	}
	watch.recordStoredKeys(t)
	watch.assertAbsent(t, "init-signing-key", output.String())

	buildStore := func(func(string) string, string, string) (SecretStore, error) { return store, nil }
	rotateKey := func(args ...string) int {
		output.Reset()
		args = append(args, "--namespace", cliSurfaceNamespace)
		return runRotateKeyCLIWithBuilder(t.Context(), args, noEnv, &output, &output, buildStore)
	}
	rotation := [][]string{
		{"status"},
		{"publish", "--publish-wait", "0s"},
		{"status"},
		{"switch", "--retire-wait", "0s"},
		{"retire"},
		{"advance", "--max-age", "0s", "--publish-wait", "0s"},
		{"advance", "--retire-wait", "0s"},
		{"advance"},
		{"run", "--publish-wait", "0s", "--retire-wait", "0s"},
	}
	exercised := map[string]bool{}
	for _, args := range rotation {
		if code := rotateKey(args...); code != 0 {
			t.Fatalf("rotate-key %v = %d, output=%s", args, code, output.String())
		}
		exercised[args[0]] = true
		watch.recordStoredKeys(t)
		watch.assertAbsent(t, "rotate-key "+strings.Join(args, " "), output.String())
	}
	for _, action := range rotateKeyActionNames() {
		if !exercised[action] {
			t.Errorf("rotate-key %s is not checked for private key output", action)
		}
	}
	if len(watch.pems) != 4 {
		t.Fatalf("saw %d private keys, want the initial key and one per rotation", len(watch.pems))
	}

	sec, err := store.GetSecret(t.Context(), cliSurfaceNamespace, DefaultSigningKeySecretName)
	if err != nil {
		t.Fatal(err)
	}
	sec.Data[signing.DefaultActiveKeyFile] = bytes.Replace(sec.Data[signing.DefaultActiveKeyFile], []byte("-----END"), []byte("-----CUT"), 1)
	if _, err := store.UpdateSecret(t.Context(), sec); err != nil {
		t.Fatal(err)
	}
	for _, action := range rotateKeyActionNames() {
		if code := rotateKey(action); code == 0 {
			t.Errorf("rotate-key %s with a damaged key = 0, want failure", action)
		}
		watch.assertAbsent(t, "failing rotate-key "+action, output.String())
	}
	output.Reset()
	if code := initSigningKey(); code == 0 {
		t.Error("init-signing-key with a damaged key = 0, want failure")
	}
	watch.assertAbsent(t, "failing init-signing-key", output.String())
}

func TestInitSigningKeyWritesNoOtherSecret(t *testing.T) {
	chartArgs := []string{"--namespace", cliSurfaceNamespace, "--secret", "issuer-signing-keys", "--active-key-file", "active.pem", "--adopt-secret", "issuer-signing-key"}
	namespaceArgs := []string{"--namespace", cliSurfaceNamespace}
	withSecretFlag := func(name string) []string { return append(slices.Clone(namespaceArgs), "--secret", name) }
	withSecretEnv := func(name string) func(string) string {
		return func(key string) string {
			if key == "ISSUER_SIGNING_KEY_SECRET" {
				return name
			}
			return ""
		}
	}
	for _, tc := range []struct {
		name    string
		args    []string
		getenv  func(string) string
		refused bool
	}{
		{name: "default name", args: namespaceArgs, getenv: noEnv},
		{name: "chart arguments", args: chartArgs, getenv: noEnv},
		{name: "default name from the environment", args: namespaceArgs, getenv: withSecretEnv(DefaultSigningKeySecretName)},
		{name: "another name by flag", args: withSecretFlag("readable-by-others"), getenv: noEnv, refused: true},
		{name: "another name by environment", args: namespaceArgs, getenv: withSecretEnv("readable-by-others"), refused: true},
		{name: "legacy name by flag", args: withSecretFlag(LegacySigningKeySecretName), getenv: noEnv, refused: true},
		{name: "empty name by flag", args: withSecretFlag(""), getenv: noEnv, refused: true},
		{name: "padded name by flag", args: withSecretFlag(" " + DefaultSigningKeySecretName), getenv: noEnv, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			previousLogger := slog.Default()
			t.Cleanup(func() { slog.SetDefault(previousLogger) })
			slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))

			store := newMemSecretStore()
			built := 0
			buildStore := func(func(string) string, string, string) (SecretStore, error) {
				built++
				return store, nil
			}
			if code := runInitSigningKeyWithBuilder(t.Context(), namespaceArgs, noEnv, buildStore); code != 0 {
				t.Fatalf("first init-signing-key = %d, log=%s", code, log.String())
			}
			before := maps.Clone(store.secrets)
			if _, found := before[memSecretKey(cliSurfaceNamespace, DefaultSigningKeySecretName)]; !found || len(before) != 1 {
				t.Fatalf("the store holds %d Secrets after the first run, want only %s", len(before), DefaultSigningKeySecretName)
			}
			built = 0
			log.Reset()

			code := runInitSigningKeyWithBuilder(t.Context(), tc.args, tc.getenv, buildStore)

			wantCode, wantBuilt := 0, 1
			if tc.refused {
				wantCode, wantBuilt = 2, 0
			}
			if code != wantCode || built != wantBuilt {
				t.Errorf("exit = %d with %d clients built, want %d with %d, log=%s", code, built, wantCode, wantBuilt, log.String())
			}
			if tc.refused && !strings.Contains(log.String(), `"`+DefaultSigningKeySecretName+`"`) {
				t.Errorf("log = %s, want it to name %s", log.String(), DefaultSigningKeySecretName)
			}
			if !reflect.DeepEqual(store.secrets, before) {
				t.Errorf("the store holds %d Secrets or a changed one, want exactly what it held before", len(store.secrets))
			}
		})
	}
}
