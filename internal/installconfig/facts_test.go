package installconfig

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/allodium-co/dataplane/internal/k8sclient"
)

func factsData(ready, install string) map[string]string {
	return map[string]string{SchemaVersionKey: "1", HandoffReadyKey: ready, InstallJSONKey: install}
}

func TestFactsHashFollowsTheMeaningOfTheFacts(t *testing.T) {
	t.Parallel()
	const base = `{"schemaVersion":1,"enabled":true,"domain":"a.example.com"}`
	want, err := ParseFacts(factsData("1", base))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(want.Hash) {
		t.Fatalf("hash = %q", want.Hash)
	}
	cases := []struct {
		name  string
		data  map[string]string
		same  bool
		ready bool
	}{
		{"key order and whitespace", factsData("1", "{ \"domain\": \"a.example.com\",\n \"enabled\": true, \"schemaVersion\": 1 }"), true, true},
		{"handoff marker", factsData("0", base), true, false},
		{"no handoff marker", map[string]string{SchemaVersionKey: "1", InstallJSONKey: base}, true, false},
		{"changed value", factsData("1", `{"schemaVersion":1,"enabled":true,"domain":"b.example.com"}`), false, true},
		{"changed flag", factsData("1", `{"schemaVersion":1,"enabled":false,"domain":"a.example.com"}`), false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseFacts(tc.data)
			if err != nil {
				t.Fatal(err)
			}
			if (got.Hash == want.Hash) != tc.same || got.HandoffReady != tc.ready {
				t.Errorf("facts = %s ready %t, want same hash %t and ready %t", got.Hash, got.HandoffReady, tc.same, tc.ready)
			}
		})
	}
	if _, err := ParseFacts(factsData("1", "{")); !errors.Is(err, ErrInvalidInstallConfig) {
		t.Errorf("broken facts: %v", err)
	}
	if _, err := hashFacts(1, "{"); !errors.Is(err, ErrInvalidInstallConfig) {
		t.Errorf("broken json: %v", err)
	}
}

func TestReadFacts(t *testing.T) {
	t.Parallel()
	code := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": factsData("1", `{"schemaVersion":1,"enabled":true}`)})
	}))
	t.Cleanup(srv.Close)
	reader := NewK8sReader(k8sclient.NewWithBaseURL(srv.URL, "", srv.Client()), "ns", "")
	facts, err := reader.ReadFacts(t.Context())
	if err != nil || !facts.HandoffReady || facts.Config.SchemaVersion != 1 {
		t.Fatalf("ReadFacts = %+v, %v", facts, err)
	}
	code = http.StatusNotFound
	if _, err := reader.ReadFacts(t.Context()); !errors.Is(err, ErrMissingInstallConfig) {
		t.Errorf("missing: %v", err)
	}
}

func TestFactsOutsideTheRenderedConfig(t *testing.T) {
	t.Parallel()
	const install = `{"schemaVersion":1,"enabled":true}`
	without, err := ParseFacts(factsData("1", install))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		data     map[string]string
		revision int
		module   string
	}{
		"absent":               {map[string]string{}, 0, ""},
		"written":              {map[string]string{CRDRevisionKey: "19", ModuleVersionKey: "1.4.0"}, 19, "1.4.0"},
		"not a number":         {map[string]string{CRDRevisionKey: "many"}, 0, ""},
		"negative":             {map[string]string{CRDRevisionKey: "-4"}, 0, ""},
		"surrounded by spaces": {map[string]string{CRDRevisionKey: " 19\n", ModuleVersionKey: " 1.4.0\n"}, 19, "1.4.0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			data := factsData("1", install)
			maps.Copy(data, tc.data)
			got, err := ParseFacts(data)
			if err != nil {
				t.Fatal(err)
			}
			if got.CRDRevision != tc.revision || got.ModuleVersion != tc.module {
				t.Errorf("facts = %d %q, want %d %q", got.CRDRevision, got.ModuleVersion, tc.revision, tc.module)
			}
			if got.Hash != without.Hash {
				t.Errorf("hash = %s, want %s: these facts change no rendered object", got.Hash, without.Hash)
			}
		})
	}
}

func TestTheTerraformModuleWritesTheCurrentSchemaVersion(t *testing.T) {
	t.Parallel()
	module, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "install_config.tf"))
	if err != nil {
		t.Fatal(err)
	}
	written := regexp.MustCompile(`install_config_schema_version = (\d+)`).FindSubmatch(module)
	if written == nil || string(written[1]) != strconv.Itoa(CurrentSchemaVersion) {
		t.Errorf("the module writes schema version %q, releases require %d", written, CurrentSchemaVersion)
	}
}
