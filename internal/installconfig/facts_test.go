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

func factsData(install string) map[string]string {
	return map[string]string{SchemaVersionKey: "1", InstallJSONKey: install}
}

func TestFactsHashFollowsTheMeaningOfTheFacts(t *testing.T) {
	t.Parallel()
	const base = `{"schemaVersion":1,"enabled":true,"domain":"a.example.com"}`
	want, err := ParseFacts(factsData(base))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(want.Hash) {
		t.Fatalf("hash = %q", want.Hash)
	}
	cases := []struct {
		name string
		data map[string]string
		same bool
	}{
		{"key order and whitespace", factsData("{ \"domain\": \"a.example.com\",\n \"enabled\": true, \"schemaVersion\": 1 }"), true},
		{"unknown ConfigMap key", map[string]string{SchemaVersionKey: "1", InstallJSONKey: base, "key_no_version_reads": "1"}, true},
		{"changed value", factsData(`{"schemaVersion":1,"enabled":true,"domain":"b.example.com"}`), false},
		{"changed flag", factsData(`{"schemaVersion":1,"enabled":false,"domain":"a.example.com"}`), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseFacts(tc.data)
			if err != nil {
				t.Fatal(err)
			}
			if (got.Hash == want.Hash) != tc.same {
				t.Errorf("hash = %s, want the same as %s: %t", got.Hash, want.Hash, tc.same)
			}
		})
	}
	if _, err := ParseFacts(factsData("{")); !errors.Is(err, ErrInvalidInstallConfig) {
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
		_ = json.NewEncoder(w).Encode(map[string]any{"data": factsData(`{"schemaVersion":1,"enabled":true}`)})
	}))
	t.Cleanup(srv.Close)
	reader := NewK8sReader(k8sclient.NewWithBaseURL(srv.URL, "", srv.Client()), "ns", "")
	facts, err := reader.ReadFacts(t.Context())
	if err != nil || facts.Config.SchemaVersion != 1 {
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
	without, err := ParseFacts(factsData(install))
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
			data := factsData(install)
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
