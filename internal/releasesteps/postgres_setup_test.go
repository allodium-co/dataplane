package releasesteps

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/allodium-co/contract/release"
)

const modulePrefix = "github.com/allodium-co/dataplane/"

var postgresSetupSources = []string{
	"cmd/query-log/setup.go",
	"internal/authz/rulestore/schema.sql",
	"internal/authz/rulestore/setup.go",
	"internal/querylog/maintain.go",
	"internal/querylog/schema.sql",
	"internal/querylog/setup.go",
}

func postgresSetupID(files fs.FS, sources []string) (string, error) {
	listing := sha256.New()
	for _, name := range slices.Sorted(slices.Values(sources)) {
		raw, err := fs.ReadFile(files, name)
		if err != nil {
			return "", err
		}
		if _, err := fmt.Fprintf(listing, "%x  %s\n", sha256.Sum256(raw), name); err != nil {
			return "", err
		}
	}
	return "postgres-setup-" + hex.EncodeToString(listing.Sum(nil))[:12], nil
}

func mustPostgresSetupID(t *testing.T, files fs.FS, sources []string) string {
	t.Helper()
	id, err := postgresSetupID(files, sources)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func readPostgresSetupSources(t *testing.T) fstest.MapFS {
	t.Helper()
	root := repoRoot(t)
	files := fstest.MapFS{}
	for _, name := range postgresSetupSources {
		raw, err := readFileInDir(root, filepath.FromSlash(name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: raw}
	}
	return files
}

func TestStoragePlanNamesThePostgresSetupContent(t *testing.T) {
	storageDir := path.Join("deployments", "common", "allodium-dataplane-storage")
	plan, err := LoadChartPlan(filepath.Join(repoRoot(t), filepath.FromSlash(storageDir)))
	if err != nil {
		t.Fatal(err)
	}
	var postgres []release.Migration
	for _, mig := range plan.Migrations {
		if mig.Database == "postgres" {
			postgres = append(postgres, mig)
		}
	}
	if len(postgres) != 1 {
		t.Fatalf("storage plan has postgres migrations %+v, want exactly one", postgres)
	}
	if want := mustPostgresSetupID(t, readPostgresSetupSources(t), postgresSetupSources); postgres[0].ID != want {
		t.Errorf("the Postgres setup changed: its migration ID is %q, want %q; set it in %s",
			postgres[0].ID, want, path.Join(storageDir, PlanFilename))
	}
	if postgres[0].Class != release.MigrationExpand {
		t.Errorf("postgres migration class = %q, want %q", postgres[0].Class, release.MigrationExpand)
	}
}

func TestPostgresSetupIDFormat(t *testing.T) {
	files := fstest.MapFS{
		"b/schema.sql": {Data: []byte("CREATE TABLE t ();\n")},
		"a/setup.go":   {Data: []byte("package a\n")},
	}
	const want = "postgres-setup-ec89f6eef8fb"
	for _, sources := range [][]string{{"a/setup.go", "b/schema.sql"}, {"b/schema.sql", "a/setup.go"}} {
		if got := mustPostgresSetupID(t, files, sources); got != want {
			t.Errorf("postgresSetupID(%v) = %q, want %q", sources, got, want)
		}
	}
	if _, err := postgresSetupID(files, []string{"missing"}); err == nil {
		t.Error("postgresSetupID accepted a missing file")
	}
}

func TestPostgresSetupIDChangesWithEverySource(t *testing.T) {
	files := readPostgresSetupSources(t)
	seen := map[string]string{mustPostgresSetupID(t, files, postgresSetupSources): "the unchanged sources"}
	for _, name := range postgresSetupSources {
		edited := maps.Clone(files)
		edited[name] = &fstest.MapFile{Data: append(slices.Clone(files[name].Data), '\n')}
		id := mustPostgresSetupID(t, edited, postgresSetupSources)
		if other, ok := seen[id]; ok {
			t.Errorf("a changed %s gives the same ID as %s", name, other)
		}
		seen[id] = "a changed " + name
	}
}

func TestPostgresSetupSourcesCoverWhatTheyUseAndEmbed(t *testing.T) {
	files := readPostgresSetupSources(t)
	parsed := map[string]*ast.File{}
	declared := map[string]bool{}
	for _, name := range postgresSetupSources {
		if path.Ext(name) != ".go" {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, files[name].Data, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed[name] = file
		for _, ident := range declaredNames(file) {
			declared[path.Dir(name)+"."+ident] = true
		}
	}
	for name, file := range parsed {
		for _, used := range moduleSelectors(t, file) {
			if !declared[used] {
				t.Errorf("%s uses %s, which no file in postgresSetupSources declares", name, used)
			}
		}
		for _, target := range embedTargets(name, files[name].Data) {
			if !slices.Contains(postgresSetupSources, target) {
				t.Errorf("%s embeds %s, which is not in postgresSetupSources", name, target)
			}
		}
	}
}

func declaredNames(file *ast.File) []string {
	var names []string
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			names = append(names, d.Name.Name)
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					names = append(names, s.Name.Name)
				case *ast.ValueSpec:
					for _, ident := range s.Names {
						names = append(names, ident.Name)
					}
				}
			}
		}
	}
	return names
}

func moduleSelectors(t *testing.T, file *ast.File) []string {
	t.Helper()
	dirs := map[string]string{}
	for _, spec := range file.Imports {
		pkg, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		dir, ok := strings.CutPrefix(pkg, modulePrefix)
		if !ok {
			continue
		}
		if spec.Name != nil {
			t.Fatalf("import of %s is renamed, which this check does not follow", pkg)
		}
		dirs[path.Base(dir)] = dir
	}
	var used []string
	ast.Inspect(file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok && dirs[pkg.Name] != "" {
				used = append(used, dirs[pkg.Name]+"."+sel.Sel.Name)
			}
		}
		return true
	})
	return used
}

func embedTargets(name string, src []byte) []string {
	var targets []string
	for line := range strings.Lines(string(src)) {
		if patterns, ok := strings.CutPrefix(strings.TrimSpace(line), "//go:embed "); ok {
			for pattern := range strings.FieldsSeq(patterns) {
				targets = append(targets, path.Join(path.Dir(name), pattern))
			}
		}
	}
	return targets
}

func TestPostgresSetupLibrariesCompileFromListedSourcesAlone(t *testing.T) {
	byDir := map[string][]string{}
	for _, name := range postgresSetupSources {
		if path.Ext(name) == ".go" && strings.HasPrefix(name, "internal/") {
			byDir[path.Dir(name)] = append(byDir[path.Dir(name)], path.Base(name))
		}
	}
	if len(byDir) == 0 {
		t.Fatal("postgresSetupSources lists no library Go file")
	}
	for dir, sources := range byDir {
		t.Run(dir, func(t *testing.T) {
			args := append([]string{"list", "-deps", "-export"}, sources...)
			cmd := exec.CommandContext(t.Context(), "go", args...)
			cmd.Dir = filepath.Join(repoRoot(t), filepath.FromSlash(dir))
			cmd.Env = os.Environ()
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v use a declaration from a file not in postgresSetupSources: %v\n%s", sources, err, out)
			}
		})
	}
}
