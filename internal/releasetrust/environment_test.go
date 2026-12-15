package releasetrust

import (
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func TestRootEnvironmentOfFailsClosedToProduction(t *testing.T) {
	marked := func(value any) *metadata.RootType {
		return &metadata.RootType{UnrecognizedFields: map[string]any{RootEnvironmentExtensionKey: value}}
	}
	tests := []struct {
		name         string
		root         *metadata.RootType
		want         RootEnvironment
		wantMarked   bool
		wantSoftware bool
	}{
		{name: "nil root", root: nil, want: RootEnvironmentProduction},
		{name: "no extension fields", root: &metadata.RootType{}, want: RootEnvironmentProduction},
		{
			name: "other extension only",
			root: &metadata.RootType{UnrecognizedFields: map[string]any{RootSigsumExtensionKey: "staging"}},
			want: RootEnvironmentProduction,
		},
		{name: "null", root: marked(nil), want: RootEnvironmentProduction, wantMarked: true},
		{name: "bool", root: marked(true), want: RootEnvironmentProduction, wantMarked: true},
		{name: "list", root: marked([]any{"staging"}), want: RootEnvironmentProduction, wantMarked: true},
		{name: "object", root: marked(map[string]any{"name": "dev"}), want: RootEnvironmentProduction, wantMarked: true},
		{name: "empty string", root: marked(""), want: RootEnvironmentProduction, wantMarked: true},
		{name: "unknown string", root: marked("test"), want: RootEnvironmentProduction, wantMarked: true},
		{name: "wrong case", root: marked("Staging"), want: RootEnvironmentProduction, wantMarked: true},
		{name: "surrounding space", root: marked(" dev "), want: RootEnvironmentProduction, wantMarked: true},
		{name: "production", root: marked("production"), want: RootEnvironmentProduction, wantMarked: true},
		{name: "staging", root: marked("staging"), want: RootEnvironmentStaging, wantMarked: true, wantSoftware: true},
		{name: "dev", root: marked("dev"), want: RootEnvironmentDev, wantMarked: true, wantSoftware: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := RootEnvironmentOf(tt.root)
			if got != tt.want {
				t.Errorf("RootEnvironmentOf = %q, want %q", got, tt.want)
			}
			if got.AllowsSoftwareKeys() != tt.wantSoftware {
				t.Errorf("AllowsSoftwareKeys = %v, want %v", got.AllowsSoftwareKeys(), tt.wantSoftware)
			}
			if marked := HasRootEnvironmentMarker(tt.root); marked != tt.wantMarked {
				t.Errorf("HasRootEnvironmentMarker = %v, want %v", marked, tt.wantMarked)
			}
		})
	}
}

func TestRootEnvironmentSurvivesRootEncoding(t *testing.T) {
	root := metadata.Root(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	root.Signed.UnrecognizedFields = map[string]any{RootEnvironmentExtensionKey: string(RootEnvironmentStaging)}
	raw, err := root.ToBytes(false)
	if err != nil {
		t.Fatalf("encode root: %v", err)
	}
	decoded, err := metadata.Root().FromBytes(raw)
	if err != nil {
		t.Fatalf("decode root: %v", err)
	}
	if got := RootEnvironmentOf(&decoded.Signed); got != RootEnvironmentStaging {
		t.Fatalf("RootEnvironmentOf(decoded) = %q, want %q", got, RootEnvironmentStaging)
	}
}

func TestParseRootEnvironment(t *testing.T) {
	for _, env := range []RootEnvironment{RootEnvironmentProduction, RootEnvironmentStaging, RootEnvironmentDev} {
		got, err := ParseRootEnvironment(string(env))
		if err != nil || got != env {
			t.Errorf("ParseRootEnvironment(%q) = (%q, %v)", env, got, err)
		}
	}
	for _, raw := range []string{"", "prod", "DEV", "staging "} {
		if got, err := ParseRootEnvironment(raw); err == nil {
			t.Errorf("ParseRootEnvironment(%q) = %q, want an error", raw, got)
		}
	}
}

func TestRootEnvironmentLooserThan(t *testing.T) {
	ordered := []RootEnvironment{RootEnvironmentDev, RootEnvironmentStaging, RootEnvironmentProduction}
	for i, a := range ordered {
		for j, b := range ordered {
			if got := a.LooserThan(b); got != (i < j) {
				t.Errorf("%q.LooserThan(%q) = %v, want %v", a, b, got, i < j)
			}
		}
	}
	if !RootEnvironment("unknown").LooserThan(RootEnvironmentDev) {
		t.Error("an unknown environment must count as looser than every known one")
	}
}
