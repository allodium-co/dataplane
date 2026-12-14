package releaseverifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
)

func TestIsAllowedNamespaceRole(t *testing.T) {
	t.Parallel()

	for _, allowed := range []string{NamespaceRoleIssuer, NamespaceRoleStorage, NamespaceRoleCompute} {
		if !IsAllowedNamespaceRole(allowed) {
			t.Errorf("IsAllowedNamespaceRole(%q) = false, want true", allowed)
		}
	}
	for _, disallowed := range []string{"", "kube-system", "allodium-dataplane-compute", "allodium-updater", "updater", " compute ", "COMPUTE"} {
		if IsAllowedNamespaceRole(disallowed) {
			t.Errorf("IsAllowedNamespaceRole(%q) = true, want false", disallowed)
		}
	}
}

func TestValidateNamespaceMap(t *testing.T) {
	t.Parallel()

	valid := map[string]string{
		NamespaceRoleIssuer:  "tenant-issuer",
		NamespaceRoleStorage: " tenant-storage ",
		NamespaceRoleCompute: "tenant-compute",
	}
	if err := ValidateNamespaceMap(valid); err != nil {
		t.Fatalf("ValidateNamespaceMap(valid) = %v, want nil", err)
	}

	cases := []struct {
		name     string
		nsMap    map[string]string
		wantText string
	}{
		{
			name:     "nil map",
			nsMap:    nil,
			wantText: "issuer, storage, compute",
		},
		{
			name:     "empty map",
			nsMap:    map[string]string{},
			wantText: "issuer, storage, compute",
		},
		{
			name: "missing issuer",
			nsMap: map[string]string{
				NamespaceRoleStorage: "s",
				NamespaceRoleCompute: "c",
			},
			wantText: "issuer",
		},
		{
			name: "missing storage",
			nsMap: map[string]string{
				NamespaceRoleIssuer:  "i",
				NamespaceRoleCompute: "c",
			},
			wantText: "storage",
		},
		{
			name: "missing compute",
			nsMap: map[string]string{
				NamespaceRoleIssuer:  "i",
				NamespaceRoleStorage: "s",
			},
			wantText: "compute",
		},
		{
			name: "empty target value",
			nsMap: map[string]string{
				NamespaceRoleIssuer:  "i",
				NamespaceRoleStorage: "",
				NamespaceRoleCompute: "c",
			},
			wantText: "storage",
		},
		{
			name: "whitespace target value",
			nsMap: map[string]string{
				NamespaceRoleIssuer:  "i",
				NamespaceRoleStorage: "s",
				NamespaceRoleCompute: "   ",
			},
			wantText: "compute",
		},
		{
			name: "unknown extra role",
			nsMap: map[string]string{
				NamespaceRoleIssuer:  "i",
				NamespaceRoleStorage: "s",
				NamespaceRoleCompute: "c",
				"updater":            "allodium-updater",
			},
			wantText: "updater",
		},
		{
			name: "concrete namespace extra role",
			nsMap: map[string]string{
				NamespaceRoleIssuer:          "i",
				NamespaceRoleStorage:         "s",
				NamespaceRoleCompute:         "c",
				"allodium-dataplane-compute": "c",
				"kube-system":                "kube-system",
			},
			wantText: "allodium-dataplane-compute, kube-system",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateNamespaceMap(tc.nsMap)
			if !errors.Is(err, ErrInvalidNamespaceMap) {
				t.Fatalf("ValidateNamespaceMap(%v) err = %v, want ErrInvalidNamespaceMap", tc.nsMap, err)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("err = %q, want substring %q", err.Error(), tc.wantText)
			}
		})
	}
}

func TestResolveComponentNamespace(t *testing.T) {
	t.Parallel()

	nsMap := map[string]string{
		NamespaceRoleIssuer:  "tenant-issuer",
		NamespaceRoleStorage: " tenant-storage ",
		NamespaceRoleCompute: "tenant-compute",
		"kube-system":        "kube-system",
	}

	for _, tc := range []struct {
		role string
		want string
	}{
		{NamespaceRoleIssuer, "tenant-issuer"},
		{NamespaceRoleStorage, "tenant-storage"},
		{NamespaceRoleCompute, "tenant-compute"},
	} {
		got, err := ResolveComponentNamespace(tc.role, nsMap)
		if err != nil || got != tc.want {
			t.Errorf("ResolveComponentNamespace(%q) = (%q, %v), want (%q, nil)", tc.role, got, err, tc.want)
		}
	}

	for _, badRole := range []string{"", "kube-system", "allodium-dataplane-compute", "allodium-updater", "updater"} {
		if _, err := ResolveComponentNamespace(badRole, nsMap); !errors.Is(err, ErrUnmappedNamespace) {
			t.Errorf("ResolveComponentNamespace(%q) err = %v, want ErrUnmappedNamespace", badRole, err)
		}
	}

	incomplete := map[string]string{
		NamespaceRoleIssuer:  "tenant-issuer",
		NamespaceRoleStorage: "   ",
	}
	for _, unmappedRole := range []string{NamespaceRoleStorage, NamespaceRoleCompute} {
		if _, err := ResolveComponentNamespace(unmappedRole, incomplete); !errors.Is(err, ErrUnmappedNamespace) {
			t.Errorf("ResolveComponentNamespace(%q, incomplete) err = %v, want ErrUnmappedNamespace", unmappedRole, err)
		}
	}
}

func TestValidateManifestNamespaces(t *testing.T) {
	t.Parallel()

	validMap := map[string]string{
		NamespaceRoleIssuer:  "tenant-issuer",
		NamespaceRoleStorage: "tenant-storage",
		NamespaceRoleCompute: "tenant-compute",
	}

	validManifest := release.Manifest{
		Components: []release.Component{
			{Name: "issuer-app", Namespace: NamespaceRoleIssuer, Chart: &release.Chart{Name: "issuer", Version: "1.0.0"}},
			{Name: "polaris", Namespace: NamespaceRoleStorage, Chart: &release.Chart{Name: "storage", Version: "1.0.0"}},
			{Name: "agent", Namespace: NamespaceRoleCompute},
		},
	}
	if err := ValidateManifestNamespaces(validManifest, validMap); err != nil {
		t.Fatalf("ValidateManifestNamespaces(valid) = %v, want nil", err)
	}
	if err := ValidateManifestNamespaces(release.Manifest{}, validMap); err != nil {
		t.Fatalf("ValidateManifestNamespaces(empty components) = %v, want nil", err)
	}

	if err := ValidateManifestNamespaces(validManifest, map[string]string{NamespaceRoleCompute: "tenant-compute"}); !errors.Is(err, ErrInvalidNamespaceMap) {
		t.Fatalf("incomplete map err = %v, want ErrInvalidNamespaceMap", err)
	}

	imageOnlyBad := release.Manifest{
		Components: []release.Component{
			{Name: "agent", Namespace: NamespaceRoleCompute},
			{Name: "sidecar-img", Namespace: "kube-system"},
		},
	}
	err := ValidateManifestNamespaces(imageOnlyBad, validMap)
	if !errors.Is(err, ErrUnmappedNamespace) || !strings.Contains(err.Error(), "sidecar-img") {
		t.Fatalf("image-only bad component err = %v, want ErrUnmappedNamespace naming sidecar-img", err)
	}

	emptyNS := release.Manifest{
		Components: []release.Component{
			{Name: "unnamed-ns", Namespace: "", Chart: &release.Chart{Name: "x", Version: "1.0.0"}},
		},
	}
	err = ValidateManifestNamespaces(emptyNS, validMap)
	if !errors.Is(err, ErrUnmappedNamespace) || !strings.Contains(err.Error(), "unnamed-ns") {
		t.Fatalf("empty component namespace err = %v, want ErrUnmappedNamespace naming unnamed-ns", err)
	}
}
