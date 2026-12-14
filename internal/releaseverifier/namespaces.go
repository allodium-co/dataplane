package releaseverifier

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
)

const (
	NamespaceRoleIssuer  = "issuer"
	NamespaceRoleStorage = "storage"
	NamespaceRoleCompute = "compute"
)

var (
	ErrInvalidNamespaceMap = errors.New("invalid namespace map")
	ErrUnmappedNamespace   = errors.New("unmapped component namespace")

	requiredNamespaceRoles = []string{
		NamespaceRoleIssuer,
		NamespaceRoleStorage,
		NamespaceRoleCompute,
	}
)

func IsAllowedNamespaceRole(role string) bool {
	switch role {
	case NamespaceRoleIssuer, NamespaceRoleStorage, NamespaceRoleCompute:
		return true
	default:
		return false
	}
}

func ValidateNamespaceMap(nsMap map[string]string) error {
	if missing := missingNamespaceRoles(nsMap); len(missing) > 0 {
		return fmt.Errorf("%w: missing required namespace role(s): %s", ErrInvalidNamespaceMap, strings.Join(missing, ", "))
	}
	if unknown := unknownNamespaceRoles(nsMap); len(unknown) > 0 {
		return fmt.Errorf("%w: unknown namespace role(s): %s (allowed: issuer, storage, compute)", ErrInvalidNamespaceMap, strings.Join(unknown, ", "))
	}
	return nil
}

func missingNamespaceRoles(nsMap map[string]string) []string {
	var missing []string
	for _, role := range requiredNamespaceRoles {
		if strings.TrimSpace(nsMap[role]) == "" {
			missing = append(missing, role)
		}
	}
	return missing
}

func unknownNamespaceRoles(nsMap map[string]string) []string {
	var unknown []string
	for _, role := range slices.Sorted(maps.Keys(nsMap)) {
		if !IsAllowedNamespaceRole(role) {
			unknown = append(unknown, role)
		}
	}
	return unknown
}

func ResolveComponentNamespace(role string, nsMap map[string]string) (string, error) {
	if !IsAllowedNamespaceRole(role) {
		return "", fmt.Errorf("%w: %q is not an allowed namespace role (allowed: issuer, storage, compute)", ErrUnmappedNamespace, role)
	}
	target := strings.TrimSpace(nsMap[role])
	if target == "" {
		return "", fmt.Errorf("%w: role %q is not mapped to a target namespace", ErrUnmappedNamespace, role)
	}
	return target, nil
}

func ValidateManifestNamespaces(manifest release.Manifest, nsMap map[string]string) error {
	if err := ValidateNamespaceMap(nsMap); err != nil {
		return err
	}
	for _, comp := range manifest.Components {
		if _, err := ResolveComponentNamespace(comp.Namespace, nsMap); err != nil {
			return fmt.Errorf("component %s: %w", comp.Name, err)
		}
	}
	return nil
}
