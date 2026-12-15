package releasetrust

import (
	"fmt"
	"slices"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const RootEnvironmentExtensionKey = "x-allodium-environment"

type RootEnvironment string

const (
	RootEnvironmentProduction RootEnvironment = "production"
	RootEnvironmentStaging    RootEnvironment = "staging"
	RootEnvironmentDev        RootEnvironment = "dev"
)

var rootEnvironmentsLoosestFirst = []RootEnvironment{
	RootEnvironmentDev,
	RootEnvironmentStaging,
	RootEnvironmentProduction,
}

func ParseRootEnvironment(raw string) (RootEnvironment, error) {
	env := RootEnvironment(raw)
	if !slices.Contains(rootEnvironmentsLoosestFirst, env) {
		return "", fmt.Errorf("unknown root environment %q (want %q, %q or %q)",
			raw, RootEnvironmentProduction, RootEnvironmentStaging, RootEnvironmentDev)
	}
	return env, nil
}

func (e RootEnvironment) AllowsSoftwareKeys() bool {
	return e == RootEnvironmentStaging || e == RootEnvironmentDev
}

func (e RootEnvironment) LooserThan(other RootEnvironment) bool {
	return slices.Index(rootEnvironmentsLoosestFirst, e) < slices.Index(rootEnvironmentsLoosestFirst, other)
}

func HasRootEnvironmentMarker(root *metadata.RootType) bool {
	if root == nil {
		return false
	}
	_, marked := root.UnrecognizedFields[RootEnvironmentExtensionKey]
	return marked
}

func RootEnvironmentOf(root *metadata.RootType) RootEnvironment {
	if root == nil {
		return RootEnvironmentProduction
	}
	raw, _ := root.UnrecognizedFields[RootEnvironmentExtensionKey].(string)
	env, err := ParseRootEnvironment(raw)
	if err != nil {
		return RootEnvironmentProduction
	}
	return env
}
