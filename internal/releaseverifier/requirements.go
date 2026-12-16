package releaseverifier

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

const (
	requirementUpdater      = "updater"
	requirementCRDRevision  = "crd_revision"
	requirementConfigSchema = "config_schema"
	requirementSequence     = "upgrade_from_sequence"
	requirementModule       = "module"
	requirementKubernetes   = "kubernetes"

	RequirementFromVersion = "requires_from_version"

	applyMatchingModule = "apply the data-plane Terraform module again, in the version that comes with this release"
)

type RunningInstall struct {
	Updater       int
	CRDRevision   int
	ConfigSchema  int
	ModuleVersion string
	KubeVersion   string

	Fresh    bool
	Version  string
	Sequence int64

	HalfInstalledFirst string
}

func NewRunningInstall(facts installconfig.Facts, installed Install, sequence int64) RunningInstall {
	applied, _ := installed.Known()
	return RunningInstall{
		Updater:       releasetrust.UpdaterVersion,
		CRDRevision:   facts.CRDRevision,
		ConfigSchema:  facts.Config.SchemaVersion,
		ModuleVersion: facts.ModuleVersion,
		Fresh:         installed.Fresh(),
		Version:       applied.Version,
		Sequence:      sequence,
	}
}

type Requirements struct {
	Status RequirementsStatus
	unmet  []unmetRequirement

	earlierRelease string
}

type unmetRequirement struct {
	name   string
	detail string
}

func EvaluateRequirements(manifest release.Manifest, running RunningInstall) Requirements {
	req := manifest.Requires
	evaluated := Requirements{Status: RequirementsStatus{
		Updater:             req.Updater,
		Module:              req.Module,
		CRDRevision:         req.CRDRevision,
		ConfigSchema:        req.ConfigSchema,
		Kubernetes:          req.Kubernetes,
		UpgradeFromSequence: req.UpgradeFromSequence,
	}}
	for _, check := range []unmetRequirement{
		{requirementUpdater, unmetUpdater(req.Updater, running.Updater)},
		{requirementCRDRevision, unmetCRDRevision(req.CRDRevision, running.CRDRevision)},
		{requirementConfigSchema, unmetConfigSchema(req.ConfigSchema, running.ConfigSchema)},
		{requirementSequence, unmetSequence(req.UpgradeFromSequence, running)},
		{requirementModule, unmetModule(req.Module, running.ModuleVersion)},
		{requirementKubernetes, unmetKubernetes(req.Kubernetes, running.KubeVersion)},
		{RequirementFromVersion, unmetFromVersion(manifest.Migrations, running)},
	} {
		if check.detail != "" {
			evaluated.unmet = append(evaluated.unmet, check)
			evaluated.Status.BlockedBy = append(evaluated.Status.BlockedBy, check.name)
		}
	}
	evaluated.Status.Met = len(evaluated.unmet) == 0
	return evaluated
}

func (u unmetRequirement) isEarlierRelease() bool {
	return u.name == requirementSequence || u.name == RequirementFromVersion
}

func (r Requirements) needsEarlierRelease() bool {
	return slices.ContainsFunc(r.unmet, unmetRequirement.isEarlierRelease)
}

func (r Requirements) onlyNeedsEarlierRelease() bool {
	return !r.Status.Met && !slices.ContainsFunc(r.unmet, func(u unmetRequirement) bool { return !u.isEarlierRelease() })
}

func (r Requirements) Message(version string) string {
	details := make([]string, 0, len(r.unmet))
	for _, unmet := range r.unmet {
		details = append(details, unmet.name+" "+unmet.detail)
	}
	if r.earlierRelease != "" {
		details = append(details, r.earlierRelease)
	}
	return fmt.Sprintf("release %s blocked by unmet requirements: %s", version, strings.Join(details, "; "))
}

func unmetUpdater(needed, running int) string {
	if needed <= running {
		return ""
	}
	return fmt.Sprintf("needs %d, this updater is %d: %s", needed, running, applyMatchingModule)
}

func unmetCRDRevision(needed, installed int) string {
	switch {
	case needed <= installed:
		return ""
	case installed <= 0:
		return fmt.Sprintf("needs %d, unknown on this install because install-config has no valid %s key: %s",
			needed, installconfig.CRDRevisionKey, applyMatchingModule)
	default:
		return fmt.Sprintf("needs %d, the install has %d: %s", needed, installed, applyMatchingModule)
	}
}

func unmetConfigSchema(needed, installed int) string {
	switch {
	case needed <= installed:
		return ""
	case installed <= 0:
		return fmt.Sprintf("needs %d, unknown on this install because no install-config was read: %s", needed, applyMatchingModule)
	default:
		return fmt.Sprintf("needs %d, the install has %d: %s", needed, installed, applyMatchingModule)
	}
}

func unmetSequence(needed int64, running RunningInstall) string {
	switch {
	case running.Fresh || needed <= running.Sequence:
		return ""
	case running.HalfInstalledFirst != "":
		return fmt.Sprintf("needs %d, %s", needed, completeFirst(running.HalfInstalledFirst))
	case running.Sequence <= 0:
		return fmt.Sprintf("needs %d, the sequence of the applied release is unknown: apply a release of this feed that does not need one first", needed)
	default:
		return fmt.Sprintf("needs %d, the install has %d: apply a release with sequence %d or higher first", needed, running.Sequence, needed)
	}
}

func unmetModule(needed, installed string) string {
	switch {
	case needed == "" || releasetrust.VersionMeets(installed, needed):
		return ""
	case installed == "":
		return fmt.Sprintf("needs %s, unknown on this install because install-config has no %s key: %s",
			needed, installconfig.ModuleVersionKey, applyMatchingModule)
	default:
		return fmt.Sprintf("needs %s, the install has %s: %s", needed, installed, applyMatchingModule)
	}
}

func unmetKubernetes(needed, cluster string) string {
	switch {
	case needed == "" || kubeVersionMeets(cluster, needed):
		return ""
	case cluster == "":
		return fmt.Sprintf("needs %s, the API server did not report the cluster's version", needed)
	default:
		return fmt.Sprintf("needs %s, the cluster has %s: upgrade the cluster", needed, cluster)
	}
}

func kubeVersionMeets(cluster, needed string) bool {
	haveMajor, haveMinor, havePatch, okHave := parseKubeVersion(cluster)
	wantMajor, wantMinor, wantPatch, okWant := parseKubeVersion(needed)
	return okHave && okWant &&
		cmp.Or(cmp.Compare(haveMajor, wantMajor), cmp.Compare(haveMinor, wantMinor), cmp.Compare(havePatch, wantPatch)) >= 0
}

func parseKubeVersion(raw string) (int, int, int, bool) {
	core := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if end := strings.IndexAny(core, "-+"); end >= 0 {
		core = core[:end]
	}
	parts := strings.Split(core, ".")
	if len(parts) == 2 {
		parts = append(parts, "0")
	}
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	var numbers [3]int
	for i, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil {
			return 0, 0, 0, false
		}
		numbers[i] = number
	}
	return numbers[0], numbers[1], numbers[2], true
}

func unmetFromVersion(migrations []release.Migration, running RunningInstall) string {
	needed := releasetrust.HighestFromVersion(migrations)
	switch {
	case needed == "" || running.Fresh || releasetrust.VersionMeets(running.Version, needed):
		return ""
	case running.HalfInstalledFirst != "":
		return fmt.Sprintf("needs %s, %s", needed, completeFirst(running.HalfInstalledFirst))
	case running.Version == "":
		return fmt.Sprintf("needs %s, the applied version is unknown", needed)
	default:
		return fmt.Sprintf("needs %s, the install has %s: apply a release with version %s or higher first", needed, running.Version, needed)
	}
}

func completeFirst(version string) string {
	return fmt.Sprintf("the first release %s is only half-installed: complete it first", version)
}
