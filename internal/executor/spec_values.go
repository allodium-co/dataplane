package executor

import (
	"fmt"
	"regexp"

	"github.com/allodium-co/dataplane/internal/domain"
)

// The spec's memory sizes are written verbatim into a properties file, a
// value per line: the warehouse's into Trino's config.properties, the Spark
// cluster's into spark-defaults.conf. A value that is anything but a data
// size could end its line and add one of its own, setting a property the
// agent never chose (catalog.management=dynamic, a JVM option). A Spark
// cluster's packages are written unquoted into the driver container's bash
// command, where anything but a Maven coordinate could run a command of its
// own beside the credentials the driver holds. The contract's Validate is the
// check every reader of a spec shares; this one is the agent's own, because
// it is the agent that writes the file and the command. Go's $ only matches
// at the end of the text, so a trailing newline does not match.
var (
	// trinoDataSize is an airlift DataSize as Trino parses it: a number,
	// optionally with a fraction, then a unit, case-sensitive, with no
	// space, sign or exponent.
	trinoDataSize = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?(B|kB|MB|GB|TB|PB)$`)
	// sparkByteString is a JVM byte string as Spark parses it: a whole
	// number, bare (which spark.executor.memory reads as MiB) or with a unit
	// letter of either case and an optional b.
	sparkByteString = regexp.MustCompile(`^[0-9]+([kKmMgGtTpP][bB]?|[bB])?$`)
	// mavenCoordinate is groupId:artifactId:version, each part starting with
	// a letter or digit and holding nothing a shell treats specially. It is
	// the only form Spark's --packages resolves: it requires exactly three
	// colon-separated parts, so a JAR URL is refused rather than passed to a
	// flag that would reject it at startup.
	mavenCoordinate = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// validWarehouseSpec is the contract's Validate and the agent's own check of
// the values it renders, both refused as an invalid spec.
func validWarehouseSpec(w domain.WarehouseSpec) error {
	if err := w.Validate(); err != nil {
		return refuseSpec("warehouse", err)
	}
	if err := checkWarehouseSpecValues(w); err != nil {
		return refuseSpec("warehouse", err)
	}
	return nil
}

// validSparkClusterSpec is validWarehouseSpec for a Spark cluster.
func validSparkClusterSpec(c domain.SparkClusterSpec) error {
	if err := c.Validate(); err != nil {
		return refuseSpec("spark cluster", err)
	}
	if err := checkSparkClusterSpecValues(c); err != nil {
		return refuseSpec("spark cluster", err)
	}
	return nil
}

// refuseSpec is err refusing a spec of kind for its own values. Its text is
// what the control plane shows the user, so it names the kind and keeps
// err's, which names the field; it also matches domain.ErrInvalidSpec, so
// the reconciler can tell a refused spec from a check that could not run.
func refuseSpec(kind string, err error) error {
	return invalidSpecError{fmt.Errorf("invalid %s spec: %w", kind, err)}
}

// invalidSpecError is a refusal whose text is err's and which matches both
// err's chain and domain.ErrInvalidSpec.
type invalidSpecError struct{ err error }

func (e invalidSpecError) Error() string   { return e.err.Error() }
func (e invalidSpecError) Unwrap() []error { return []error{domain.ErrInvalidSpec, e.err} }

// checkWarehouseSpecValues refuses a warehouse memory size that is not a
// Trino data size. Both go into config.properties on every node.
func checkWarehouseSpecValues(w domain.WarehouseSpec) error {
	if err := checkSpecValue("max_query_memory_per_node", w.MaxQueryMemoryPerNode, trinoDataSize, "a Trino data size such as 768MB"); err != nil {
		return err
	}
	return checkSpecValue("heap_headroom", w.HeapHeadroom, trinoDataSize, "a Trino data size such as 512MB")
}

// checkSparkClusterSpecValues refuses an executor memory that is not a Spark
// byte string, which goes into spark-defaults.conf, and a package that is not
// a Maven coordinate, which goes into the driver's start command.
func checkSparkClusterSpecValues(c domain.SparkClusterSpec) error {
	if err := checkSpecValue("executorMemory", c.ExecutorMemory, sparkByteString, "a Spark byte string such as 4g"); err != nil {
		return err
	}
	return checkSparkPackages(c.Packages)
}

// checkSparkPackages refuses the first package entry that is not a Maven
// coordinate. An empty entry is refused too: unlike a memory size, a package
// has no default for the agent to render in its place.
func checkSparkPackages(packages []string) error {
	for _, p := range packages {
		if !mavenCoordinate.MatchString(p) {
			return fmt.Errorf("packages entry %q is not a Maven coordinate groupId:artifactId:version", p)
		}
	}
	return nil
}

// checkSpecValue refuses a value of field that pattern does not match. An
// empty value is valid: the agent renders its own default in its place.
func checkSpecValue(field, value string, pattern *regexp.Regexp, want string) error {
	if value == "" || pattern.MatchString(value) {
		return nil
	}
	return fmt.Errorf("%s %q is not %s", field, value, want)
}
