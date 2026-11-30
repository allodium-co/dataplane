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
// agent never chose (catalog.management=dynamic, a JVM option). The
// contract's Validate is the check every reader of a spec shares; this one is
// the agent's own, because it is the agent that writes the file. Go's $ only
// matches at the end of the text, so a trailing newline does not match.
var (
	// trinoDataSize is an airlift DataSize as Trino parses it: a number,
	// optionally with a fraction, then a unit, case-sensitive, with no
	// space, sign or exponent.
	trinoDataSize = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?(B|kB|MB|GB|TB|PB)$`)
	// sparkByteString is a JVM byte string as Spark parses it: a whole
	// number, bare (which spark.executor.memory reads as MiB) or with a unit
	// letter of either case and an optional b.
	sparkByteString = regexp.MustCompile(`^[0-9]+([kKmMgGtTpP][bB]?|[bB])?$`)
)

// validWarehouseSpec is the contract's Validate and the agent's own check of
// the values it renders, both refused as an invalid spec.
func validWarehouseSpec(w domain.WarehouseSpec) error {
	if err := w.Validate(); err != nil {
		return fmt.Errorf("invalid warehouse spec: %w", err)
	}
	if err := checkWarehouseSpecValues(w); err != nil {
		return fmt.Errorf("invalid warehouse spec: %w", err)
	}
	return nil
}

// validSparkClusterSpec is validWarehouseSpec for a Spark cluster.
func validSparkClusterSpec(c domain.SparkClusterSpec) error {
	if err := c.Validate(); err != nil {
		return fmt.Errorf("invalid spark cluster spec: %w", err)
	}
	if err := checkSparkClusterSpecValues(c); err != nil {
		return fmt.Errorf("invalid spark cluster spec: %w", err)
	}
	return nil
}

// checkWarehouseSpecValues refuses a warehouse memory size that is not a
// Trino data size. Both go into config.properties on every node.
func checkWarehouseSpecValues(w domain.WarehouseSpec) error {
	if err := checkSpecValue("max_query_memory_per_node", w.MaxQueryMemoryPerNode, trinoDataSize, "a Trino data size such as 768MB"); err != nil {
		return err
	}
	return checkSpecValue("heap_headroom", w.HeapHeadroom, trinoDataSize, "a Trino data size such as 512MB")
}

// checkSparkClusterSpecValues refuses an executor memory that is not a Spark
// byte string. It goes into spark-defaults.conf.
func checkSparkClusterSpecValues(c domain.SparkClusterSpec) error {
	return checkSpecValue("executorMemory", c.ExecutorMemory, sparkByteString, "a Spark byte string such as 4g")
}

// checkSpecValue refuses a value of field that pattern does not match. An
// empty value is valid: the agent renders its own default in its place.
func checkSpecValue(field, value string, pattern *regexp.Regexp, want string) error {
	if value == "" || pattern.MatchString(value) {
		return nil
	}
	return fmt.Errorf("%s %q is not %s", field, value, want)
}
