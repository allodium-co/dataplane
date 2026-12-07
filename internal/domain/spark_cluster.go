package domain

import "github.com/allodium-co/contract/clusterspec"

// SparkClusterSpec is the desired state for a named Spark Connect cluster.
// Defined in the shared contract (single source of truth). Only compute shape
// and package coordinates are permitted — no data or query fields (T1).
type SparkClusterSpec = clusterspec.SparkClusterSpec

// SparkUnavailableMessage is the status message of every Spark cluster the
// data plane refuses to run because Spark is not available on it. It reaches
// the control plane, so it is the same text whatever the reason: switched
// off at install, or turned away because row and column rules are in use.
// Which one it is stays in the data plane.
const SparkUnavailableMessage = "Spark is not available on this data plane: a data plane runs Spark or has row and column rules, never both, and this one is set up for rules or has Spark switched off."

// ErrSparkUnavailable refuses every Spark cluster on a data plane whose
// install has Spark switched off. Every Spark cluster holds a storage key
// that opens the whole bucket, which a row or column rule cannot stand in
// front of, so a cluster already running is stopped, not left alone: unlike
// ErrInvalidSpec, it is about the agent's config, not the spec's values, and
// it is acted on all the same. Its text is SparkUnavailableMessage.
var ErrSparkUnavailable error = sparkUnavailableError{}

// sparkUnavailableError is ErrSparkUnavailable. A type rather than
// errors.New, because the message is a sentence the control plane shows as
// it is, full stop included.
type sparkUnavailableError struct{}

func (sparkUnavailableError) Error() string { return SparkUnavailableMessage }
