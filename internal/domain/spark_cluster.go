package domain

import "github.com/allodium-co/contract/clusterspec"

// SparkClusterSpec is the desired state for a named Spark Connect cluster.
// Defined in the shared contract (single source of truth). Only compute shape
// and package coordinates are permitted — no data or query fields (T1).
type SparkClusterSpec = clusterspec.SparkClusterSpec
