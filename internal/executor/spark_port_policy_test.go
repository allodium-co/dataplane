package executor

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestSparkInternalPort_MatchesChartPolicy ties the compute umbrella's static
// spark-connect-internal-port NetworkPolicy to the ports the agent renders.
// The chart hard-codes the internal port; if the Go constant moved without it,
// Spark would bind a port the policy leaves open and the Envoy JWT check could
// be bypassed while every other test still passed.
func TestSparkInternalPort_MatchesChartPolicy(t *testing.T) {
	path := filepath.Join("..", "..", "deployments", "common", "allodium-dataplane-compute", "templates", "networkpolicies.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read chart template: %v", err)
	}
	want := "$sparkInternalPort := " + strconv.Itoa(sparkConnectInternalPort) + " "
	if !strings.Contains(string(raw), want) {
		t.Fatalf("%s must define %q to match sparkConnectInternalPort", path, strings.TrimSpace(want))
	}
	// The policy opens TCP 1..internal-1, so the Envoy port must sit below the
	// internal port to stay reachable.
	if sparkConnectPort >= sparkConnectInternalPort {
		t.Fatalf("sparkConnectPort (%d) must be below sparkConnectInternalPort (%d) for the chart policy's open range", sparkConnectPort, sparkConnectInternalPort)
	}
}
