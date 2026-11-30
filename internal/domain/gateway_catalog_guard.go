package domain

// The catalog host's write guard is split between the agent's routes and the
// gateway's verifier, and these values are the contract between them. The
// routes that forward to Polaris have Envoy buffer the request body, up to
// GatewayCatalogMaxBodyBytes, and send it to the verifier with the context
// extension GatewayCatalogGuardKey set; the verifier then lets a write
// through only if it is one the workspace UI makes.
const (
	// GatewayCatalogGuardKey is the context extension a catalog route that
	// forwards to Polaris sets, with the value "true". It comes from the
	// route configuration, never from the client.
	GatewayCatalogGuardKey = "catalog_guard"
	// GatewayCatalogMaxBodyBytes is the largest request body Envoy buffers
	// for the verifier on those routes. A larger body gets Envoy's 413 and is
	// never checked or forwarded: the verifier never decides on part of a
	// body. Every body the workspace UI sends to the catalog is a few
	// kilobytes at most.
	GatewayCatalogMaxBodyBytes = 256 * 1024
)
