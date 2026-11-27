package domain

// A tool session's kernel identity lets code in the user's notebook act as
// that user against the warehouses. A sidecar container in the session's pod,
// the identity container, generates the pod's DPoP key at start and holds it
// and the owner's refresh token, which is bound to that key, on a volume the
// tool container does not mount. The kernel asks it, over the pod's loopback,
// for an access token and a fresh proof per request, so user code never holds
// the key or the refresh token.
//
// The browser reaches the identity container on its own host, the identity
// host k-<session id>.<domain>, never on the tool host t-<session id>.<domain>.
// The tool host serves the notebook's output, which runs script, and script on
// an origin can read any URL that origin is redirected to. On the tool host it
// could start a code flow of its own, read the authorization code the IdP
// returns, and have the kernel redeem it for a refresh token bound to a key
// the script holds. The identity host serves nothing but the identity
// container, so no user content shares its origin.
//
// The names below are a contract between the agent's pod and route
// renderers, the verifier, the tool image's identity sidecar and the compute
// chart's NetworkPolicies.
const (
	// ToolIdentityContainerName names the identity sidecar container.
	ToolIdentityContainerName = "identity"
	// ToolIdentityPortName names the identity container's browser-facing
	// port on the pod and the Service. The gateway routes the session's
	// identity host to it, and the static tool NetworkPolicy admits the
	// gateway to it.
	ToolIdentityPortName = "identity"
	// ToolIdentityHostPrefix followed by the session ID is the first DNS
	// label of a session's identity host, which the gateway routes to the
	// identity container alone, after the same cookie and owner check as the
	// tool host. Its own origin keeps script on the tool's origin from
	// reading the kernel's authorization code.
	ToolIdentityHostPrefix = "k-"

	// ToolKernelPathPrefix starts every path the identity container serves
	// on the identity host.
	ToolKernelPathPrefix = "/_allodium/kernel/"
	// ToolKernelLoginPath starts the kernel's sign-in: the identity container
	// answers it with a redirect to the IdP's authorization endpoint. A
	// sign-in code redeemed on the tool host is chained to this path on the
	// identity host, so every sign-in from the workspace also signs the
	// kernel in.
	ToolKernelLoginPath = ToolKernelPathPrefix + "login"
	// ToolKernelCallbackPath receives the IdP's authorization code (or
	// error) and state on the identity host, bounced there from the
	// callback host.
	ToolKernelCallbackPath = ToolKernelPathPrefix + "callback"

	// ToolKernelCallbackHostLabel is the first DNS label of the one host
	// under the gateway domain that the IdP redirects a kernel's
	// authorization code to, as https://tools-callback.<domain>/<session id>.
	// It must equal the control plane's DataplaneKernelCallbackHost, which
	// registers https://tools-callback.<domain>/* on the workspace's kernel
	// client.
	ToolKernelCallbackHostLabel = "tools-callback"

	// ToolKernelClientIDPrefix followed by the workspace ID is the public
	// IdP client a workspace's kernels authorize and refresh as. It must
	// equal the control plane's DataplaneKernelClientID.
	ToolKernelClientIDPrefix = "dataplane-kernel-"
)
