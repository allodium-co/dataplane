package domain

// A tool session's kernel identity lets code in the user's notebook act as
// that user against the warehouses. A sidecar container in the session's pod,
// the identity container, generates the pod's DPoP key at start and holds it
// and the owner's refresh token, which is bound to that key, on a volume the
// tool container does not mount. The kernel asks it, over the pod's loopback,
// for an access token and a fresh proof per request, so user code never holds
// the key or the refresh token.
//
// The names below are a contract between the agent's pod and route
// renderers, the verifier, the tool image's identity sidecar and the compute
// chart's NetworkPolicies.
const (
	// ToolIdentityContainerName names the identity sidecar container.
	ToolIdentityContainerName = "identity"
	// ToolIdentityPortName names the identity container's browser-facing
	// port on the pod and the Service. The gateway routes ToolKernelPathPrefix
	// on the session's tool host to it, and the static tool NetworkPolicy
	// admits the gateway to it.
	ToolIdentityPortName = "identity"

	// ToolKernelPathPrefix is the path prefix on a tool host that the gateway
	// routes to the identity container instead of the tool, after the same
	// cookie and owner check as every other request to that host.
	ToolKernelPathPrefix = "/_allodium/kernel/"
	// ToolKernelLoginPath starts the kernel's sign-in: the identity container
	// answers it with a redirect to the IdP's authorization endpoint. A
	// redeemed sign-in code lands here, so every sign-in from the workspace
	// also signs the kernel in.
	ToolKernelLoginPath = ToolKernelPathPrefix + "login"
	// ToolKernelCallbackPath receives the IdP's authorization code (or
	// error) and state, bounced there from the callback host.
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
