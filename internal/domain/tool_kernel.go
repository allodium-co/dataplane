package domain

const (
	ToolIdentityContainerName = "identity"
	ToolIdentityPortName      = "identity"
	ToolIdentityHostPrefix    = "k-"

	ToolKernelPathPrefix     = "/_allodium/kernel/"
	ToolKernelLoginPath      = ToolKernelPathPrefix + "login"
	ToolKernelCallbackPath   = ToolKernelPathPrefix + "callback"
	ToolKernelPopupLoginPath = ToolKernelPathPrefix + "popup-login"
	ToolKernelStatusPath     = ToolKernelPathPrefix + "status"

	ToolKernelCallbackHostLabel = "tools-callback"

	ToolKernelClientIDPrefix = "dataplane-kernel-"
)

func ToolIdentityHostLabel(sessionID string) string {
	return ToolIdentityHostPrefix + sessionID
}

func ToolKernelClientID(workspaceID string) string {
	return ToolKernelClientIDPrefix + workspaceID
}
