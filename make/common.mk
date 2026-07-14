# make/common.mk — variables shared across more than one plane's inner loop.
#
# Kept separate so each make/<plane>.mk stays close to standalone: at repo-split
# time (af9z.19) the still-relevant vars here travel with each plane's Makefile.
# Anything used by only ONE plane lives in that plane's file, not here.

# Local-kind cluster name — created by the harness (make/harness.mk) and
# referenced by both planes' `kind load image-archive --name` build steps.
CLUSTER_NAME := allodium

# Umbrella-chart parent dir — both planes' umbrellas live under here.
COMMON := deployments/common

# Per-tenant data-plane selector — set with TENANT=<name>; namespace tenant-<name>.
# Consumed by the data-plane inner loop and the cross-plane e2e, plus the
# control-plane dev-forward convenience (which tunnels a tenant's Polaris).
TENANT   ?=
NS_TENANT = tenant-$(TENANT)

# Workspace UUID issued by the control plane at enrollment; passed to the agent
# so the agentserver can match the gRPC connection to the workspaces row.
WORKSPACE_ID ?=
