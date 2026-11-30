package domain

import "errors"

// ErrInvalidSpec marks an error that refuses a workload spec for its own
// values: what the control plane asked for, not the agent's config or the
// cluster's state. The agent will never run such a spec, and a workload
// already running from it runs the refused value, so a refusal is acted on
// where an error from a check that could not run is not.
var ErrInvalidSpec = errors.New("invalid spec")
