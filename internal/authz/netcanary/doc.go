// Package netcanary measures, from inside the cluster, whether the
// NetworkPolicy that keeps every pod running users' code away from the
// catalog (Polaris) is enforced.
//
// Access rules are applied by the warehouses alone. A pod that reaches
// Polaris directly reads every table past them, so they are only worth
// anything while Polaris's ingress policy admits nothing but the pods
// meant to reach it. That policy fails open without a word on a cluster
// whose network plugin does not enforce NetworkPolicy, and nothing in the
// API server says whether one does. So it is measured:
//
//   - The probe (ProbeMain, the netpol-canary binary) runs in a pod whose
//     labels Polaris's ingress policy does not admit and whose own egress
//     to Polaris is open. Asked GET /probe, it dials Polaris and says
//     whether it connected: "reached" means nothing stops a pod Polaris
//     does not admit, "blocked" that something does.
//   - The Monitor, in the verifier, asks the probe every interval and, in
//     the same round, dials Polaris itself. The verifier is admitted to
//     Polaris, so its own dial must connect: that is what tells a canary
//     blocked by policy from a canary that could not connect because
//     Polaris is down. Enforcement is known only while both hold, and is
//     unknown, which refuses new access rules, until the first round in
//     which they do.
//
// What the probe dials is its own configuration, never anything a request
// says, so a caller of /probe learns only whether one fixed address is
// reachable from the canary, and cannot point it elsewhere.
//
// The verifier trusts the answer of whatever serves the canary's Service.
// Only a pod carrying the canary's labels is selected by it, and only the
// agent, which creates every pod that runs users' code with labels of its
// own choosing, can create pods with arbitrary labels. Users' code cannot
// while the Spark admission policy is on: it is what keeps the executor
// pods a Spark driver creates to spark- labels, and without it a driver
// could start a pod that poses as the canary. A pod that could pose as the
// canary and answer "blocked" falsely is therefore no less trusted than the
// agent that would have to create it.
package netcanary
