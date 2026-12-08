// Package machine holds the auth gateway's machine-access backends: what the
// checker's machine path asks when a client such as dbt, a JDBC driver or a
// BI tool sends Basic credentials to a warehouse host.
//
// Accounts is the local credential check, app.CredentialVerifier: it checks
// a client's secret against the service accounts in the data plane's desired
// state, which carries only salted hashes, never a secret. It answers from
// memory, so a credential is checked on every request without a network
// call, and a disabled, rotated or expired credential is refused as soon as
// the desired state saying so reaches the gateway.
//
// The package is also the home of the other machine-access backends: the
// Keycloak token source that mints the tokens a machine client's requests
// are forwarded with, and the key those tokens are signed with.
package machine
