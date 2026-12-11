package domain

import (
	"testing"

	"github.com/allodium-co/contract/tokenclaims"
)

func TestIsWarehouseHost(t *testing.T) {
	for host, want := range map[string]bool{
		"wh-abc123.dp.example.com":       true,
		"WH-ABC123.DP.EXAMPLE.COM":       true,
		"wh-abc123.dp.example.com:443":   true,
		"wh-abc123.dp.example.com.":      true,
		"wh-abc123.dp.example.com.:8443": true,
		"wh-":                            true,
		"wh-abc123":                      true,
		"catalog.dp.example.com":         false,
		"query-log.dp.example.com":       false,
		"t-abc123.dp.example.com":        false,
		"k-abc123.dp.example.com":        false,
		"acme.app.allodium.io":           false,
		"dp.example.com":                 false,
		"w-abc123.dp.example.com":        false,
		"whabc123.dp.example.com":        false,
		"catalog.wh-abc123.example.com":  false,
		"":                               false,
	} {
		if got := IsWarehouseHost(host); got != want {
			t.Errorf("IsWarehouseHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// Only a token naming compute:user, compute:manager or workspace:admin
// reaches a warehouse host; every other host is left to the other checks.
func TestCheckComputeRole(t *testing.T) {
	cases := []struct {
		name  string
		host  string
		roles []string
		want  Reason
	}{
		{name: "compute:user", host: testHost, roles: []string{string(tokenclaims.RoleComputeUser)}},
		{name: "compute:manager", host: testHost, roles: []string{string(tokenclaims.RoleComputeManager)}},
		{name: "workspace:admin", host: testHost, roles: []string{string(tokenclaims.RoleWorkspaceAdmin)}},
		{name: "compute:user among others", host: testHost, roles: []string{"workspace:viewer", string(tokenclaims.RoleComputeUser)}},
		{name: "upper-case host", host: "WH-ABC123.DP.EXAMPLE.COM:443", roles: []string{string(tokenclaims.RoleComputeUser)}},
		{name: "no roles", host: testHost, want: ReasonComputeRoleRequired},
		{name: "empty roles", host: testHost, roles: []string{}, want: ReasonComputeRoleRequired},
		{name: "workspace:viewer", host: testHost, roles: []string{"workspace:viewer"}, want: ReasonComputeRoleRequired},
		{name: "compute:monitor", host: testHost, roles: []string{string(tokenclaims.RoleComputeMonitor)}, want: ReasonComputeRoleRequired},
		{name: "legacy admin name", host: testHost, roles: []string{"workspace_admin"}, want: ReasonComputeRoleRequired},
		{name: "near miss", host: testHost, roles: []string{"Compute:User", "compute:", "compute:users", "compute"}, want: ReasonComputeRoleRequired},
		{name: "upper-case host, no roles", host: "WH-ABC123.DP.EXAMPLE.COM.", want: ReasonComputeRoleRequired},
		{name: "catalog host, no roles", host: "catalog.dp.example.com"},
		{name: "query-log host, no roles", host: "query-log.dp.example.com"},
		{name: "tool host, no roles", host: "t-abc123.dp.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckComputeRole(Request{Host: tc.host}, AccessToken{Roles: tc.roles})
			wantReason(t, err, tc.want)
			if tc.want != "" && CauseOf(err) != "" {
				t.Fatalf("cause = %q, want none: the reason says it all", CauseOf(err))
			}
		})
	}
}
