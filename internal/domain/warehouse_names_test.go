package domain

import "testing"

func TestWarehouseServiceName(t *testing.T) {
	tests := []struct{ id, want string }{
		{id: "wh-abc12345", want: "trino-wh-abc12"},
		{id: "12345678", want: "trino-12345678"},
		{id: "123456789", want: "trino-12345678"},
		{id: "short", want: "trino-short"},
		{id: "", want: "trino-"},
	}
	for _, tc := range tests {
		if got := WarehouseServiceName(tc.id); got != tc.want {
			t.Errorf("WarehouseServiceName(%q) = %q, want %q", tc.id, got, tc.want)
		}
	}
}
