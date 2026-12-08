package domain

import (
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"
)

// Observe keeps each account's latest use with that use's IP, and never
// moves one backwards; Sorted orders the accounts by client ID.
func TestServiceAccountUse_ObserveKeepsLatest(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	m := ServiceAccountUse{}
	for _, u := range []clusterspec.ServiceAccountStatus{
		{ClientID: "svc-b", LastUsedAt: t0, LastUsedIP: "10.0.0.1"},
		{ClientID: "svc-a", LastUsedAt: t0.Add(time.Minute), LastUsedIP: "10.0.0.2"},
		{ClientID: "svc-b", LastUsedAt: t0.Add(time.Hour), LastUsedIP: "10.0.0.3"},
		{ClientID: "svc-a", LastUsedAt: t0, LastUsedIP: "10.0.0.4"},
		{ClientID: "svc-b", LastUsedAt: t0.Add(time.Hour), LastUsedIP: "10.0.0.5"},
	} {
		m.Observe(u)
	}
	got := m.Sorted()
	want := []clusterspec.ServiceAccountStatus{
		{ClientID: "svc-a", LastUsedAt: t0.Add(time.Minute), LastUsedIP: "10.0.0.2"},
		{ClientID: "svc-b", LastUsedAt: t0.Add(time.Hour), LastUsedIP: "10.0.0.3"},
	}
	if len(got) != len(want) {
		t.Fatalf("Sorted() = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].ClientID != want[i].ClientID || !got[i].LastUsedAt.Equal(want[i].LastUsedAt) || got[i].LastUsedIP != want[i].LastUsedIP {
			t.Errorf("Sorted()[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	if got := (ServiceAccountUse{}).Sorted(); len(got) != 0 {
		t.Errorf("empty Sorted() = %+v, want none", got)
	}
}
