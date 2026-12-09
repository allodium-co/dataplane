package symptom

import (
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/app/apptest"
	"github.com/allodium-co/dataplane/internal/domain"
)

func TestClusterSpecStoreConformsToTheSpecStorePort(t *testing.T) {
	apptest.SpecStoreConformance(t, func(t *testing.T, initial *domain.ClusterSpec) apptest.SpecStoreUnderTest {
		store, _ := newSpecStore(t)
		if err := store.ApplySpec(timeout(t, 30*time.Second), initial); err != nil {
			t.Fatalf("ApplySpec of the initial spec: %v", err)
		}
		return apptest.SpecStoreUnderTest{Store: store, SetSpec: store.ApplySpec}
	})
}
