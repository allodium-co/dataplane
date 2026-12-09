package app_test

import (
	"testing"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/app/apptest"
	"github.com/allodium-co/dataplane/internal/domain"
)

func TestMockSpecStoreConformsToTheSpecStorePort(t *testing.T) {
	apptest.SpecStoreConformance(t, func(_ *testing.T, initial *domain.ClusterSpec) apptest.SpecStoreUnderTest {
		store, setSpec := app.NewMockSpecStoreForConformance(initial)
		return apptest.SpecStoreUnderTest{Store: store, SetSpec: setSpec}
	})
}
