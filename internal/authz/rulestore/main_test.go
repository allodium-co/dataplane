package rulestore

import (
	"os"
	"testing"

	"github.com/allodium-co/dataplane/internal/pgtest"
)

func TestMain(m *testing.M) {
	os.Exit(pgtest.Main(m))
}
