package server

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/dbtest"
)

// TestMain delegates to dbtest.Main: it validates EnvDSN (must name the
// artex_test database), pins one connection and takes the cross-package
// advisory lock (shared with the db, agent and evidence suites) before running
// anything. There is no fail-open path: a bad or missing DSN stops the whole
// suite with exit code 1 instead of letting tests skip themselves.
func TestMain(m *testing.M) { os.Exit(dbtest.Main(m)) }
