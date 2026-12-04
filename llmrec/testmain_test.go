package llmrec

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/dbtest"
)

// TestMain delegates to dbtest.Main, like the db, server, agent and evidence
// suites: it validates EnvDSN (must name the artex_test database), pins one
// connection and takes the cross-package advisory lock before running anything.
// The usage tests call db.Open, which re-applies the schema (DDL) and seeds on
// every call; without the lock that ran alongside whichever suite held it.
// There is no fail-open path: a bad or missing DSN stops the whole suite with
// exit code 1 instead of letting tests skip themselves.
func TestMain(m *testing.M) { os.Exit(dbtest.Main(m)) }
