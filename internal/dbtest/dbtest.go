// Package dbtest 是 DB 测试的隔离守卫内核：测试只认环境变量 ARTEX_PG_DSN 里的连接串，
// 库名不是 artex_test 就直接失败，绝不回退到 config.json（那条回退正是要堵的洞）。
// 各包的 TestMain 写 `os.Exit(dbtest.Main(m))`，各测试的 fixture 用 `dbtest.DSN(t)`。
package dbtest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver
)

const (
	// EnvDSN 是测试唯一认的连接串来源。
	EnvDSN = "ARTEX_PG_DSN"
	// TestDBName 是测试唯一允许连的库名。
	TestDBName = "artex_test"
	// AdvisoryLockKey is the cross-package test-suite lock, shared with the
	// hand-written TestMains it replaces (db / agent / server).
	AdvisoryLockKey int64 = 7337741002
	// EnvLockWait is a test-only override for the advisory-lock wait bound. It
	// exists so a test can prove the lock-failure exit returns 1 without waiting
	// out the real 20-minute budget: a test holds AdvisoryLockKey on a sibling
	// connection, sets EnvLockWait to a sub-second value, and asserts Main refuses
	// promptly. Unset/invalid leaves lockWaitTimeout in force for real suites.
	EnvLockWait = "ARTEX_DBTEST_LOCK_WAIT"
)

// connectTimeout bounds dialing the test database, so a database that is down
// fails the suite promptly. It deliberately does NOT bound the advisory-lock
// wait: see Main.
const connectTimeout = 30 * time.Second

// lockWaitTimeout bounds how long a package waits for the cross-package test
// lock. Waiting is normal, not a hang: `go test` runs packages in parallel and
// every DB package takes the same key, so the last one in line waits for all
// the others. On the baseline a single suite takes db 56.7s, server 158.2s and
// agent 166.6s (samples/wf-logs/baseline-gotest.log:14, :742954, :742985), so
// four suites ahead of us already exceed 9 minutes. 20 minutes covers a full
// queue with room to spare while staying under the wrapper's per-package
// `-timeout 30m` (scripts/artex-wf.py:236-237).
const lockWaitTimeout = 20 * time.Minute

var (
	// ErrMissingDSN means EnvDSN is unset or blank.
	ErrMissingDSN = errors.New(EnvDSN + " is unset or blank")
	// ErrNotTestDatabase means EnvDSN points at some database other than TestDBName.
	ErrNotTestDatabase = errors.New("dsn does not name the " + TestDBName + " database")
)

// DBName parses dsn and reports the database it names. It only reports parse
// errors: a DSN for the production database parses fine and returns "artex".
// The database-name verdict lives in ResolveDSN, so probes must assert against
// ResolveDSN, never against DBName.
func DBName(dsn string) (string, error) {
	cfg, err := pgconn.ParseConfig(dsn)
	if err != nil {
		return "", fmt.Errorf("parsing dsn: %w", err)
	}
	return cfg.Database, nil
}

// ResolveDSN validates a raw connection string and returns it ready to hand to
// pgx. A blank value yields ErrMissingDSN; a database other than TestDBName
// yields ErrNotTestDatabase; a DSN that does not parse passes the parse error
// through unchanged so callers can tell a guard verdict apart from a typo.
func ResolveDSN(raw string) (string, error) {
	dsn := strings.TrimSpace(raw)
	if dsn == "" {
		return "", fmt.Errorf("%s must point at the %s database: %w", EnvDSN, TestDBName, ErrMissingDSN)
	}

	name, err := DBName(dsn)
	if err != nil {
		return "", fmt.Errorf("%s: %w", EnvDSN, err)
	}
	if name != TestDBName {
		return "", fmt.Errorf("%s must point at the %s database, not %q: %w", EnvDSN, TestDBName, name, ErrNotTestDatabase)
	}
	return dsn, nil
}

// DSN returns the validated connection string from EnvDSN. It fails the test
// when the guard rejects the environment; it never skips and never falls back
// to config.json.
func DSN(t testing.TB) string {
	t.Helper()
	dsn, err := ResolveDSN(os.Getenv(EnvDSN))
	if err != nil {
		t.Fatalf("refusing to run: %v", err)
	}
	return dsn
}

// QueryRower is the slice of database/sql a pool needs to answer
// "which database am I connected to". *sql.DB and *sql.Tx both satisfy it.
type QueryRower interface {
	QueryRow(query string, args ...any) *sql.Row
}

// CheckDatabaseName is the pure verdict behind AssertCurrentDatabase: it turns
// the (name, err) pair of `SELECT current_database()` into an error. It exists as
// a separate function so the verdict is unit-testable without a database.
func CheckDatabaseName(name string, err error) error {
	if err != nil {
		return fmt.Errorf("querying current_database(): %w", err)
	}
	if name != TestDBName {
		return fmt.Errorf("connected to database %q, not %s: %w", name, TestDBName, ErrNotTestDatabase)
	}
	return nil
}

// AssertCurrentDatabase fails the test unless the pool behind q is really bound
// to TestDBName. ResolveDSN only reads the DSN text; a fixture that opened its
// own pool (NewManager / db.Open) must also prove the live session landed on the
// test database, so a run whose EnvDSN was pointed at the production database
// cannot pass by accident.
func AssertCurrentDatabase(t testing.TB, q QueryRower) {
	t.Helper()
	var name string
	err := q.QueryRow(`SELECT current_database()`).Scan(&name)
	if err := CheckDatabaseName(name, err); err != nil {
		t.Fatalf("refusing to run: %v", err)
	}
}

// Main is the body of every DB TestMain: it validates the environment, pins one
// connection, takes the cross-package advisory lock on it and only then runs the
// suite. Every failure path prints the reason to stderr and returns 1 without
// running a single test — there is no fail-open path.
//
// It carries four `return 1` sites but only three are reachable: the sql.Open
// one cannot fire with the pgx driver this package blank-imports (see the
// comment on that branch), so the reachable refusals are the DSN verdict, the
// dial (Conn) and the advisory lock. All three live under the plan-gated name
// TestMainRefusesToRunWithoutTestDatabase: it covers the first two directly and
// the third as its "advisory lock unavailable" subtest (the plan gates select
// tests by -run regex, so a separately named test would sit outside them).
// Together that is 3/3, not 4/4.
func Main(m *testing.M) int {
	dsn, err := ResolveDSN(os.Getenv(EnvDSN))
	if err != nil {
		fmt.Fprintf(os.Stderr, "dbtest: %v\n", err)
		return 1
	}

	// pgx's stdlib driver implements driver.DriverContext, so sql.Open hands the
	// DSN to OpenConnector and never dials or parses it
	// (jackc/pgx/v5/stdlib sql.go:335-337 always returns a nil error). This check
	// is therefore unreachable with the driver this package blank-imports; it is
	// kept only so a future non-DriverContext driver cannot silently pass. The
	// dial itself happens at sqlDB.Conn below, which is where failures show up.
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dbtest: opening %s: %v\n", EnvDSN, err)
		return 1
	}
	defer sqlDB.Close() //nolint:errcheck

	dialCtx, cancelDial := context.WithTimeout(context.Background(), connectTimeout)
	defer cancelDial()

	// The session-level lock must stay on one checked-out connection: running
	// pg_advisory_lock through *sql.DB lets the later unlock land on a different
	// pooled session (see db/db.go:59-61).
	conn, err := sqlDB.Conn(dialCtx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dbtest: connecting to the %s database: %v\n", TestDBName, err)
		return 1
	}
	defer conn.Close() //nolint:errcheck

	// Waiting for this lock is legitimate work, not a hang: every DB package
	// takes the same key while `go test` runs packages in parallel, and a single
	// suite takes 56-167s on the baseline (db 56.7s, server 158.2s, agent 166.6s).
	// Budget for the whole queue instead of the dial timeout, which is why
	// connectTimeout must not be reused here — a 30s cap would fail the second
	// package in line.
	//
	// EnvLockWait overrides the bound for tests only (see its doc comment): an
	// unset or unparseable value leaves lockWaitTimeout in force, so real suites
	// always get the full cross-package budget.
	lockWait := lockWaitTimeout
	if v := strings.TrimSpace(os.Getenv(EnvLockWait)); v != "" {
		if d, perr := time.ParseDuration(v); perr == nil && d > 0 {
			lockWait = d
		}
	}
	lockCtx, cancelLock := context.WithTimeout(context.Background(), lockWait)
	defer cancelLock()

	if _, err := conn.ExecContext(lockCtx, `SELECT pg_advisory_lock($1)`, AdvisoryLockKey); err != nil {
		fmt.Fprintf(os.Stderr, "dbtest: advisory lock %d: %v\n", AdvisoryLockKey, err)
		return 1
	}
	defer func() {
		if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, AdvisoryLockKey); err != nil {
			fmt.Fprintf(os.Stderr, "dbtest: advisory unlock %d: %v\n", AdvisoryLockKey, err)
		}
	}()

	return m.Run()
}
