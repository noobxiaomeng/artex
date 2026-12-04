package dbtest

// This file holds the self-proof helpers the DB test packages use to show that
// their TestMain really is wired to Main, and that their fixtures really fail
// instead of skipping. Every helper re-runs the current test binary as a child
// process and observes it from the outside, because the only way to see "the
// suite never started" or "the test failed rather than skipped" is to watch a
// process exit.
//
// These are test-only helpers, but they live in the package (not in a _test.go
// file) so the other packages can import them. They import only the standard
// library and testing; no production package imports internal/dbtest.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The probe DSNs deliberately avoid the production database. A correctly wired
// guard rejects the first one while parsing and never dials; a mis-wired
// package that tries to dial the second cannot reach anything (127.0.0.1:1), so
// no probe can touch production under any implementation.
const (
	probeNonTestDSN         = "postgres://dbtest:probe@127.0.0.1:1/artex?sslmode=disable&connect_timeout=1"
	probeUnreachableTestDSN = "postgres://dbtest:probe@127.0.0.1:1/artex_test?sslmode=disable&connect_timeout=1"
)

// guardPrefix starts every line Main prints when it refuses to run. The probes
// use it to tell a guard verdict apart from an unrelated crash.
const guardPrefix = "dbtest:"

// ProveMainStopsSuiteWithoutDSN proves the calling package's TestMain goes
// through Main: with EnvDSN removed the whole package runs zero tests.
//
// The verdict is the exit code: exactly 1 is Main's refusal code (0 means the
// TestMain still falls through to m.Run(), 2 means a panic). The output must
// name both EnvDSN and TestDBName, which only the guard does — the old
// config.json fallback path mentioned EnvDSN alone.
func ProveMainStopsSuiteWithoutDSN(t testing.TB) {
	t.Helper()
	out, code := child(t, "^$", "")
	shown := indent(out)
	switch {
	case code == 0:
		t.Fatalf("removing %s left the child at exit 0: TestMain does not call Main. child output:\n%s", EnvDSN, shown)
	case code != 1:
		t.Fatalf("removing %s left the child at exit code %d (Main only returns 1): the failure does not come from Main. child output:\n%s",
			EnvDSN, code, shown)
	case !strings.Contains(out, EnvDSN) || !strings.Contains(out, TestDBName):
		t.Fatalf("removing %s made the child exit 1, but its output names neither %s and %s together: the guard did not reject it. child output:\n%s",
			EnvDSN, EnvDSN, TestDBName, shown)
	}
}

// ProveMainRefusesNonTestDatabase proves the calling package's TestMain refuses
// a database other than TestDBName. The child runs with -test.run=^$, so
// whether it exits 1 depends entirely on TestMain running before the suite.
func ProveMainRefusesNonTestDatabase(t testing.TB) {
	t.Helper()
	out, code := child(t, "^$", probeNonTestDSN)
	shown := indent(out)
	if code != 1 {
		t.Fatalf("%s pointing at a non-%s database left the child at exit code %d (Main's refusal code is exactly 1). child output:\n%s",
			EnvDSN, TestDBName, code, shown)
	}
	if !strings.Contains(out, TestDBName) {
		t.Fatalf("%s pointing at a non-%s database made the child exit 1, but its output does not name %s: the database guard did not reject it. child output:\n%s",
			EnvDSN, TestDBName, TestDBName, shown)
	}
}

// ProveRefusesMissingDSN proves "this layer refuses to run without EnvDSN"
// for a package that has no TestMain of its own (the fixture calls DSN(t)).
func ProveRefusesMissingDSN(t testing.TB, testName string) {
	t.Helper()
	out, code := child(t, "^"+testName+"$", "")
	shown := indent(out)
	if code == 0 {
		t.Fatalf("removing %s left the child at exit 0: this layer does not refuse (it still skips, or still runs). child output:\n%s",
			EnvDSN, shown)
	}
	if !strings.Contains(out, EnvDSN) || !strings.Contains(out, TestDBName) {
		t.Fatalf("removing %s made the child exit %d, but its output names neither %s and %s together: the guard did not reject it. child output:\n%s",
			EnvDSN, code, EnvDSN, TestDBName, shown)
	}
}

// ProveRefusesNonTestDatabase proves EnvDSN pointing at some other database
// makes this layer refuse to run. It is the test-level twin of
// ProveMainRefusesNonTestDatabase, for packages without a TestMain.
//
// The TestDBName assertion rules out "dialled the database and only failed
// because it was unreachable": that failure message never names TestDBName.
func ProveRefusesNonTestDatabase(t testing.TB, testName string) {
	t.Helper()
	out, code := child(t, "^"+testName+"$", probeNonTestDSN)
	shown := indent(out)
	if code == 0 {
		t.Fatalf("%s pointing at a non-%s database left the child at exit 0: this layer does not refuse. child output:\n%s",
			EnvDSN, TestDBName, shown)
	}
	if !strings.Contains(out, TestDBName) {
		t.Fatalf("%s pointing at a non-%s database made the child exit %d, but its output does not name %s: the database guard did not reject it. child output:\n%s",
			EnvDSN, TestDBName, code, TestDBName, shown)
	}
}

// ProveRefusesUnreachableTestDB proves testName cannot silently pass when
// EnvDSN names TestDBName but the host is unreachable.
//
// Before the guard, the old TestMains fell through to m.Run() after a failed
// dial, so such a run ended in a skip and exit code 0; with Main in front it
// ends in exit code 1 with the guard's reason on stderr and zero tests run.
//
// It does NOT reach testName's own failure path: Main returns 1 at the dial,
// before m.Run(), so a t.Skipf inside testName and a t.Fatalf there are
// indistinguishable from outside (contract ruling 6). The t.Skipf → t.Fatalf
// change inside a test body is covered by code review, not by this probe.
func ProveRefusesUnreachableTestDB(t testing.TB, testName string) {
	t.Helper()
	out, code := child(t, "^"+testName+"$", probeUnreachableTestDSN)
	shown := indent(out)
	if code == 0 {
		t.Fatalf("%s naming %s but unreachable left the child at exit 0: the suite still skips through. child output:\n%s",
			EnvDSN, TestDBName, shown)
	}
	if !strings.Contains(out, guardPrefix) || !strings.Contains(out, TestDBName) {
		t.Fatalf("%s naming %s but unreachable made the child exit %d, but its output carries no %q verdict naming %s: the failure does not come from the guard. child output:\n%s",
			EnvDSN, TestDBName, code, guardPrefix, TestDBName, shown)
	}
	if strings.Contains(out, "--- FAIL: ") || strings.Contains(out, "--- PASS: ") {
		t.Fatalf("%s naming %s but unreachable made the child run tests before refusing; the guard must stop the suite before m.Run(). child output:\n%s",
			EnvDSN, TestDBName, shown)
	}
}

// child runs the current test binary as a child process. An empty dsn removes
// EnvDSN from the child's environment; otherwise EnvDSN is set to that value.
// ARTEX_CONFIG always points at a file that does not exist, which blocks the
// "wired to the wrong helper → db.DSN() falls back to config.json" path: a
// mis-wired package would otherwise connect to the production database and the
// probe would pass for the wrong reason.
func child(t testing.TB, pattern, dsn string) (string, int) {
	t.Helper()
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == EnvDSN || name == "ARTEX_CONFIG" {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "ARTEX_CONFIG="+filepath.Join(t.TempDir(), "absent.json"))
	if dsn != "" {
		env = append(env, EnvDSN+"="+dsn)
	}
	cmd := exec.Command(os.Args[0], "-test.run="+pattern, "-test.count=1")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	ee, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("starting the child process: %v", err)
	}
	return string(out), ee.ExitCode()
}

// indent prefixes every non-empty line of the child output. The wrapper's
// FAIL_RE / PKG_OK_RE / TERM_RE are anchored at the start of a line
// (scripts/artex-wf.py:199-206), so an unindented child "--- FAIL" or "ok" line
// would be counted as the parent package's own result.
func indent(out string) string {
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	for i, ln := range lines {
		if ln != "" {
			lines[i] = "    child| " + ln
		}
	}
	return strings.Join(lines, "\n")
}
