package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/jackc/pgx/v5/pgconn"
)

type schemaExecFunc func(context.Context, string, ...any) (sql.Result, error)

func (f schemaExecFunc) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return f(ctx, query, args...)
}

func TestApplySchemaRetriesOnlyDeadlocks(t *testing.T) {
	deadlockAttempts := 0
	delays := []time.Duration{}
	err := applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		deadlockAttempts++
		if deadlockAttempts < 3 {
			return nil, &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}
		}
		return nil, nil
	}), func(delay time.Duration) {
		delays = append(delays, delay)
	})
	if err != nil {
		t.Fatal(err)
	}
	if deadlockAttempts != 3 {
		t.Fatalf("schema attempts=%d, want 3", deadlockAttempts)
	}
	if len(delays) != 2 || delays[0] != schemaDeadlockRetryDelays[0] || delays[1] != schemaDeadlockRetryDelays[1] {
		t.Fatalf("schema retry delays=%v", delays)
	}

	nonRetryable := errors.New("permission denied")
	nonRetryableAttempts := 0
	err = applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		nonRetryableAttempts++
		return nil, nonRetryable
	}), func(time.Duration) {
		t.Fatal("non-deadlock error must not be retried")
	})
	if !errors.Is(err, nonRetryable) || nonRetryableAttempts != 1 {
		t.Fatalf("non-retryable result: attempts=%d err=%v", nonRetryableAttempts, err)
	}
}

// testDSN returns the validated test connection string. It never skips and
// never falls back to config.json: a missing or wrong-target ARTEX_PG_DSN fails
// the test (and TestMain already stopped the suite before it got here).
func testDSN(t *testing.T) string {
	t.Helper()
	return dbtest.DSN(t)
}

// TestDBFixtureRefusesUnreachableDB 盯的是「DSN 指对库名但主机连不上」这一格：套件必须以
// 退出码 1 收场，而不是「什么都没跑」的 0。
//
// 探针能证明的只到拨号那一刻：dbtest.Main 在 sqlDB.Conn 失败处就返回 1，早于 m.Run()
// （internal/dbtest/prove.go 的同名注释自述同一事实，契约裁定 6），所以测试体里写的是
// t.Skipf 还是 t.Fatalf，从进程外面看没有区别。**testDSN 与 TestOpenSeed 两条路径都
// 不再有 Skip**——这个改动靠读代码核对（testDSN 直通 dbtest.DSN，后者 Fatal 不 Skip；
// TestOpenSeed 的 Open 失败是 t.Fatalf），不要指望本探针能证它。
func TestDBFixtureRefusesUnreachableDB(t *testing.T) {
	dbtest.ProveRefusesUnreachableTestDB(t, "TestOpenSeed")
}

// TestOpenSeed opens the live dev PG, applies schema, seeds, and verifies the
// builtin agents + their variable catalog exist. Fails (never skips) when PG is
// unreachable: a database that is down must not turn the suite into a green no-op.
func TestOpenSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer d.Close()

	wantAgents := len(builtinAgents)
	var agents int
	if err := d.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("want %d builtin agents, got %d", wantAgents, agents)
	}

	// planner should have at least its seeded catalog vars
	wantPlannerVars := 0
	for _, a := range builtinAgents {
		if a.key == "planner" {
			wantPlannerVars = len(a.vars)
			break
		}
	}
	var plannerVars int
	if err := d.QueryRow(`
SELECT count(*) FROM agent_prompt_vars v
JOIN agents a ON a.id = v.agent_id
WHERE a.key = 'planner'`).Scan(&plannerVars); err != nil {
		t.Fatal(err)
	}
	if plannerVars < wantPlannerVars {
		t.Fatalf("want at least %d planner vars, got %d", wantPlannerVars, plannerVars)
	}

	// re-open must be idempotent (no duplicate agents)
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer d2.Close()
	if err := d2.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("after re-open want %d agents, got %d", wantAgents, agents)
	}
}
