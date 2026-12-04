package server

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/taskprofile"
)

// fakeScopeSource 是内存版 guard.ScopeSource：返回一行 cidr=10.0.0.0/8。
type fakeScopeSource struct{ rows []intercept.ScopeRow }

func (f fakeScopeSource) ListTaskScope(int64) ([]intercept.ScopeRow, error) {
	return f.rows, nil
}

// createProfileTask 在隔离库建一个任务；profile 为空即老任务。返回任务 id 与清理。
func createProfileTask(t *testing.T, pg *db.DB, profile string) int64 {
	t.Helper()
	task, err := pg.CreateTaskWithOptions("scope policy fixture", "goal", db.TaskCreateOptions{Profile: profile})
	if err != nil {
		t.Fatalf("create task (profile=%q): %v", profile, err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	return task.ID
}

// gateBlocked 用公开的 PreToolUse 入口跑一次闸门，返回 (block, msg)。
func gateBlocked(t *testing.T, pg *db.DB, taskID int64, ctx context.Context) (bool, string) {
	t.Helper()
	pol := scopePolicyFor(pg, taskID)
	g := guard.NewWithScope(nil, fakeScopeSource{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}, pol, nil)
	if ctx == nil {
		ctx = context.Background()
	}
	taskCtx := intercept.WithTaskContext(ctx, strconv.FormatInt(taskID, 10), "", nil)
	block, msg, _ := g.Hooks().PreToolUse(taskCtx, "Bash", []byte(`{"command":"curl http://10.0.0.5/"}`))
	return block, msg
}

// TestScopePolicyFailsClosedWhenProfileUnavailable 钉住 R6：判据是 GetTaskProfile 的
// 档位 key，不是 ctx。已挂档位而策略取不到 → 返回错误 → 闸门 block；老任务 → nil,nil
// → 放行；任务行已不在（ErrNoRows）时，ctx 上有 Runtime → 错误 → block，没有 → nil,nil。
func TestScopePolicyFailsClosedWhenProfileUnavailable(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	// 造一份 src 档的 Runtime，供 c1/d 的 ctx 使用。
	srcDef, err := taskprofile.Load("src")
	if err != nil {
		t.Fatalf("load src: %v", err)
	}
	srcRuntime := taskprofile.RuntimeFromDefinition(srcDef)

	t.Run("a_mounted_profile_no_runtime_errors", func(t *testing.T) {
		id := createProfileTask(t, pg, "src")
		if _, err := pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
			t.Fatalf("corrupt snapshot: %v", err)
		}
		// 策略回调（无 Runtime）必须返回非 nil error，不能 nil,nil。
		pol := scopePolicyFor(pg, id)
		p, err := pol(context.Background())
		if err == nil {
			t.Fatalf("expected error when snapshot unavailable and no runtime, got policy=%+v", p)
		}
		block, msg := gateBlocked(t, pg, id, nil)
		if !block {
			t.Fatal("gate must block when policy unavailable (no runtime)")
		}
		if !strings.Contains(msg, "档位") {
			t.Fatalf("block message should mention 档位: %q", msg)
		}
	})

	t.Run("b_old_task_nil_nil_passes", func(t *testing.T) {
		// 真·老任务：profile=''（GetTaskProfile 返回 Key==""）。注意 CreateTaskWithOptions
		// 会把空 Profile 归一成 general（NormalizeTaskProfile），所以这里建完再显式清空
		// profile 列，造出「未挂档位」的行。
		id := createProfileTask(t, pg, "src")
		if _, err := pg.Exec(`UPDATE tasks SET profile='', profile_snapshot='{}'::jsonb, mode='standard' WHERE id=$1`, id); err != nil {
			t.Fatalf("clear profile: %v", err)
		}
		pol := scopePolicyFor(pg, id)
		p, err := pol(context.Background())
		if err != nil {
			t.Fatalf("old task must return nil,nil error, got %v", err)
		}
		if p != nil {
			t.Fatalf("old task must return nil policy, got %+v", p)
		}
		block, msg := gateBlocked(t, pg, id, nil)
		if block {
			t.Fatalf("old task must pass, got block: %s", msg)
		}
	})

	t.Run("c1_err_no_rows_with_runtime_errors", func(t *testing.T) {
		id := createProfileTask(t, pg, "src")
		if err := pg.DeleteTask(id); err != nil {
			t.Fatalf("delete task: %v", err)
		}
		// GetTaskProfile 现在返回 sql.ErrNoRows；ctx 上有 Runtime → 必须返回错误。
		ctx := taskprofile.WithRuntime(context.Background(), srcRuntime)
		pol := scopePolicyFor(pg, id)
		p, err := pol(ctx)
		if err == nil {
			t.Fatalf("ErrNoRows with runtime must error, got policy=%+v", p)
		}
		block, msg := gateBlocked(t, pg, id, ctx)
		if !block {
			t.Fatalf("ErrNoRows with runtime must block, got pass: %s", msg)
		}
	})

	t.Run("c2_err_no_rows_without_runtime_passes", func(t *testing.T) {
		id := createProfileTask(t, pg, "src")
		if err := pg.DeleteTask(id); err != nil {
			t.Fatalf("delete task: %v", err)
		}
		pol := scopePolicyFor(pg, id)
		p, err := pol(context.Background())
		if err != nil {
			t.Fatalf("ErrNoRows without runtime must stay nil,nil, got %v", err)
		}
		if p != nil {
			t.Fatalf("ErrNoRows without runtime must return nil policy, got %+v", p)
		}
		block, msg := gateBlocked(t, pg, id, nil)
		if block {
			t.Fatalf("ErrNoRows without runtime must pass, got block: %s", msg)
		}
	})

	t.Run("d_mounted_profile_runtime_fallback", func(t *testing.T) {
		id := createProfileTask(t, pg, "src")
		if _, err := pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
			t.Fatalf("corrupt snapshot: %v", err)
		}
		ctx := taskprofile.WithRuntime(context.Background(), srcRuntime)
		pol := scopePolicyFor(pg, id)
		p, err := pol(ctx)
		if err != nil {
			t.Fatalf("runtime fallback must not error, got %v", err)
		}
		if p == nil {
			t.Fatal("runtime fallback must return non-nil policy")
		}
		if p.OutOfScopeAction != "deny" {
			t.Fatalf("runtime fallback policy OutOfScopeAction = %q, want deny", p.OutOfScopeAction)
		}
	})
}

// ---- 安全复核修复（任务 15 收尾）：换到更严档 + 快照坏掉时，范围策略不许拿旧档 Runtime 放宽 ----

// TestScopePolicyNoWidenByStaleRuntime 复核问题 3 的闸门侧：库里已换到 redteam（out_of_scope=ask），
// 快照被写坏，ctx 上还挂着 general（out_of_scope=record）的旧 Runtime。此前 scopePolicyFor 在读库
// 失败时无条件回落 ctx Runtime，于是 out-of-scope 的主机被按 record 放行——「换到更严的档不会
// 变宽」直接失效。期望：回落只允许在「ctx Runtime 的 key 与库里 profile 列一致」时发生，否则
// 返回错误（闸门 fail-closed 拒绝）。
func TestScopePolicyNoWidenByStaleRuntime(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	id := createProfileTask(t, pg, "general")
	if _, err := pg.Exec(`UPDATE tasks SET profile='redteam', profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatalf("换档并破坏快照: %v", err)
	}
	generalDef, err := taskprofile.Load("general")
	if err != nil {
		t.Fatal(err)
	}
	staleCtx := taskprofile.WithRuntime(context.Background(), taskprofile.RuntimeFromDefinition(generalDef))

	pol := scopePolicyFor(pg, id)
	p, perr := pol(staleCtx)
	if perr == nil {
		t.Fatalf("库里已换到 redteam 且快照坏掉时，回落旧 general Runtime 等于把 out_of_scope 从 ask 放宽成 record；policy=%+v", p)
	}
	block, msg := gateBlocked(t, pg, id, staleCtx)
	if !block {
		t.Fatalf("换到更严档后范围外调用未被拦（策略按旧档放行），msg=%q", msg)
	}

	// 反向：同一档位（profile 列仍是 redteam）快照坏掉时，ctx 上的 redteam Runtime 仍可兜底
	// （§10.7：用本进程最后一次的快照）。
	if _, err := pg.Exec(`UPDATE tasks SET profile='redteam', profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	redDef, err := taskprofile.Load("redteam")
	if err != nil {
		t.Fatal(err)
	}
	sameKeyCtx := taskprofile.WithRuntime(context.Background(), taskprofile.RuntimeFromDefinition(redDef))
	p2, err2 := pol(sameKeyCtx)
	if err2 != nil || p2 == nil {
		t.Fatalf("同一档位的缓存兜底仍应放行（§10.7），got p=%+v err=%v", p2, err2)
	}
	if p2.OutOfScopeAction != "ask" {
		t.Fatalf("兜底策略 OutOfScopeAction = %q，want ask", p2.OutOfScopeAction)
	}
}
