package db

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// TaskLLMSpend 聚合一个任务名下的计量行：token = 输入 + 输出，调用 = 行数；给了切口就只算切口之前的行。
func TestTaskLLMSpend(t *testing.T) {
	d, _ := idleClockTask(t)
	profile := "budget-spend-" + uuid.NewString()
	taskID := "budget-" + uuid.NewString()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile) })
	insert := func(ts time.Time, in, out int) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO llm_usage(ts, task_id, worker, model, profile_name, input_tokens, output_tokens, cache_read, status)
VALUES ($1, $2, 'worker', 'm', $3, $4, $5, 999, 'ok')`, ts, taskID, profile, in, out); err != nil {
			t.Fatal(err)
		}
	}
	older := time.Now().Add(-3 * time.Hour)
	old := time.Now().Add(-2 * time.Hour)
	insert(older, 100, 20)
	insert(old, 30, 5)

	now, err := d.DBNow(t.Context())
	if err != nil || now.IsZero() {
		t.Fatalf("DBNow() = %v, %v；应拿到库的时钟", now, err)
	}
	if time.Since(now) > time.Minute || time.Until(now) > time.Minute {
		t.Fatalf("DBNow() = %v，离现在太远", now)
	}
	// 缓存读（999）不算：输入里已经含了它。
	got, err := d.TaskLLMSpend(t.Context(), taskID, now)
	if err != nil || got != (LLMSpend{Tokens: 155, Calls: 2}) {
		t.Fatalf("TaskLLMSpend(全部) = %+v, %v；应为 token 155、调用 2", got, err)
	}
	cut := time.Now().Add(-150 * time.Minute) // 两行之间
	if got, err := d.TaskLLMSpend(t.Context(), taskID, cut); err != nil || got != (LLMSpend{Tokens: 120, Calls: 1}) {
		t.Fatalf("TaskLLMSpend(切口之前) = %+v, %v；应为 token 120、调用 1", got, err)
	}
	if got, err := d.TaskLLMSpend(t.Context(), "budget-nobody", now); err != nil || got != (LLMSpend{}) {
		t.Fatalf("没有计量的任务应为零，实际 %+v, %v", got, err)
	}
}

// ClaimBudgetSettle 是任务级预算结算的判定：把 stop_reason 落成 budget，只判一次，别人先判过的不动。
func TestClaimBudgetSettle(t *testing.T) {
	t.Run("运行中的任务：判中，stop_reason 落成 budget", func(t *testing.T) {
		d, task := idleClockTask(t)
		won, err := d.ClaimBudgetSettle(t.Context(), task.ID)
		if err != nil || !won {
			t.Fatalf("ClaimBudgetSettle() = %v, %v；应判中", won, err)
		}
		if row := idleClockOf(t, d, task.ID); row.stopReason != StopReasonBudget {
			t.Fatalf("stop_reason 应为 budget，实际 %q", row.stopReason)
		}
	})
	t.Run("判过的不再重复判", func(t *testing.T) {
		d, task := idleClockTask(t)
		if won, _ := d.ClaimBudgetSettle(t.Context(), task.ID); !won {
			t.Fatal("第一次应判中")
		}
		if won, err := d.ClaimBudgetSettle(t.Context(), task.ID); err != nil || won {
			t.Fatalf("第二次不应再判中，实际 won=%v err=%v", won, err)
		}
		if row := idleClockOf(t, d, task.ID); row.stopReason != StopReasonBudget {
			t.Fatalf("stop_reason 应仍是 budget，实际 %q", row.stopReason)
		}
	})
	t.Run("已暂停的任务不判", func(t *testing.T) {
		d, task := idleClockTask(t)
		if _, err := d.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, task.ID); err != nil {
			t.Fatal(err)
		}
		if won, err := d.ClaimBudgetSettle(t.Context(), task.ID); err != nil || won {
			t.Fatalf("暂停中不该判，实际 won=%v err=%v", won, err)
		}
		if row := idleClockOf(t, d, task.ID); row.stopReason != "" {
			t.Fatalf("暂停中不该落 stop_reason，实际 %q", row.stopReason)
		}
	})
	t.Run("终态、已删除的任务不判", func(t *testing.T) {
		d, task := idleClockTask(t)
		if _, err := d.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, task.ID); err != nil {
			t.Fatal(err)
		}
		if won, err := d.ClaimBudgetSettle(t.Context(), task.ID); err != nil || won {
			t.Fatalf("终态不该判，实际 won=%v err=%v", won, err)
		}
		if _, err := d.Exec(`UPDATE tasks SET status='running', deleted_at=now() WHERE id=$1`, task.ID); err != nil {
			t.Fatal(err)
		}
		if won, err := d.ClaimBudgetSettle(t.Context(), task.ID); err != nil || won {
			t.Fatalf("已删除不该判，实际 won=%v err=%v", won, err)
		}
	})
	t.Run("已有别的停止原因：不判、不覆盖", func(t *testing.T) {
		d, task := idleClockTask(t)
		if _, err := d.Exec(`UPDATE tasks SET stop_reason='idle' WHERE id=$1`, task.ID); err != nil {
			t.Fatal(err)
		}
		if won, err := d.ClaimBudgetSettle(t.Context(), task.ID); err != nil || won {
			t.Fatalf("已有停止原因不该判，实际 won=%v err=%v", won, err)
		}
		if row := idleClockOf(t, d, task.ID); row.stopReason != "idle" {
			t.Fatalf("不该覆盖已有的停止原因，实际 %q", row.stopReason)
		}
	})
	t.Run("任务不存在：不判也不报错", func(t *testing.T) {
		d, _ := idleClockTask(t)
		if won, err := d.ClaimBudgetSettle(t.Context(), 999999999); err != nil || won {
			t.Fatalf("won=%v err=%v；应是不判、不报错", won, err)
		}
	})
}
