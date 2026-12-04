package db

import (
	"testing"
	"time"
)

// idleClockRow 是任务行上与空转止损有关的列。
type idleClockRow struct {
	since      *time.Time
	stopReason string
}

func idleClockTask(t *testing.T) (*DB, *Task) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("idle clock", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d, task
}

func idleClockOf(t *testing.T, d *DB, taskID int64) idleClockRow {
	t.Helper()
	var row idleClockRow
	err := d.QueryRow(`SELECT idle_since, stop_reason FROM tasks WHERE id=$1`, taskID).Scan(&row.since, &row.stopReason)
	if err != nil {
		t.Fatalf("读任务 %d 的空转计时候: %v", taskID, err)
	}
	return row
}

func setIdleSince(t *testing.T, d *DB, taskID int64, ago time.Duration) {
	t.Helper()
	if _, err := d.Exec(`UPDATE tasks SET idle_since = clock_timestamp() - make_interval(secs => $2) WHERE id=$1`, taskID, ago.Seconds()); err != nil {
		t.Fatal(err)
	}
}

// ClaimIdleSettle 是任务级空转止损的判定：自 idle_since 起连续够久就算该停，把 stop_reason 落成 idle。
func TestClaimIdleSettle(t *testing.T) {
	t.Run("计时起点为空：盖成现在，不算空转", func(t *testing.T) {
		d, task := idleClockTask(t)
		claim, err := d.ClaimIdleSettle(t.Context(), task.ID, 3600)
		if err != nil || claim.Won || !claim.Seeded {
			t.Fatalf("claim = %+v, err = %v；期望 seeded 且不 won", claim, err)
		}
		row := idleClockOf(t, d, task.ID)
		if row.since == nil || time.Since(*row.since) > time.Minute || row.stopReason != "" {
			t.Fatalf("计时起点应已盖成现在且没落 stop_reason，实际 %+v", row)
		}
	})
	t.Run("还没到时长：不判", func(t *testing.T) {
		d, task := idleClockTask(t)
		setIdleSince(t, d, task.ID, time.Hour)
		claim, err := d.ClaimIdleSettle(t.Context(), task.ID, 7200)
		if err != nil || claim.Won || claim.Seeded {
			t.Fatalf("claim = %+v, err = %v；期望不 won 不 seeded", claim, err)
		}
		if row := idleClockOf(t, d, task.ID); row.stopReason != "" {
			t.Fatalf("没到时长不该落 stop_reason，实际 %q", row.stopReason)
		}
	})
	t.Run("到了时长：判定归本次调用，stop_reason 落成 idle，带上计时起点", func(t *testing.T) {
		d, task := idleClockTask(t)
		setIdleSince(t, d, task.ID, 3*time.Hour)
		claim, err := d.ClaimIdleSettle(t.Context(), task.ID, 7200)
		if err != nil || !claim.Won || claim.Seeded {
			t.Fatalf("claim = %+v, err = %v；期望 won", claim, err)
		}
		if idle := time.Since(claim.Since); idle < 2*time.Hour || idle > 4*time.Hour {
			t.Fatalf("计时起点应在 3 小时前，实际 %s 前", idle)
		}
		if row := idleClockOf(t, d, task.ID); row.stopReason != StopReasonIdle {
			t.Fatalf("stop_reason = %q，期望 %q", row.stopReason, StopReasonIdle)
		}
	})
	t.Run("判定过的不再重复判：第二次不 won，原因仍是 idle", func(t *testing.T) {
		d, task := idleClockTask(t)
		setIdleSince(t, d, task.ID, 3*time.Hour)
		if claim, err := d.ClaimIdleSettle(t.Context(), task.ID, 7200); err != nil || !claim.Won {
			t.Fatalf("第一次 claim = %+v, err = %v", claim, err)
		}
		if claim, err := d.ClaimIdleSettle(t.Context(), task.ID, 7200); err != nil || claim.Won || claim.Seeded {
			t.Fatalf("第二次 claim = %+v, err = %v；期望不 won", claim, err)
		}
		if row := idleClockOf(t, d, task.ID); row.stopReason != StopReasonIdle {
			t.Fatalf("stop_reason 被改掉了：%q", row.stopReason)
		}
	})
	t.Run("终态、暂停、已删除的任务不判", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			mutex string
		}{
			{"done", `UPDATE tasks SET status='done' WHERE id=$1`},
			{"timeout", `UPDATE tasks SET status='timeout' WHERE id=$1`},
			{"failed", `UPDATE tasks SET status='failed' WHERE id=$1`},
			{"paused", `UPDATE tasks SET paused=true WHERE id=$1`},
			{"deleted", `UPDATE tasks SET deleted_at=now() WHERE id=$1`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				d, task := idleClockTask(t)
				t.Cleanup(func() { _, _ = d.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, task.ID) })
				if _, err := d.Exec(tc.mutex, task.ID); err != nil {
					t.Fatal(err)
				}
				setIdleSince(t, d, task.ID, 3*time.Hour)
				claim, err := d.ClaimIdleSettle(t.Context(), task.ID, 7200)
				if err != nil || claim.Won || claim.Seeded {
					t.Fatalf("claim = %+v, err = %v；期望不 won", claim, err)
				}
			})
		}
	})
	t.Run("续跑把计时起点盖成现在之后：不判", func(t *testing.T) {
		d, task := idleClockTask(t)
		setIdleSince(t, d, task.ID, 3*time.Hour)
		if err := d.StampTaskIdleSince(t.Context(), task.ID); err != nil {
			t.Fatal(err)
		}
		claim, err := d.ClaimIdleSettle(t.Context(), task.ID, 7200)
		if err != nil || claim.Won || claim.Seeded {
			t.Fatalf("claim = %+v, err = %v；续跑之后不该判", claim, err)
		}
	})
	t.Run("任务不存在：不判也不报错", func(t *testing.T) {
		d, _ := idleClockTask(t)
		claim, err := d.ClaimIdleSettle(t.Context(), -1, 7200)
		if err != nil || claim.Won || claim.Seeded {
			t.Fatalf("claim = %+v, err = %v", claim, err)
		}
	})
}
