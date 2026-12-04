package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// StopReasonIdle 是任务因「长时间没有任何写回」被空转止损收尾时落下的 stop_reason（终态同样落
// timeout，界面靠它显示成「空转停止」）。
const StopReasonIdle = "idle"

// IdleSettleClaim 是一次任务级空转判定的结果。
type IdleSettleClaim struct {
	Since  time.Time // 判定所依据的计时起点（Won / Seeded 时有值）
	Won    bool      // 判定归本次调用：stop_reason 已落成 idle
	Seeded bool      // 计时起点原本为空，已盖成现在（首次运行，从这一刻起算）
}

// StampTaskIdleSince 把任务的空转计时起点盖成现在：刚有写回、模型调用失败（想不了不算没想法）、
// 人工续跑。任务不存在或已删除时什么都不动。
func (d *DB) StampTaskIdleSince(ctx context.Context, taskID int64) error {
	_, err := d.ExecContext(ctx, `UPDATE tasks SET idle_since=clock_timestamp() WHERE id=$1 AND deleted_at IS NULL`, taskID)
	return err
}

// ClaimIdleSettle 判定「自 idle_since 起已连续 seconds 秒」。与写回盖章、续跑盖章共用任务行锁串行：
// 谁先提交谁算，不会出现用户刚点了继续、任务就被判空转收走。
//
//   - 计时起点为空：盖成现在并返回 Seeded。
//   - 已终态、已暂停、已有别的停止原因（含已经判过的 idle）：不判。
//   - 没到 seconds 秒：不判。
func (d *DB) ClaimIdleSettle(ctx context.Context, taskID, seconds int64) (IdleSettleClaim, error) {
	var claim IdleSettleClaim
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return claim, err
	}
	defer tx.Rollback()
	var (
		status string
		paused bool
		reason string
		since  sql.NullTime
	)
	err = tx.QueryRowContext(ctx, `SELECT status, paused, stop_reason, idle_since FROM tasks
 WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&status, &paused, &reason, &since)
	if errors.Is(err, sql.ErrNoRows) {
		return claim, nil
	}
	if err != nil {
		return claim, err
	}
	switch {
	case !since.Valid:
		if err := tx.QueryRowContext(ctx, `UPDATE tasks SET idle_since=clock_timestamp() WHERE id=$1 RETURNING idle_since`,
			taskID).Scan(&claim.Since); err != nil {
			return claim, err
		}
		claim.Seeded = true
	case !IsTerminal(status) && !paused && reason == "":
		// 时长的比较放在 SQL 里：计时起点是库里盖的，用的也该是库的时钟。
		res, err := tx.ExecContext(ctx, `UPDATE tasks SET stop_reason=$2 WHERE id=$1
 AND idle_since <= clock_timestamp() - make_interval(secs => $3)`, taskID, StopReasonIdle, float64(seconds))
		if err != nil {
			return claim, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return claim, err
		}
		if n > 0 {
			claim.Won, claim.Since = true, since.Time
		}
	}
	if err := tx.Commit(); err != nil {
		return IdleSettleClaim{}, err
	}
	return claim, nil
}
