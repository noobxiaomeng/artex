package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// StopReasonBudget 是任务因预算结算而收尾时 tasks.stop_reason 的值（终态落 timeout，界面显示「预算停止」）。
const StopReasonBudget = "budget"

// LLMSpend 是一个任务名下计量调用的花销：token = 输入 + 输出（输入含缓存命中），calls = 调用次数。
type LLMSpend struct {
	Tokens int64
	Calls  int64
}

// DBNow 取数据库的时钟。预算账本用它当基数查询的切口：llm_usage.ts 是库写的，两边得是同一个钟。
func (d *DB) DBNow(ctx context.Context) (time.Time, error) {
	var now time.Time
	err := d.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now, err
}

// TaskLLMSpend 聚合一个任务在 llm_usage 里的花销。before 非零时只算它之前的行——账本放进内存之后
// 入库的行由用量出口累加，两边不重复。taskID 是任务登记号（llm_usage.task_id 就是它），调用方保证非空，
// 所以直接等值比较、走 idx_llm_usage_task（别处把空值并进来的筛法走不了索引）。
func (d *DB) TaskLLMSpend(ctx context.Context, taskID string, before time.Time) (LLMSpend, error) {
	q := `SELECT count(*), COALESCE(sum(input_tokens + output_tokens),0) FROM llm_usage WHERE task_id=$1`
	args := []any{taskID}
	if !before.IsZero() {
		q += ` AND ts <= $2`
		args = append(args, before)
	}
	var spend LLMSpend
	err := d.QueryRowContext(ctx, q, args...).Scan(&spend.Calls, &spend.Tokens)
	return spend, err
}

// ClaimBudgetSettle 落「任务预算用尽、该收尾了」的判定（stop_reason = budget）。与空转判定同一个形态：
// 事务里锁任务行；已终态、已暂停、已有别的停止原因（含已经判过的 budget）不判。返回是否判中。
func (d *DB) ClaimBudgetSettle(ctx context.Context, taskID int64) (bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var (
		status string
		paused bool
		reason string
	)
	err = tx.QueryRowContext(ctx, `SELECT status, paused, stop_reason FROM tasks
 WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&status, &paused, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	won := false
	if !IsTerminal(status) && !paused && reason == "" {
		res, err := tx.ExecContext(ctx, `UPDATE tasks SET stop_reason=$2 WHERE id=$1`, taskID, StopReasonBudget)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		won = n > 0
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return won, nil
}
