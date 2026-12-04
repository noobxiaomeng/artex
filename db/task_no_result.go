package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const StopReasonNoResult = "no_result"

// maxNoResultSeconds 是无成果止损时长的上限（10 年）。再大的值换算成 time.Duration（纳秒）
// 会溢出成负数，检查点反而立刻到期。
const maxNoResultSeconds = 10 * 365 * 24 * 3600

// NormalizeNoResultOptions is shared by task creation and API validation.
func NormalizeNoResultOptions(opts *TaskCreateOptions) error {
	if opts.NoResultSeconds < 0 {
		opts.NoResultSeconds = 0
	} else if opts.NoResultSeconds > maxNoResultSeconds {
		opts.NoResultSeconds = maxNoResultSeconds
	} else if opts.NoResultSeconds > 0 && opts.NoResultSeconds < 60 {
		opts.NoResultSeconds = 60
	}
	if opts.NoResultMinFindings < 1 {
		opts.NoResultMinFindings = 1
	}
	switch opts.NoResultMinSeverity {
	case "", "low", "medium", "high", "critical":
		return nil
	default:
		return fmt.Errorf("invalid no_result_min_severity: %q", opts.NoResultMinSeverity)
	}
}

const countQualifyingFindingsSQL = `WITH observations AS (
 SELECT CASE WHEN m.case_id IS NULL THEN 'f:'||f.id ELSE 'c:'||m.case_id END entity,
        CASE WHEN m.case_id IS NULL THEN f.severity ELSE c.severity END severity
 FROM findings f
 LEFT JOIN finding_case_members m ON m.finding_id=f.id
 LEFT JOIN finding_cases c ON c.id=m.case_id
 WHERE f.task_id=$1 AND f.status<>'false_positive'
)
SELECT count(DISTINCT entity) FROM observations
WHERE $2='' OR array_position(ARRAY['low','medium','high','critical'],severity)
 >= array_position(ARRAY['low','medium','high','critical'],$2)`

// CountQualifyingFindings counts task-local independent findings, using the case
// severity for grouped observations. False positives never count; unassessed
// findings count only when the caller sets no severity threshold.
func (d *DB) CountQualifyingFindings(taskID int64, minSeverity string) (int, error) {
	if err := NormalizeNoResultOptions(&TaskCreateOptions{NoResultMinSeverity: minSeverity}); err != nil {
		return 0, err
	}
	var count int
	err := d.QueryRow(countQualifyingFindingsSQL, taskID, minSeverity).Scan(&count)
	return count, err
}

// NoResultCheck 是一次无成果检查点调用的结果。
type NoResultCheck struct {
	At      time.Time // 库里的检查点；零值表示没有（没轮到这次调用判：任务不在、已终态、已有别的停止原因）
	Decided bool      // 判定是这次调用做的；false 表示检查点之前就盖过，Count 不计、Stop 按库里记的 stop_reason 给
	Count   int       // 达标漏洞数（Decided 为 true 时有意义）
	Stop    bool      // 该停
}

// CheckNoResultCheckpoint serializes the count and decision with finding writes
// using their task row lock. A zero At means the checkpoint was not taken and
// does not exist. Findings committed before the lock is acquired count; later
// writes cannot reverse a persisted stop, even during restart/settling.
//
// 已有别的停止原因（空转、预算先判了该停）时不判、不覆盖：收尾归那一条路。
// 检查点之前就盖过时照样带回来（Decided=false）：调用方拿着它对齐内存里的状态——上一次调用可能
// 提交之后、结果还没回来就超时了，库里盖了戳而调用方不知道。
func (d *DB) CheckNoResultCheckpoint(ctx context.Context, taskID int64, minFindings int, minSeverity string) (NoResultCheck, error) {
	var out NoResultCheck
	if err := NormalizeNoResultOptions(&TaskCreateOptions{NoResultMinSeverity: minSeverity}); err != nil {
		return out, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var (
		status   string
		reason   string
		previous sql.NullTime
	)
	err = tx.QueryRowContext(ctx, `SELECT status, stop_reason, no_result_checked_at FROM tasks
 WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&status, &reason, &previous)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if previous.Valid {
		out.At, out.Stop = previous.Time, reason == StopReasonNoResult
		return out, nil
	}
	if reason != "" || status == "done" || status == "failed" || status == "timeout" {
		return out, nil
	}
	// READ COMMITTED takes a fresh snapshot for this separate statement, after
	// any finding transaction that held the task lock has committed. Combining
	// this with the locking SELECT would retain the snapshot from before waiting.
	if err = tx.QueryRowContext(ctx, countQualifyingFindingsSQL, taskID, minSeverity).Scan(&out.Count); err != nil {
		return NoResultCheck{}, err
	}
	out.Stop = out.Count < max(1, minFindings)
	var at time.Time
	if err = tx.QueryRowContext(ctx, `UPDATE tasks SET no_result_checked_at=clock_timestamp(),
 stop_reason=CASE WHEN $2 THEN 'no_result' ELSE stop_reason END WHERE id=$1
 RETURNING no_result_checked_at`, taskID, out.Stop).Scan(&at); err != nil {
		return NoResultCheck{}, err
	}
	if err = tx.Commit(); err != nil {
		return NoResultCheck{}, err
	}
	out.At, out.Decided = at, true
	return out, nil
}
