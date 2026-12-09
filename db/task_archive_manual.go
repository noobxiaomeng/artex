package db

import (
	"database/sql"
	"fmt"
)

// taskArchiveManualData counts rows that are not included in archive snapshots and
// would otherwise be lost when findings are deleted. Keep this query shared by
// admission and the final deletion transaction so the two cannot drift.
func taskArchiveManualData(tx *sql.Tx, taskID int64) (int, error) {
	var count int
	err := tx.QueryRow(`SELECT (
		(SELECT count(*) FROM finding_retests fr JOIN findings f ON f.id=fr.finding_id WHERE f.task_id=$1) +
		(SELECT count(*) FROM finding_case_members fcm JOIN findings f ON f.id=fcm.finding_id WHERE f.task_id=$1) +
		(SELECT count(*) FROM finding_case_suggestions WHERE task_id=$1) +
		(SELECT count(*) FROM finding_case_events fce JOIN finding_cases fc ON fc.id=fce.case_id WHERE fc.task_id=$1) +
		(SELECT count(*) FROM finding_delivery_overrides fdo JOIN findings f ON f.id=fdo.finding_id WHERE f.task_id=$1) +
		(SELECT count(*) FROM finding_case_blocks fcb JOIN findings f ON (f.id=fcb.left_id OR f.id=fcb.right_id) WHERE f.task_id=$1)
	)`, taskID).Scan(&count)
	return count, err
}

func rejectTaskArchiveManualData(tx *sql.Tx, taskID int64) error {
	count, err := taskArchiveManualData(tx, taskID)
	if err != nil {
		return fmt.Errorf("检查人工数据：%w", err)
	}
	if count > 0 {
		return fmt.Errorf("%w: 任务有 %d 条人工数据（复测 / 案例 / 建议 / 工作流），归档会丢失它们；请先手动导出", ErrTaskArchiveIneligible, count)
	}
	return nil
}

// lockTaskArchiveManualTables closes the enqueue-to-delete window. PostgreSQL's
// SHARE ROW EXCLUSIVE lock conflicts with ordinary INSERT/UPDATE/DELETE locks.
// A write that commits before this lock is visible to the recheck; a later write
// waits until the archive transaction commits or rolls back. The task/archive
// row lock is acquired by CompleteTaskArchive before this function.
func lockTaskArchiveManualTables(tx *sql.Tx) error {
	for _, table := range []string{
		"finding_retests",
		"finding_case_members",
		"finding_case_suggestions",
		"finding_case_suggestion_members",
		"finding_case_events",
		"finding_delivery_overrides",
		"finding_case_blocks",
	} {
		if _, err := tx.Exec(`LOCK TABLE ` + table + ` IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("锁定归档人工数据表 %s: %w", table, err)
		}
	}
	return nil
}
