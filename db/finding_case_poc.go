package db

import (
	"context"
	"fmt"
)

// FindingCaseStatusCounts 统计漏洞组成员按处置状态的分布（status 为空按 pending 算）。没有成员返回空 map。
func (d *DB) FindingCaseStatusCounts(caseID int64) (map[string]int, error) {
	rows, err := d.Query(`SELECT COALESCE(f.status, 'pending'), count(*)
		FROM findings f JOIN finding_case_members m ON m.finding_id=f.id
		WHERE m.case_id=$1 GROUP BY 1`, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return nil, err
		}
		counts[status] = n
	}
	return counts, rows.Err()
}

// RecordFindingCasePoc 在漏洞组的归并历史里记一笔人工「沉淀为 PoC」，带上当时的全部成员
// （回溯这次沉淀覆盖了谁）。
func (d *DB) RecordFindingCasePoc(ctx context.Context, caseID, pocID int64, pocName string) error {
	_, err := d.ExecContext(ctx, `INSERT INTO finding_case_events(case_id,action,actor,reason,finding_ids)
VALUES ($1,'save_poc','human',$2, COALESCE(
	(SELECT jsonb_agg(m.finding_id ORDER BY m.finding_id) FROM finding_case_members m WHERE m.case_id=$1), '[]'::jsonb))`,
		caseID, fmt.Sprintf("已沉淀为本地 PoC #%d：%s", pocID, pocName))
	return err
}
