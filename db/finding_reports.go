package db

import (
	"context"
	"fmt"
)

// ListReportBacklog 列出需要补详细报告的漏洞，严重的在前、新的在前。
//
// mode：missing = 没有报告；stale = 有报告但比当前证据旧（流量绑定变了之后报告没跟着更新）；
// all = 两者都要。误报 / 已忽略 / 重复的和没有探索节点的在这里就滤掉——reporter 无从下手，
// 写了也没人看。taskID 为 nil 时不限任务。limit 是上限（<=0 取 200）。
func (d *DB) ListReportBacklog(ctx context.Context, taskID *int64, mode string, limit int) ([]*DBFinding, error) {
	cond := `COALESCE(f.node_id,0) > 0 AND COALESCE(f.status,'pending') NOT IN ('ignored','false_positive','duplicate')`
	switch mode {
	case "stale":
		cond += ` AND BTRIM(COALESCE(f.report,'')) <> '' AND f.report_evidence_version < f.evidence_version`
	case "all":
		cond += ` AND (BTRIM(COALESCE(f.report,'')) = '' OR f.report_evidence_version < f.evidence_version)`
	case "missing":
		cond += ` AND BTRIM(COALESCE(f.report,'')) = ''`
	default:
		return nil, fmt.Errorf("未知的回填模式 %q", mode)
	}
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `SELECT `+findingSelectCols+`
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE `+cond+` AND ($1::bigint IS NULL OR f.task_id=$1)
		ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.id DESC
		LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}
