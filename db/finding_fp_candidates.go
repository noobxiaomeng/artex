package db

import (
	"database/sql"
	"time"
)

// FindingFPCandidate 是假点候选队列的一行（append-only）：机器判"这可能是
// 假点模式"时登记，人工 review 后决定是否沉淀进 false-positive-cases.md。
// 与 G2 段其余账本同理：不设外键，发现删除后候选保留（判例价值不随发现消亡）。
type FindingFPCandidate struct {
	ID              int64      `json:"id"`
	CreatedAt       time.Time  `json:"created_at"`
	FindingID       int64      `json:"finding_id"`
	TaskID          int64      `json:"task_id,omitempty"`
	VulnClass       string     `json:"vulnclass"`
	Source          string     `json:"source"`           // retester_not_reproduced / intake_rejected
	Reason          string     `json:"reason"`           // 判假理由
	EvidenceSummary string     `json:"evidence_summary"` // 证据摘要（超长截断）
	RetestID        *int64     `json:"retest_id,omitempty"`
}

const fpCandidateCols = `id, created_at, COALESCE(finding_id,0), COALESCE(task_id,0), vulnclass, source, reason, evidence_summary, retest_id`

// truncateRunesStr 按 rune 截断（db 包内自持，不依赖 server 侧同名工具）。
func truncateRunesStr(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// InsertFindingFPCandidate 登记一条候选（best-effort 语义由调用方决定）。
// reason/evidence 超长截断，防止复测长证据把队列撑爆。
func (d *DB) InsertFindingFPCandidate(c *FindingFPCandidate) error {
	return insertFindingFPCandidate(d.Exec, c)
}

// insertFindingFPCandidateTx 在调用方事务内登记（与触发它的状态变更同事务
// 提交，如 FinishFindingRetest 的 not_reproduced 分支）。
func insertFindingFPCandidateTx(tx *sql.Tx, c *FindingFPCandidate) error {
	return insertFindingFPCandidate(tx.Exec, c)
}

func insertFindingFPCandidate(exec func(query string, args ...any) (sql.Result, error), c *FindingFPCandidate) error {
	_, err := exec(`
INSERT INTO finding_fp_candidates(finding_id, task_id, vulnclass, source, reason, evidence_summary, retest_id)
VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		nullIfZero(c.FindingID), nullIfZero(c.TaskID), c.VulnClass, c.Source,
		truncateRunesStr(c.Reason, 2000), truncateRunesStr(c.EvidenceSummary, 4000), c.RetestID)
	return err
}

// ListFindingFPCandidates 返回候选队列（新→旧，带上限），供人工 review。
func (d *DB) ListFindingFPCandidates(limit int) ([]FindingFPCandidate, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+fpCandidateCols+` FROM finding_fp_candidates ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingFPCandidate{}
	for rows.Next() {
		var c FindingFPCandidate
		if err := rows.Scan(&c.ID, &c.CreatedAt, &c.FindingID, &c.TaskID, &c.VulnClass, &c.Source,
			&c.Reason, &c.EvidenceSummary, &c.RetestID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
